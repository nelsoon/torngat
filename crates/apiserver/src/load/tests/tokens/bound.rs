//! A session of the web interface that its browser binds to its own key (`crate::auth::browser`).

mod others;

use std::collections::BTreeSet;

use time::Duration as Span;
use torngat_accounts::browser::PassSecret;
use torngat_accounts::testing::Browser;
use torngat_api::session::SESSION_ENDED;
use torngat_iam::{Owner, StoredSession};
use torngat_members::leader::{Current, Leader};
use torngat_pki::{SessionToken, unhex};

use super::exchange::{Applied, Sees};
use super::renewal::time_of;
use super::session::key_of;
use super::web::{
    API, APP, NAME, OTHER, SIBLING, SIGN_IN, cooked, from, get, guess, sent_from, web_app,
};
use super::*;
use crate::auth::MAX_REFUSALS;

const PASS: &str = "__Host-torngat-pass-acme";
const REGISTER: &str = "/v1/orgs/acme/sessions/current:register";
const REFRESH: &str = "/v1/orgs/acme/sessions/current:refresh";
pub(super) const REGISTRATION: &str = "secure-session-registration";
const CHALLENGE: &str = "secure-session-challenge";
const MINUTE: i64 = 60;

/// A new session, and what its answer offered.
struct Made {
    cookie: String,
    /// Where its browser registers.
    register: String,
    challenge: String,
    offer: String,
}

/// What a browser asks by itself, with the cookies `cookie`; `shown` is its token.
fn asks(uri: &str, cookie: &str, shown: Option<&str>) -> Request<Body> {
    let mut req = from(Some(API), cooked("POST", uri, cookie, json!(null)));
    *req.body_mut() = Body::empty();
    let site = HeaderValue::from_static("same-origin");
    req.headers_mut().insert("sec-fetch-site", site);
    if let Some(shown) = shown {
        let shown = HeaderValue::from_str(shown).unwrap();
        req.headers_mut().insert("secure-session-response", shown);
    }
    req
}

/// The value in quotes after `name=` in `text`.
fn quoted<'a>(text: &'a str, name: &str) -> &'a str {
    let (_, rest) = text.split_once(&format!("{name}=\"")).unwrap();
    rest.split('"').next().unwrap()
}

/// The session at `org` that an answer gave its browser, with an offer.
fn made_at(org: &str, told: &Answered) -> Made {
    let offered = &told.1[REGISTRATION];
    assert!(offered.is_sensitive());
    let offered = offered.to_str().unwrap();
    let register = REGISTER.replace("acme", org);
    assert!(offered.starts_with(&format!("(ES256);path=\"{register}\";")));
    let of = |name| quoted(offered, name).to_owned();
    let set = told.1[header::SET_COOKIE].to_str().unwrap();
    assert!(set.starts_with(&format!("{}=", NAME.replace("acme", org))));
    Made {
        cookie: set.split(';').next().unwrap().to_owned(),
        register,
        challenge: of("challenge"),
        offer: of("authorization"),
    }
}

/// The pass that an answer gave, as a request brings it.
fn pass_of(told: &Answered) -> String {
    pass_at("acme", told)
}

/// The same at `org`.
fn pass_at(org: &str, told: &Answered) -> String {
    assert_eq!(told.0, 200, "{}", told.2);
    let set = told.1[header::SET_COOKIE].to_str().unwrap();
    assert!(
        set.starts_with(&format!("{}=", PASS.replace("acme", org))),
        "{set}"
    );
    set.split(';').next().unwrap().to_owned()
}

/// The challenge that an answer has for the browser.
fn challenge_of(told: &Answered) -> String {
    challenge_at("acme", told)
}

fn challenge_at(org: &str, told: &Answered) -> String {
    let told = told.1[CHALLENGE].to_str().unwrap();
    let (challenge, of) = told.split_once(';').unwrap();
    assert_eq!(of, format!("id=\"{org}\""));
    challenge.trim_matches('"').to_owned()
}

/// Asserts that a browser is told that its session is over, and to forget no cookie.
fn over(told: &Answered) {
    over_at("acme", told);
}

fn over_at(org: &str, told: &Answered) {
    let (status, head, v) = told;
    let ends = json!({"session_identifier": org, "continue": false});
    assert_eq!((status.as_u16(), v), (200, &ends));
    assert!(!head.contains_key(header::SET_COOKIE) && !head.contains_key(CHALLENGE));
    assert_eq!(head[header::CACHE_CONTROL], "no-store");
}

fn text_of(cookie: &str) -> &str {
    cookie.split_once('=').unwrap().1
}

impl SignedIn {
    async fn offers(&self) -> Made {
        made_at("acme", &self.web_made("ann").await.0)
    }

    async fn registers(&self, made: &Made, browser: &Browser) -> Answered {
        let shown = browser.registers(&made.challenge, &made.offer);
        self.send(asks(&made.register, &made.cookie, Some(&shown)))
            .await
    }

    /// A new session that `browser` answered the offer of, and its first pass.
    async fn registered(&self, browser: &Browser) -> (Made, String) {
        let made = self.offers().await;
        let pass = pass_of(&self.registers(&made, browser).await);
        (made, pass)
    }

    /// The same once it is bound: its cookie alone, and with a pass.
    async fn bound(&self, browser: &Browser) -> (String, String) {
        let (made, pass) = self.registered(browser).await;
        let both = format!("{}; {pass}", made.cookie);
        assert_eq!(self.who(&both).await, 200);
        (made.cookie, both)
    }

    async fn who(&self, cookie: &str) -> u16 {
        self.send(get(WHOAMI, cookie)).await.0.as_u16()
    }

    /// What is stored of the session in `cookie`.
    async fn bound_record(&self, cookie: &str) -> Value {
        serde_json::from_slice(&self.stored(text_of(cookie)).await).unwrap()
    }

    /// The same of its binding.
    async fn binding(&self, cookie: &str) -> Value {
        self.bound_record(cookie).await["bound_key"].clone()
    }

    /// Makes `time` of that binding so many seconds ago.
    async fn was(&self, cookie: &str, time: &str, ago: i64) {
        let mut record = self.bound_record(cookie).await;
        assert!(record["bound_key"][time].is_string(), "{time}");
        record["bound_key"][time] = json!(time_of(now().unix_timestamp() - ago));
        self.e.put(&key_of(text_of(cookie)), record).await;
    }

    /// What the passes and challenges of the session in `cookie` are made with.
    async fn makes(&self, cookie: &str) -> PassSecret {
        let secret = self.binding(cookie).await["pass_secret"].clone();
        PassSecret::new(&unhex(secret.as_str().unwrap()).unwrap())
    }
}

/// A browser that does not register, and one that has shown no pass yet, is let in by its cookie. From the
/// first pass on nobody is without one: a copy of the cookie reads and writes nothing, and holds nobody
/// behind its address back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_cookie_alone_works_until_the_first_pass_and_never_after() {
    let s = SignedIn::with_web().await;
    s.e.grant(&web(), "editor", "ann").await;
    let made = s.offers().await;
    let bound = async |cookie: &str| s.send(get(CURRENT, cookie)).await.2["browser_bound"].clone();
    assert_eq!(bound(&made.cookie).await, false);
    let pass = pass_of(&s.registers(&made, &Browser::new()).await);
    assert_eq!(bound(&made.cookie).await, false, "it has shown none");
    assert!(s.binding(&made.cookie).await["bound_time"].is_null());

    let both = format!("{}; {pass}", made.cookie);
    assert_eq!(bound(&both).await, true);
    s.was(&made.cookie, "bound_time", 2 * MINUTE).await;
    let address = an_address();
    for n in 0..2 * MAX_REFUSALS {
        for req in [
            get(WHOAMI, &made.cookie),
            cooked("POST", NEW_NETWORK, &made.cookie, network()),
        ] {
            let (status, head, v) = s.send(sent_from(&address, req)).await;
            let told = (status.as_u16(), reason(&v));
            assert_eq!(told, (401, &json!(SESSION_ENDED)), "{n}");
            assert!(!head.contains_key(header::SET_COOKIE));
        }
    }
    assert!(s.e.store.get(&at(NETWORK_KEY)).await.unwrap().is_none());
    let good = sent_from(&address, get(WHOAMI, &both));
    assert_eq!(s.send(good).await.0, 200);
    s.end().await;
}

/// The page's own requests that left before the pass was there are told to come again, not that the session
/// ended; and nobody is let in meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn within_a_minute_of_the_bind_nobody_is_let_in_without_a_pass() {
    let s = SignedIn::with_web().await;
    s.e.grant(&web(), "editor", "ann").await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    for req in [
        get(WHOAMI, &cookie),
        cooked("POST", NEW_NETWORK, &cookie, network()),
        get(WHOAMI, &format!("{cookie}; {PASS}=x")),
    ] {
        let (status, head, v) = s.send(req).await;
        assert_eq!(status, 503, "{v}");
        assert_eq!(head["retry-after"], "1");
    }
    assert!(s.e.store.get(&at(NETWORK_KEY)).await.unwrap().is_none());
    assert_eq!(s.who(&both).await, 200);
    s.was(&cookie, "bound_time", MINUTE + 1).await;
    assert_eq!(s.who(&cookie).await, 401);
    s.end().await;
}

/// It was let in by its cookie, as was right then, and is judged again before it writes. One that comes
/// after the bind has no such right.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_that_arrived_before_the_bind_goes_on_by_its_cookie() {
    let s = SignedIn::with_web().await;
    s.e.grant(&web(), "editor", "ann").await;
    let new = cooked("POST", NEW_NETWORK, &s.cookie("ann").await, network());
    assert_eq!(s.send(new).await.0, 200);
    let (made, pass) = s.registered(&Browser::new()).await;
    let change = json!({"labels": {"at": "one"}});
    let change = cooked("PATCH", NETWORK, &made.cookie, change);
    let meanwhile = async || {
        let both = format!("{}; {pass}", made.cookie);
        assert_eq!(s.who(&both).await, 200);
        assert_eq!(s.who(&made.cookie).await, 503);
    };
    let (status, v) = s.write(change, NETWORK_KEY, meanwhile).await;
    assert_eq!(status, 200, "{v}");
    assert!(s.binding(&made.cookie).await["bound_time"].is_string());
    s.end().await;
}

/// So does one whose pass ran out meanwhile: it was good when the request came.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_that_runs_out_before_the_write_is_good_for_it() {
    let s = SignedIn::with_web().await;
    s.e.grant(&web(), "editor", "ann").await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    let new = cooked("POST", NEW_NETWORK, &both, network());
    assert_eq!(s.send(new).await.0, 200);
    let its = s.makes(&cookie).await;
    let ends = its.pass(now() - Span::minutes(10) + Span::seconds(6));
    let nearly = format!("{cookie}; {PASS}={}", *ends);
    let change = json!({"labels": {"at": "one"}});
    let change = cooked("PATCH", NETWORK, &nearly, change);
    let meanwhile = async || {
        tokio::time::sleep(std::time::Duration::from_secs(7)).await;
        assert_eq!(s.who(&nearly).await, 503);
        // Another record: the session is looked at again before the write.
        s.was(&cookie, "bound_time", 2 * MINUTE).await;
    };
    let (status, v) = s.write(change, NETWORK_KEY, meanwhile).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(s.who(&nearly).await, 401);
    s.end().await;
}

/// The clock of the controller that bound it may be ahead of this one's: that lets nobody in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bind_by_a_clock_that_is_ahead_still_asks_for_a_pass() {
    let s = SignedIn::with_web().await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    s.was(&cookie, "bound_time", -5 * MINUTE).await;
    assert_eq!(s.who(&cookie).await, 503);
    assert_eq!(s.who(&both).await, 200);
    s.end().await;
}

/// The one write that a request makes for its session (`a_request_with_a_session_writes_nothing`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_bind_is_the_one_write_that_a_request_makes_for_its_session() {
    let s = SignedIn::with_web().await;
    let (made, pass) = s.registered(&Browser::new()).await;
    let both = format!("{}; {pass}", made.cookie);
    let writes = || s.e.store.op_counts().1;
    let before = writes();
    assert_eq!(s.who(&made.cookie).await, 200);
    assert_eq!(writes(), before, "without a pass");
    assert_eq!(s.who(&both).await, 200);
    let bound = writes();
    assert!(bound > before);
    let binding = s.binding(&made.cookie).await;
    for uri in [WHOAMI, CURRENT] {
        assert_eq!(s.send(get(uri, &both)).await.0, 200);
    }
    assert_eq!(writes(), bound);
    assert_eq!(s.binding(&made.cookie).await, binding);
    s.end().await;
}

/// The first requests of a page come together, and one of them binds the session; none is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn passes_that_come_together_bind_once() {
    let s = SignedIn::with_web().await;
    let (made, pass) = s.registered(&Browser::new()).await;
    let both = format!("{}; {pass}", made.cookie);
    let all = futures_util::future::join_all((0..6).map(|_| s.who(&both))).await;
    assert_eq!(all, [200; 6]);
    s.end().await;
}

/// Nobody is let in by a bind that is not known to be written: the browser comes again, and binds the session
/// or finds it bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bind_that_the_store_does_not_answer_is_told_to_come_again() {
    let s = SignedIn::with_web().await;
    let (made, pass) = s.registered(&Browser::new()).await;
    let both = format!("{}; {pass}", made.cookie);
    let mut st = s.e.st.clone();
    let hurried = s.e.store.clone();
    let hurried = hurried.with_timeouts(torngat_store::READ_TIMEOUT, std::time::Duration::ZERO);
    st.seam = torngat_seam::Seam::serving(hurried, None).for_customers();
    let app = web_app(&st, &s.keys);
    let told = app.oneshot(get(WHOAMI, &both)).await.unwrap();
    assert_eq!(told.status(), 503);
    assert_eq!(told.headers()["retry-after"], "1");
    assert_eq!(s.who(&both).await, 200);
    assert!(s.binding(&made.cookie).await["bound_time"].is_string());
    s.end().await;
}

/// One that is removed while it is bound stays removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_goes_is_not_written_back() {
    let s = SignedIn::with_web().await;
    let (made, pass) = s.registered(&Browser::new()).await;
    let text = text_of(&made.cookie);
    let key = at(&key_of(text));
    let was = s.e.raw(key.as_str()).await;
    let token = SessionToken::parse(text).unwrap();
    let owner = Owner::Organization(s.e.acme);
    let session = StoredSession::decode(owner, token.id(), &was.value).unwrap();
    let out = cooked("DELETE", CURRENT, &made.cookie, json!({}));
    assert_eq!(s.send(out).await.0, 200);
    let as_read = (&key, was.revision);
    let written = crate::auth::browser::replace(&s.e.st, as_read, &session, None);
    assert!(matches!(written.await, Ok(None)));
    assert!(s.e.store.get(&key).await.unwrap().is_none());
    assert_eq!(s.who(&format!("{}; {pass}", made.cookie)).await, 401);
    s.end().await;
}

/// The browser asks again when no answer came: it gets the same instructions, a pass, and nothing is
/// written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_sent_twice_is_answered_the_same() {
    let s = SignedIn::with_web().await;
    let (browser, made) = (Browser::new(), s.offers().await);
    let first = s.registers(&made, &browser).await;
    let stored = s.binding(&made.cookie).await;
    let again = s.registers(&made, &browser).await;
    assert_eq!(first.2, again.2);
    assert_eq!(s.binding(&made.cookie).await, stored);
    pass_of(&first);
    let both = format!("{}; {}", made.cookie, pass_of(&again));
    assert_eq!(s.who(&both).await, 200);
    // Within its minute, also once it is bound.
    pass_of(&s.registers(&made, &browser).await);
    s.end().await;
}

/// Its cookie goes on, and the browser's key too, if the browser took it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registration_whose_answer_was_lost_strands_nobody() {
    let s = SignedIn::with_web().await;
    let browser = Browser::new();
    let (made, _lost) = s.registered(&browser).await;
    s.was(&made.cookie, "offer_until", 30 * MINUTE).await;
    assert_eq!(s.who(&made.cookie).await, 200);
    let asked = s.send(asks(REFRESH, &made.cookie, None)).await;
    assert_eq!(asked.0, 403);
    let shown = browser.answers(&challenge_of(&asked));
    let told = s.send(asks(REFRESH, &made.cookie, Some(&shown))).await;
    let both = format!("{}; {}", made.cookie, pass_of(&told));
    assert_eq!(s.who(&both).await, 200);
    assert_eq!(s.who(&made.cookie).await, 503);
    s.end().await;
}

/// Whoever has the answer to the sign-in registers a key of their own, before or after the person's
/// browser: then neither has the session. A wrong answer to the offer ends nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_keys_for_one_offer_end_the_session() {
    let s = SignedIn::with_web().await;
    for is_bound in [false, true] {
        let browser = Browser::new();
        let (made, pass) = s.registered(&browser).await;
        let both = format!("{}; {pass}", made.cookie);
        if is_bound {
            assert_eq!(s.who(&both).await, 200);
        }
        let other = Browser::new();
        let right = other.registers(&made.challenge, &made.offer);
        let (signed, _) = right.rsplit_once('.').unwrap();
        let forged = format!("{signed}.{}", "A".repeat(86));
        let wrong = other.registers(&made.challenge, "another");
        for shown in [&forged, &wrong] {
            over(&s.send(asks(REGISTER, &made.cookie, Some(shown))).await);
        }
        let living = if is_bound { &both } else { &made.cookie };
        assert_eq!(s.who(living).await, 200);

        over(&s.registers(&made, &other).await);
        for cookie in [&both, &made.cookie] {
            assert_eq!(s.who(cookie).await, 401, "{is_bound}");
        }
        over(&s.registers(&made, &browser).await);
    }
    s.end().await;
}

/// Afterwards the session is what it was, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_offer_is_good_once_for_60_seconds() {
    let s = SignedIn::with_web().await;
    let browser = Browser::new();
    let made = s.offers().await;
    let binding = s.binding(&made.cookie).await;
    let until = binding["offer_until"].as_str().unwrap();
    let rfc3339 = &time::format_description::well_known::Rfc3339;
    let left = time::OffsetDateTime::parse(until, rfc3339).unwrap() - now();
    assert!((50..=60).contains(&left.whole_seconds()), "{left}");
    s.was(&made.cookie, "offer_until", 0).await;
    let stored = s.binding(&made.cookie).await;
    over(&s.registers(&made, &browser).await);
    assert_eq!(s.binding(&made.cookie).await, stored);
    assert_eq!(s.who(&made.cookie).await, 200);

    let (made, pass) = s.registered(&browser).await;
    s.was(&made.cookie, "offer_until", 0).await;
    let stored = s.binding(&made.cookie).await;
    for of in [&browser, &Browser::new()] {
        over(&s.registers(&made, of).await);
    }
    assert_eq!(s.binding(&made.cookie).await, stored);
    assert_eq!(s.who(&format!("{}; {pass}", made.cookie)).await, 200);
    s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_route_changes_a_session_s_key() {
    let s = SignedIn::with_web().await;
    let (browser, other) = (Browser::new(), Browser::new());
    let (made, _) = s.registered(&browser).await;
    let key = s.binding(&made.cookie).await["key"].clone();
    assert_eq!(key, torngat_pki::hex(&browser.key()));
    let challenge = challenge_of(&s.send(asks(REFRESH, &made.cookie, None)).await);
    // One that shows another key where it is asked to sign.
    let shown = other.registers(&challenge, &made.offer);
    over(&s.send(asks(REFRESH, &made.cookie, Some(&shown))).await);
    s.was(&made.cookie, "offer_until", 1).await;
    over(&s.registers(&made, &other).await);
    assert_eq!(s.binding(&made.cookie).await["key"], key);
    s.end().await;
}

/// Its end is also that of a copied pair of both cookies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pass_is_good_for_its_session_alone_and_ten_minutes() {
    let s = SignedIn::with_web().await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    let (_, other) = s.registered(&Browser::new()).await;
    let (made, _) = s.registered(&Browser::new()).await;
    // Where none is needed, one that is not its own does nothing.
    let beside = format!("{}; {other}", made.cookie);
    assert_eq!(s.who(&beside).await, 200);
    assert!(s.binding(&made.cookie).await["bound_time"].is_null());

    s.was(&cookie, "bound_time", 20 * MINUTE).await;
    assert_eq!(s.who(&format!("{cookie}; {other}")).await, 401);
    let its = s.makes(&cookie).await;
    let challenge = its.challenge(now());
    assert_eq!(s.who(&format!("{cookie}; {PASS}={challenge}")).await, 401);
    for (made_ago, want) in [(9, 200), (10, 401), (-6, 401)] {
        let pass = its.pass(now() - Span::minutes(made_ago));
        let sent = format!("{cookie}; {PASS}={}", *pass);
        assert_eq!(s.who(&sent).await, want, "{made_ago}");
    }
    let twice = format!("{both}; {}", both.split("; ").nth(1).unwrap());
    assert_eq!(s.who(&twice).await, 401);
    s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_challenge_is_of_its_session_and_its_time() {
    let s = SignedIn::with_web().await;
    let browser = Browser::new();
    let (cookie, _) = s.bound(&browser).await;
    let (elsewhere, _) = s.bound(&browser).await;
    let (its, other) = (s.makes(&cookie).await, s.makes(&elsewhere).await);
    let ask = async |challenge: &str| {
        let shown = browser.answers(challenge);
        s.send(asks(REFRESH, &cookie, Some(&shown))).await
    };
    let old = its.challenge(now() - Span::minutes(15));
    let pass = its.pass(now());
    for bad in [&old, &other.challenge(now()), &*pass, "x"] {
        let told = ask(bad).await;
        assert_eq!((told.0.as_u16(), &told.2), (403, &Value::Null), "{bad}");
        assert!(!told.1.contains_key(header::SET_COOKIE));
        pass_of(&ask(&challenge_of(&told)).await);
    }
    // The next one comes with each pass.
    let told = ask(&its.challenge(now())).await;
    let next = ask(&challenge_of(&told)).await;
    assert_eq!(s.who(&format!("{cookie}; {}", pass_of(&next))).await, 200);
    let by_other = Browser::new().answers(&its.challenge(now()));
    over(&s.send(asks(REFRESH, &cookie, Some(&by_other))).await);
    assert_eq!(s.who(&format!("{cookie}; {PASS}={}", *pass)).await, 200);
    s.end().await;
}

/// The routes are for what a browser sends by itself, and no page's, not the application's either. The
/// API's own origin has no other route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_api_s_own_origin_reaches_the_two_routes() {
    let s = SignedIn::with_web().await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    for uri in [REGISTER, REFRESH] {
        let mut refused = Vec::new();
        for origin in [Some(APP), Some(SIGN_IN), Some(SIBLING), Some("null"), None] {
            refused.push(from(origin, asks(uri, &cookie, None)));
        }
        for site in [Some("same-site"), Some("cross-site"), Some("none"), None] {
            let mut req = asks(uri, &cookie, None);
            req.headers_mut().remove("sec-fetch-site");
            if let Some(site) = site {
                let site = HeaderValue::from_static(site);
                req.headers_mut().insert("sec-fetch-site", site);
            }
            refused.push(req);
        }
        for req in refused {
            let (status, _, v) = s.send(req).await;
            let told = (status.as_u16(), &v["error"]["message"]);
            assert_eq!(told, (403, &json!(OTHER)), "{uri}");
        }
        let (_, head, _) = s.send(asks(uri, &cookie, None)).await;
        assert!(!head.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
        for elsewhere in [Listener::Loopback, Listener::Network] {
            let mut req = asks(uri, &cookie, None);
            req.extensions_mut().insert(elsewhere);
            assert_eq!(s.send(req).await.0, 401, "{elsewhere:?}");
        }
    }
    let mut as_api = from(Some(API), get(WHOAMI, &both));
    let site = HeaderValue::from_static("same-origin");
    as_api.headers_mut().insert("sec-fetch-site", site);
    assert_eq!(s.send(as_api).await.0, 403);
    s.end().await;
}

/// A browser ends its session at any other refusal: whatever it sends with a session that goes on, it is
/// answered `200`, or `403` with a challenge.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_living_session_is_never_answered_4xx_but_the_challenge() {
    let s = SignedIn::with_web().await;
    let browser = Browser::new();
    let plain = s.web_stored(1).await;
    let offered = s.offers().await.cookie;
    let registered = s.registered(&browser).await.0.cookie;
    let bound = s.bound(&browser).await.0;
    let mut seen = BTreeSet::new();
    let signed = browser.answers("x");
    for cookie in [&plain, &offered, &registered, &bound] {
        for uri in [REGISTER, REFRESH] {
            for shown in [None, Some(""), Some("x"), Some("a.b.c"), Some(&*signed)] {
                let (status, head, v) = s.send(asks(uri, cookie, shown)).await;
                let is_asked = status == 403 && head.contains_key(CHALLENGE);
                assert!(status == 200 || is_asked, "{uri} {shown:?}: {status} {v}");
                seen.insert(status.as_u16());
            }
        }
    }
    assert_eq!(Vec::from_iter(seen), [200, 403]);
    s.end().await;
}

/// A tab that was left open asks on: nobody behind its address pays for a session that ended. A cookie that
/// is no session's counts, once, as on every route.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_session_is_told_to_stop_and_counts_nothing() {
    let s = SignedIn::with_web().await;
    let ended = s.web_stored(16).await;
    let gone = s.cookie("ann").await;
    let out = cooked("DELETE", CURRENT, &gone, json!({}));
    assert_eq!(s.send(out).await.0, 200);
    let good = s.cookie("ann").await;
    let address = an_address();
    for _ in 0..2 * MAX_REFUSALS {
        for cookie in [&ended, &gone, "a=b"] {
            for uri in [REGISTER, REFRESH] {
                over(&s.send(sent_from(&address, asks(uri, cookie, None))).await);
            }
        }
    }
    let ask = async |cookie: &str| s.send(sent_from(&address, get(WHOAMI, cookie))).await.0;
    assert_eq!(ask(&good).await, 200);
    // Another secret is a guess, here as elsewhere.
    for n in 1..=MAX_REFUSALS {
        let guess = guess(&good, n);
        s.send(sent_from(&address, asks(REFRESH, &guess, None)))
            .await;
    }
    assert_eq!(ask(&good).await, 429);
    s.end().await;
}

/// It is over as on every other route: no key is taken for it, and no pass is given.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_whose_provider_changed_gets_no_pass() {
    for (field, value) in [
        ("disabled", json!(true)),
        ("audiences", json!(["torngat", "another"])),
    ] {
        let s = SignedIn::with_web().await;
        let browser = Browser::new();
        let (cookie, both) = s.bound(&browser).await;
        let made = s.offers().await;
        s.change(|r| r["spec"][field] = value).await;
        assert_eq!(s.who(&both).await, 401, "{field}");
        let shown = browser.answers(&s.makes(&cookie).await.challenge(now()));
        for shown in [None, Some(&*shown)] {
            let told = s.send(asks(REFRESH, &cookie, shown)).await;
            assert!(!told.1.contains_key(CHALLENGE));
            over(&told);
        }
        let offered = s.binding(&made.cookie).await;
        over(&s.registers(&made, &browser).await);
        assert_eq!(s.binding(&made.cookie).await, offered);
        s.end().await;
    }
}

/// Nor does one that leads and cannot read the session now.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_member_that_does_not_lead_answers_503_not_a_redirect() {
    let mut s = SignedIn::with_web().await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    let again = async |s: &SignedIn| {
        for uri in [REGISTER, REFRESH] {
            let (status, head, v) = s.send(asks(uri, &cookie, None)).await;
            assert_eq!(status, 503, "{v}");
            assert_eq!(head["retry-after"], "1");
            assert!(!head.contains_key(header::LOCATION));
        }
    };
    let state = state_key(&org()).unwrap();
    let was = s.e.raw(state.as_str()).await.value;
    s.e.put_raw(state.as_str(), b"{}".to_vec()).await;
    again(&s).await;
    s.e.put_raw(state.as_str(), was).await;
    assert_eq!(s.who(&both).await, 200);

    s.e.st.leader = Leader::new(Sees(Some(2)), Arc::new(|_| None));
    s.e.st.current = Current::new(Sees(Some(2)));
    assert!(s.e.st.current.read_from(Arc::new(Applied)));
    s.app = web_app(&s.e.st, &s.keys);
    again(&s).await;
    s.end().await;
}

/// It chooses between two refusals, and lets nobody in: anybody can send it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_skipped_header_lets_nobody_in() {
    let s = SignedIn::with_web().await;
    let (cookie, _) = s.bound(&Browser::new()).await;
    s.was(&cookie, "bound_time", 2 * MINUTE).await;
    let mut skipped = get(WHOAMI, &cookie);
    let why = HeaderValue::from_static("quota_exceeded;session_identifier=\"acme\"");
    skipped.headers_mut().insert("secure-session-skipped", why);
    let (status, head, _) = s.send(skipped).await;
    assert_eq!(status, 503);
    assert_eq!(head["retry-after"], "1");
    assert_eq!(s.who(&cookie).await, 401);
    s.end().await;
}

/// Whoever has the cookie may end the session with it; both cookies go.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_out_needs_no_pass() {
    let s = SignedIn::with_web().await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    let out = cooked("DELETE", CURRENT, &cookie, json!({}));
    let (status, head, v) = s.send(out).await;
    assert_eq!((status.as_u16(), v), (200, json!({})));
    let cleared: Vec<_> = head.get_all(header::SET_COOKIE).iter().cloned().collect();
    let gone = [NAME, PASS]
        .map(|name| format!("{name}=; Max-Age=0; Path=/; Secure; HttpOnly; SameSite=Strict"));
    assert_eq!(cleared, gone);
    assert_eq!(s.who(&both).await, 401);
    s.end().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_organization_s_pass_is_no_other_s() {
    let s = SignedIn::with_web().await;
    let (cookie, both) = s.bound(&Browser::new()).await;
    s.was(&cookie, "bound_time", 2 * MINUTE).await;
    let of_beta = both.replace(PASS, "__Host-torngat-pass-beta");
    assert_ne!(of_beta, both);
    assert_eq!(s.who(&of_beta).await, 401);
    let beside = format!("{both}; __Host-torngat-pass-beta=x");
    assert_eq!(s.who(&beside).await, 200);
    s.end().await;
}

/// Pinned: Chrome compares the two, and says nothing about a difference. These are as they were tried with
/// it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_pass_cookie_and_its_instructions_are_one_constant() {
    let s = SignedIn::with_web().await;
    let made = s.offers().await;
    let (_, head, v) = s.registers(&made, &Browser::new()).await;
    let set = &head[header::SET_COOKIE];
    assert!(set.is_sensitive());
    let set = set.to_str().unwrap();
    let (_, attributes) = set.split_once("; Max-Age=570; ").unwrap();
    let told = &v["credentials"][0];
    let told = (&told["name"], &told["attributes"]);
    assert_eq!(told, (&json!(PASS), &json!(attributes)));

    let known = json!({
        "session_identifier": "acme",
        "refresh_url": REFRESH,
        "scope": {
            "origin": API,
            "include_site": false,
            "scope_specification": [
                {"type": "exclude", "domain": "api.example", "path": "/"},
                {"type": "include", "domain": "api.example", "path": "/v1/orgs/acme"},
            ],
        },
        "credentials": [{
            "type": "cookie",
            "name": "__Host-torngat-pass-acme",
            "attributes": "Path=/; Secure; HttpOnly; SameSite=Strict",
        }],
        "allowed_refresh_initiators": ["console.example", "login.example"],
    });
    assert_eq!(v, known);
    s.end().await;
}

/// It has no browser to bind it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_of_the_command_line_gets_no_offer() {
    let s = SignedIn::with_web().await;
    let (status, head, v) = s.exchange(&s.token("ann")).await;
    assert_eq!(status, 201, "{v}");
    assert!(!head.contains_key(REGISTRATION));
    let (_, _, v) = s.get(CURRENT, v["token"].as_str().unwrap()).await;
    assert!(
        v["client"] == "cli" && v.get("browser_bound").is_none(),
        "{v}"
    );
    s.end().await;
}

/// At the lowest level: nothing that opens or makes anything. The two lines that somebody looks for are
/// there, with the session's name.
#[tokio::test]
async fn nothing_of_a_binding_reaches_the_log() {
    let s = SignedIn::with_web().await;
    let (_set, lines) = crate::places::tests::logged_from(tracing::Level::TRACE, "");
    let browser = Browser::new();
    let (made, pass) = s.registered(&browser).await;
    let both = format!("{}; {pass}", made.cookie);
    assert_eq!(s.who(&both).await, 200);
    let secret = s.binding(&made.cookie).await["pass_secret"].clone();
    let challenge = challenge_of(&s.send(asks(REFRESH, &both, None)).await);
    let shown = browser.answers(&challenge);
    let next = pass_of(&s.send(asks(REFRESH, &both, Some(&shown))).await);
    over(&s.registers(&made, &Browser::new()).await);

    let lines = lines();
    let token = SessionToken::parse(text_of(&made.cookie)).unwrap();
    for (what, level) in [
        ("a session now needs its browser", "INFO"),
        ("two different browsers answered the offer", "WARN"),
    ] {
        let line = lines.iter().find(|l| l.contains(what)).unwrap();
        let has = |part: &str| line.contains(part);
        assert!(has(level) && has(token.id().id()) && has("acme"), "{line}");
    }
    let all = lines.join("\n");
    for part in [
        text_of(&made.cookie).rsplit('.').next().unwrap(),
        text_of(&pass),
        text_of(&next),
        &made.offer,
        &made.challenge,
        &challenge,
        &shown,
        shown.rsplit('.').next().unwrap(),
        secret.as_str().unwrap(),
        &torngat_pki::hex(&browser.key()),
    ] {
        assert!(!all.contains(part), "{part}");
    }
    s.end().await;
}

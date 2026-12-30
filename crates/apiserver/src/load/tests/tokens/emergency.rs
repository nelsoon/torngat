//! The sign-in of the emergency account (`crate::auth::emergency`) and its session.

mod enrolment;
mod last_admin;
mod passkeys;
mod program;
mod user;
mod way_in;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use futures_util::future::join_all;
use torngat_accounts::testing::{Device, ORIGIN, opened, site};
use torngat_accounts::{Account, Asked, CodeRecord, EnrolmentCode, Found, SignInAnswer};
use torngat_api::session::SESSION_ENDED;
use torngat_iam::EMERGENCY_SESSION_LIFE;
use torngat_pki::SessionToken;
use torngat_store::Transaction;

use super::super::custom::{READS, give_own};
use super::super::freeze::LEVELS;
use super::super::grants::parsed;
use super::bound::REGISTRATION;
use super::exchange::{COUNT_KEY, endless};
use super::session::key_of;
use super::web::{APP, cooked, from, sent_from, web_app_at};
use super::*;
use crate::auth::MAX_REFUSALS;
use crate::auth::emergency::{AT_ONCE, AT_ONCE_EACH};
use crate::auth::exchange::MAX_SESSIONS;
use crate::body_time::{BODY_TIME, SIGN_IN_BODY_TIME};

const CHALLENGE: &str = "/v1/orgs/acme/emergency:challenge";
const SIGN_IN: &str = "/v1/orgs/acme/emergency:signIn";
const ACCOUNT_KEY: &str = "iam/orgs/acme/local/emergency/account";
const CODE_KEY: &str = "iam/emergency/orgs/acme";
pub(super) const SESSION_KEY: &str = "iam/orgs/acme/local/emergency/session";
const USES: &str = "iam/orgs/acme/local/emergency/signins";

/// `acme` with an emergency account that `device` opened.
pub(super) struct Emergency {
    pub(super) s: SignedIn,
    device: Device,
    code: CodeRecord,
    account: Account,
}

/// A request of the sign-in's pages, with no credential.
fn page(uri: &str, body: Value) -> Request<Body> {
    let mut req = from(Some(ORIGIN), request("POST", uri, "", body));
    req.headers_mut().remove(header::AUTHORIZATION);
    req
}

fn text(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// The body that hands `answer` in.
fn handed(sealed: &str, answer: &SignInAnswer) -> Value {
    json!({
        "sealed": sealed,
        "credential_id": text(&answer.credential_id),
        "client_data_json": text(&answer.client_data_json),
        "authenticator_data": text(&answer.authenticator_data),
        "signature": text(&answer.signature),
        "user_handle": text(&answer.user_handle),
    })
}

/// The cookie that `told` sets, as a request brings it.
fn cookie_of(told: &Answered) -> String {
    let set = told.1[header::SET_COOKIE].to_str().unwrap();
    set.split(';').next().unwrap().to_owned()
}

impl SignedIn {
    /// Gives the organization `name` an emergency account, which opens.
    pub(super) async fn an_emergency_account(&self, name: &str) {
        let org = Name::new(name).unwrap();
        let of = uid(&self.e.store, &Scope::Organization { org }).await;
        let (code, account) = opened(&site(), &mut Device::es256(), of, now());
        for (key, value) in [
            (CODE_KEY, code.encode().unwrap()),
            (ACCOUNT_KEY, account.encode().unwrap()),
        ] {
            self.e.put_raw(&key.replace("acme", name), value).await;
        }
    }
}

impl Emergency {
    pub(super) async fn new() -> Self {
        let mut s = SignedIn::new().await;
        s.app = web_app_at(&s.e.st, &s.keys, ORIGIN);
        let mut device = Device::es256();
        let (code, account) = opened(&site(), &mut device, s.e.acme, now());
        let me = Self {
            s,
            device,
            code,
            account,
        };
        me.put_back().await;
        me
    }

    /// Both records as they were when the account was opened.
    async fn put_back(&self) {
        let (code, account) = (self.code.encode().unwrap(), self.account.encode().unwrap());
        self.s.e.put_raw(CODE_KEY, code).await;
        self.s.e.put_raw(ACCOUNT_KEY, account).await;
    }

    /// Makes the operators' code of a recovery the newest, `and` more in the same write.
    pub(super) async fn recover(&self, and: Vec<Operation>) {
        let there = Found::Account(self.stored().await);
        let lasts = EnrolmentCode::DEFAULT_TTL;
        let made = CodeRecord::recovery(self.s.e.acme, Some(&self.code), &there, lasts, now());
        let record = made.unwrap().1.encode().unwrap();
        let code = Operation::Put {
            key: at(CODE_KEY),
            value: record,
        };
        let txn = Transaction::new(Vec::new(), [vec![code], and].concat());
        self.s.e.store.transact(txn).await.unwrap();
    }

    async fn stored(&self) -> Account {
        let value = self.s.e.store.get(&at(ACCOUNT_KEY)).await.unwrap().unwrap();
        Account::decode(self.s.e.acme, &value.value).unwrap()
    }

    /// What `device` answers to a new challenge at `org`.
    async fn answered_at(&self, org: &str, device: &Device) -> Value {
        let uri = CHALLENGE.replace("acme", org);
        let (status, _, v) = self.s.send(page(&uri, json!(null))).await;
        assert_eq!(status, 200, "{v}");
        let told = (v["rp_id"].as_str().unwrap(), v["expires_in"].as_u64());
        assert_eq!(told, ("signin.cloud.internal", Some(60)));
        let asked = Asked {
            options: json!({"publicKey": {"challenge": v["challenge"]}}),
            sealed: v["sealed"].as_str().unwrap().to_owned(),
        };
        handed(&asked.sealed, &device.signed(&asked))
    }

    /// The request that signs in with a new challenge.
    async fn request(&self) -> Request<Body> {
        page(SIGN_IN, self.answered_at("acme", &self.device).await)
    }

    pub(super) async fn sign_in(&self) -> Answered {
        self.s.send(self.request().await).await
    }

    /// The cookie of a new session, which its browser may bind.
    pub(super) async fn cookie(&self) -> String {
        let told = self.sign_in().await;
        assert_eq!(told.0, 201, "{}", told.2);
        assert!(told.1.contains_key(REGISTRATION));
        cookie_of(&told)
    }

    async fn get(&self, uri: &str, cookie: &str) -> Answered {
        let req = cooked("GET", uri, cookie, json!(null));
        self.s.send(req).await
    }

    async fn rows(&self, under: &str) -> usize {
        let (keyspace, path) = under.split_once('/').unwrap();
        let all = torngat_store::Prefix::new(keyspace, path.split('/')).unwrap();
        self.s.e.store.read_prefixes(&[all]).await.unwrap().0.len()
    }
}

/// A passkey of the account signs it in: the session's text is in its cookie alone, it lasts an hour, it
/// may do what the organization's administrator may, and it is recorded that the passkey was used.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_signs_in_with_its_passkey() {
    let m = Emergency::new().await;
    let told = m.sign_in().await;
    let (status, head, v) = &told;
    assert_eq!(*status, 201, "{v}");
    let cookie = cookie_of(&told);
    let secret = cookie.rsplit('.').next().unwrap();
    assert!(v.get("token").is_none() && !v.to_string().contains(secret));
    let set = head[header::SET_COOKIE].to_str().unwrap();
    assert!(set.contains("; HttpOnly"));
    assert_eq!(head[header::CACHE_CONTROL], "no-store");
    let left = v["session"]["expires_in"].as_i64().unwrap();
    assert!((3590..=EMERGENCY_SESSION_LIFE.whole_seconds()).contains(&left));
    let who = |v: &Value| (v["provider"].clone(), v["subject"].clone());
    let itself = (json!("emergency"), json!("account"));
    assert_eq!(who(&v["who"]), itself, "{v}");

    let (status, _, v) = m.get(WHOAMI, &cookie).await;
    assert_eq!((status.as_u16(), who(&v)), (200, itself), "{v}");
    let new = cooked("POST", NEW_NETWORK, &cookie, network());
    let (status, _, v) = m.s.send(new).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(m.rows(USES).await, 1);
    // One that says it is of later, as only another hand writes it, is none.
    let stored = m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().unwrap();
    let mut stored: Value = serde_json::from_slice(&stored.value).unwrap();
    let format = &time::format_description::well_known::Rfc3339;
    let text_of = |at: time::OffsetDateTime| json!(at.format(format).unwrap());
    let (from, minute) = (now(), time::Duration::MINUTE);
    let later = |minutes: i32| text_of(from + minute * minutes);
    for (ahead, status) in [(0, 200), (10, 401)] {
        (stored["create_time"], stored["expire_time"]) = (later(ahead), later(ahead + 60));
        m.s.e.put(SESSION_KEY, stored.clone()).await;
        assert_eq!(m.get(WHOAMI, &cookie).await.0, status, "{ahead}");
    }
    m.s.end().await;
}

/// Tags that cannot be read keep out everybody of the organization but its emergency account, which takes
/// them all off: nobody of the platform is needed. Not while the organization is frozen.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_takes_off_tags_that_cannot_be_read() {
    let m = Emergency::new().await;
    let e = &m.s.e;
    e.grant(&org(), "admin", "ada").await;
    let ada = m.s.signed("ada").await;
    let cookie = m.cookie().await;
    let take_off = async |uri: &str| {
        let req = cooked("DELETE", uri, &cookie, json!(null));
        let (status, _, v) = m.s.send(req).await;
        (status.as_u16(), v)
    };
    for (key, tags) in [
        ("iam/orgs/acme/tags", "/v1/orgs/acme/tagBindings"),
        (
            "iam/orgs/acme/projects/web/tags",
            "/v1/orgs/acme/projects/web/tagBindings",
        ),
    ] {
        let all = format!("{tags}?all=true");
        e.put_raw(key, b"[]".to_vec()).await;
        assert_eq!(m.s.get(NETWORKS, &ada).await.0, 503, "{key}");
        let by_ada = request("DELETE", &all, &ada, json!(null));
        let (status, _, v) = m.s.send(by_ada).await;
        assert!([403, 503].contains(&status.as_u16()), "{status}: {v}");
        let (status, v) = take_off(&format!("{tags}/env")).await;
        let says = v["error"]["message"].as_str().unwrap();
        let who = "emergency account (in `system`, an administrator's key)";
        assert!(status == 400 && says.contains(who), "{v}");

        let freeze = e.freeze_to(&org(), "changes").await;
        assert_eq!(take_off(&all).await.0, 403);
        e.lift(&freeze).await;
        assert_eq!(take_off(&all).await, (200, json!({})));
        assert!(e.store.get(&at(key)).await.unwrap().is_none());
        assert_eq!(m.s.get(NETWORKS, &ada).await.0, 200, "{key}");
    }
    m.s.end().await;
}

/// N1: a stranger is told the same, in the same form, of an organization that is not there, one without
/// such an account, one whose account waits for a recovery's code, and another passkey or signature.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_is_told_the_same_whatever_is_there() {
    let m = Emergency::new().await;
    let mut other = Device::es256();
    other.account = m.device.account.clone();
    let told = async |org: &str, device: &Device| {
        let uri = SIGN_IN.replace("acme", org);
        let answer = m.answered_at(org, device).await;
        let (status, head, v) = m.s.send(page(&uri, answer)).await;
        assert_eq!(status, 401, "{v}");
        (head, v)
    };
    let first = told("nobody", &m.device).await;
    assert_eq!(told("nobody", &other).await, first);
    // The same id with another's signature, and an id that the account has not.
    assert_eq!(told("acme", &other).await, first);
    other.id = vec![7; 32];
    assert_eq!(told("acme", &other).await, first);

    m.recover(Vec::new()).await;
    assert_eq!(told("acme", &m.device).await, first, "blocked");
    m.put_back().await;
    for (key, damaged) in [(ACCOUNT_KEY, true), (ACCOUNT_KEY, false), (CODE_KEY, false)] {
        match damaged {
            true => m.s.e.put_raw(key, b"{}".to_vec()).await,
            false => m.s.e.delete(key).await,
        }
        assert_eq!(told("acme", &m.device).await, first, "{key}");
        m.put_back().await;
    }
    let written = m.rows("iam/orgs/acme/local/emergency").await;
    assert_eq!(written, 1, "the account alone");
    assert_eq!(m.sign_in().await.0, 201);
    m.s.end().await;
}

/// Refused answers count among the refusals of their address, and hold no other back. Challenges do not:
/// they cost no read, and must be had when many ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_strangers_ask_is_bounded_for_each_address() {
    let m = Emergency::new().await;
    let cookie = m.cookie().await;
    let one = an_address();
    let mut two = one.clone();
    two.source = Source::of([192, 0, 2, 2].into());
    let ask = async |by: &Limited, req| m.s.send(sent_from(by, req)).await.0.as_u16();
    for _ in 0..=MAX_REFUSALS {
        assert_eq!(ask(&one, page(CHALLENGE, json!(null))).await, 200);
    }
    let read = || cooked("GET", WHOAMI, &cookie, json!(null));
    assert_eq!(ask(&one, read()).await, 200);

    let wrong = Device::es256();
    for _ in 0..MAX_REFUSALS {
        let answer = m.answered_at("acme", &wrong).await;
        assert_eq!(ask(&one, page(SIGN_IN, answer)).await, 401);
    }
    assert_eq!(ask(&one, m.request().await).await, 429);
    assert_eq!(ask(&one, read()).await, 429);
    assert_eq!(ask(&two, m.request().await).await, 201);
    m.s.end().await;
}

/// No more than so many requests of one address are here at once. Bodies that never end are not among
/// them, and each is ended after 5 seconds; nor is one that is too long.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_has_a_share_of_the_strangers_places() {
    assert_eq!((AT_ONCE, AT_ONCE_EACH), (32, 4));
    let mut m = Emergency::new().await;
    let held = m.s.held_after_reading_of(CODE_KEY);
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let one = an_address();
    let mut two = one.clone();
    two.source = Source::of([192, 0, 2, 2].into());
    let send = |req| tokio::spawn(m.s.app.clone().oneshot(sent_from(&one, req)));
    let began = std::time::Instant::now();
    let entered = Arc::new(tokio::sync::Semaphore::new(0));
    let slow = |_| send(page(SIGN_IN, json!(null)).map(|_| endless(&entered)));
    let slow: Vec<_> = (0..=AT_ONCE_EACH).map(slow).collect();
    let all = entered.acquire_many(AT_ONCE_EACH as u32 + 1);
    drop(tokio::time::timeout(BODY_TIME, all).await.unwrap());
    let here = join_all((0..AT_ONCE_EACH).map(|_| m.request())).await;
    let here: Vec<_> = here.into_iter().map(send).collect();
    held.until_entered(AT_ONCE_EACH).await;
    let ask = async |by, body| m.s.send(sent_from(by, page(CHALLENGE, body))).await.0;
    assert_eq!(ask(&one, json!(null)).await, 503);
    assert_eq!(ask(&two, json!(null)).await, 200);
    assert_eq!(ask(&two, json!("a".repeat(16 << 10))).await, 400);
    held.go.add_permits(1000);
    join_all(here).await;
    assert_eq!(ask(&one, json!(null)).await, 200, "the places came back");
    for one in slow {
        assert_eq!(one.await.unwrap().unwrap().status(), 408);
    }
    let took = began.elapsed();
    assert!(took >= SIGN_IN_BODY_TIME && took < BODY_TIME, "{took:?}");
    m.s.end().await;
}

/// Only the sign-in's pages ask, on the customers' listener for browsers, for an organization of
/// this side; and what else a request brings is not looked at.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sign_in_s_pages_alone_ask() {
    let m = Emergency::new().await;
    let program = "/v1/orgs/acme/emergency:signInProgram";
    for uri in [CHALLENGE, SIGN_IN, program] {
        for origin in [None, Some(APP), Some("https://blog.example")] {
            let (status, _, v) = m.s.send(from(origin, page(uri, json!(null)))).await;
            assert_eq!(status, 403, "{uri} {origin:?}: {v}");
        }
        for other in ["system", "%73ystem", "%61cme"] {
            let uri = uri.replace("acme", other);
            assert_eq!(m.s.send(page(&uri, json!(null))).await.0, 401, "{uri}");
        }
        for elsewhere in [None, Some(Listener::Loopback), Some(Listener::Network)] {
            let mut req = page(uri, json!(null));
            req.extensions_mut().remove::<Listener>();
            elsewhere.map(|l| req.extensions_mut().insert(l));
            assert_eq!(m.s.send(req).await.0, 401, "{elsewhere:?}");
        }
        let bare = customers(&m.s.e.st, &m.s.keys);
        let told = bare.oneshot(page(uri, json!(null))).await.unwrap();
        assert_eq!(told.status(), 401, "no web interface");
    }
    let unknown = page(&format!("{CHALLENGE}?a=b"), json!(null));
    assert_eq!(m.s.send(unknown).await.0, 400);
    let mut req = m.request().await;
    let junk = HeaderValue::from_static("Bearer nothing");
    req.headers_mut().insert(header::AUTHORIZATION, junk);
    assert_eq!(m.s.send(req).await.0, 201);
    m.s.end().await;
}

/// A challenge signs in once, at its own organization, and one of another program helps nobody: it is
/// said that another is needed, which does not count as a refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_challenge_signs_in_once_and_at_its_organization() {
    let m = Emergency::new().await;
    let answer = m.answered_at("acme", &m.device).await;
    let hand_in = async |v: &Value| m.s.send(page(SIGN_IN, v.clone())).await.0.as_u16();
    assert_eq!(hand_in(&answer).await, 201);
    assert_eq!(hand_in(&answer).await, 401);
    let elsewhere = m.answered_at("other", &m.device).await;
    assert_eq!(hand_in(&elsewhere).await, 401);

    let foreign = site().begin_sign_in(m.s.e.acme, now()).unwrap();
    let foreign = handed(&foreign.sealed, &m.device.signed(&foreign));
    let address = an_address();
    for _ in 0..=MAX_REFUSALS {
        let req = sent_from(&address, page(SIGN_IN, foreign.clone()));
        let (status, _, v) = m.s.send(req).await;
        assert_eq!(status, 400, "{v}");
        let said = v["error"]["message"].as_str().unwrap();
        assert!(said.contains("ask for another"), "{said}");
    }
    let mut not_text = answer;
    not_text["signature"] = json!("***");
    assert_eq!(hand_in(&not_text).await, 400);
    m.s.end().await;
}

/// N1: a recovery ends the session at once: its code's record alone for every request from then on, and,
/// as it takes the session's record away too, for a write that was decided before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_ends_the_emergency_session() {
    let m = Emergency::new().await;
    let cookie = m.cookie().await;
    let new = cooked("POST", NEW_NETWORK, &cookie, network());
    assert_eq!(m.s.send(new).await.0, 200);
    let ann = m.s.signed("ann").await;
    let before = m.s.e.store.get(&at(CODE_KEY)).await.unwrap().unwrap().value;
    m.recover(Vec::new()).await;
    let (status, _, v) = m.get(WHOAMI, &cookie).await;
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    assert_eq!(m.get(NETWORKS, &cookie).await.0, 401);
    assert_eq!(m.sign_in().await.0, 401);
    // Nobody else's.
    assert_eq!(m.s.get(WHOAMI, &ann).await.0, 200);

    m.s.e.put_raw(CODE_KEY, before).await;
    let change = cooked("PATCH", NETWORK, &cookie, json!({"labels": {"a": "b"}}));
    let key = at(SESSION_KEY);
    let recovery = async || m.recover(vec![Operation::Delete { key }]).await;
    let (status, v) = m.s.write(change, NETWORK_KEY, recovery).await;
    assert_eq!(status, 401, "{v}");
    m.s.end().await;
}

/// N7: there is one record of a session of the account at most: a new sign-in takes the last one's place,
/// whose cookie is over, and no count of sessions has it. It ends itself as any session does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn there_is_never_more_than_one_emergency_session() {
    let m = Emergency::new().await;
    let (first, second) = (m.cookie().await, m.cookie().await);
    assert_eq!(m.get(WHOAMI, &first).await.0, 401);
    // The first one's end is not the second's.
    let end = |cookie: &str| cooked("DELETE", CURRENT, cookie, json!(null));
    assert_eq!(m.s.send(end(&first)).await.0, 401);
    assert_eq!(m.get(WHOAMI, &second).await.0, 200);
    let count = async || m.s.e.store.get(&at(COUNT_KEY)).await.unwrap().is_some();
    assert_eq!(m.rows("iam/orgs/acme/sessions").await, 0);
    assert!(!count().await);
    let everywhere = m.rows("iam/orgs/acme/local").await;
    assert_eq!(everywhere, 4, "the account, its session and two uses");
    // Not at the place that a person's would have.
    let (_, text) = second.split_once('=').unwrap();
    assert!(m.s.e.store.get(&at(&key_of(text))).await.unwrap().is_none());

    assert_eq!(m.s.send(end(&second)).await.0, 200);
    assert_eq!(m.get(WHOAMI, &second).await.0, 401);
    assert!(m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().is_none());
    assert!(!count().await);
    m.s.end().await;
}

/// What others change in the organization while a passkey is checked does not stop the sign-in, whose
/// challenge is used up; a change of the account or of its code does, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_in_is_written_only_over_the_records_it_was_checked_against() {
    let mut m = Emergency::new().await;
    let held = m.s.held_after_reading_of(CODE_KEY);
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    // The answer to a sign-in with a write of `key`, as it is, between its first read and its write.
    let during = async |key: Key| {
        let before = held.entered.load(Ordering::SeqCst);
        let req = m.request().await;
        let meanwhile = async {
            held.until_entered(before + 1).await;
            let value = m.s.e.store.get(&key).await.unwrap().unwrap().value;
            let put = (m.s.e.store).put(key.clone(), value, Precondition::None);
            put.await.unwrap();
            held.go.add_permits(2);
        };
        let (told, ()) = tokio::join!(m.s.send(req), meanwhile);
        assert_eq!(held.entered.load(Ordering::SeqCst), before + 2);
        told
    };
    let (status, _, v) = during(state_key(&org()).unwrap()).await;
    assert_eq!(status, 201, "{v}");
    m.s.e.delete(SESSION_KEY).await;
    for key in [ACCOUNT_KEY, CODE_KEY] {
        let (status, _, v) = during(at(key)).await;
        assert_eq!(status, 400, "{key}: {v}");
        assert!(m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().is_none());
    }
    assert_eq!(m.rows(USES).await, 1);

    // One of another program costs no read.
    let foreign = site().begin_sign_in(m.s.e.acme, now()).unwrap();
    let foreign = handed(&foreign.sealed, &m.device.signed(&foreign));
    let before = held.entered.load(Ordering::SeqCst);
    held.go.add_permits(1);
    assert_eq!(m.s.send(page(SIGN_IN, foreign)).await.0, 400);
    assert_eq!(held.entered.load(Ordering::SeqCst), before);
    m.s.end().await;
}

/// A counter that went back is recorded once, and signs nobody in; the passkey stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_counter_that_went_back_is_recorded() {
    let mut m = Emergency::new().await;
    m.device.counter = 5;
    assert_eq!(m.sign_in().await.0, 201);
    m.device.counter = 3;
    for _ in 0..3 {
        assert_eq!(m.sign_in().await.0, 401);
    }
    assert_eq!(m.rows(USES).await, 2, "the sign-in, and the counter once");
    m.device.counter = 6;
    assert_eq!(m.sign_in().await.0, 201);
    m.s.end().await;
}

/// It is recorded also when somebody changes something in the organization meanwhile, which has nothing to do
/// with it; what changes the account itself is the newer word.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_counter_that_went_back_is_recorded_beside_another_change() {
    let state = state_key(&org()).unwrap();
    for (changed, uses) in [(state.as_str(), 2), (ACCOUNT_KEY, 1)] {
        let mut m = Emergency::new().await;
        m.device.counter = 5;
        assert_eq!(m.sign_in().await.0, 201);
        m.device.counter = 3;
        let held = m.s.held_after_reading_of(ACCOUNT_KEY);
        m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
        let changes = async {
            held.until_entered(1).await;
            let as_it_is = m.s.e.raw(changed).await.value;
            m.s.e.put_raw(changed, as_it_is).await;
            held.go.add_permits(1000);
        };
        let (told, ()) = tokio::join!(m.sign_in(), changes);
        assert_eq!(told.0, 401, "{}", told.2);
        assert_eq!(m.rows(USES).await, uses, "{changed}");
        m.s.end().await;
    }
}

/// A full or frozen organization, or one without its provider, does not keep the account out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn neither_a_freeze_nor_a_full_organization_keeps_the_account_out() {
    let m = Emergency::new().await;
    let full = json!({"v": 1, "sessions": MAX_SESSIONS});
    m.s.e.put(COUNT_KEY, full).await;
    m.s.e.delete(IDP_KEY).await;
    m.s.e.freeze_to(&org(), "stopped").await;
    let cookie = m.cookie().await;
    assert_eq!(m.get(NETWORKS, &cookie).await.0, 200);
    let new = cooked("POST", NEW_NETWORK, &cookie, network());
    assert_eq!(m.s.send(new).await.0, 403, "a freeze holds for it");
    m.s.end().await;
}

/// #559: it is for its own organization alone: it goes to no other, though both agree, and is told what
/// anybody is who may not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_visits_nobody() {
    let m = Emergency::new().await;
    testing::write_project(&m.s.e.store, "partner", "web").await;
    for (one, other, says) in [
        ("acme", "partner", (false, true)),
        ("partner", "acme", (true, false)),
    ] {
        let uri = format!("/v1/orgs/{one}/outsideOrganizations/{other}");
        let says = json!({"lets_in": says.0, "lets_out": says.1});
        m.s.e.done("PUT", &uri, says).await;
    }
    let cookie = m.cookie().await;
    let ask = async |to: &str| {
        let body = json!({"organization": to});
        let asked = cooked("POST", "/v1/orgs/acme/visits", &cookie, body);
        let (status, _, v) = m.s.send(asked).await;
        (status.as_u16(), v)
    };
    let nowhere = ask("nowhere").await;
    assert_eq!(nowhere.0, 403, "{}", nowhere.1);
    assert_eq!(ask("partner").await, nowhere);
    m.s.end().await;
}

/// #557: it signed in with no provider, so it stops one and is not asked first, stays signed in, and
/// starts it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_stops_and_starts_a_provider_unasked() {
    let m = Emergency::new().await;
    let cookie = m.cookie().await;
    let send = async |verb: &str, body: Value| {
        let uri = format!("/v1/orgs/acme/identityProviders/idp:{verb}");
        let (status, _, v) = m.s.send(cooked("POST", &uri, &cookie, body)).await;
        assert_eq!(status, 200, "{verb}: {v}");
        v
    };
    let stopped = send("disable", json!({})).await;
    assert_eq!(stopped["spec"]["disabled"], true);
    // As when a minute went by: a provider is not started sooner after a stop.
    let earlier = |r: &mut Value| r["status"]["keys_time"] = json!("2026-01-01T00:00:00Z");
    m.s.change(earlier).await;
    let (status, _, read) = m.get(PROVIDER, &cookie).await;
    assert_eq!(status, 200, "{read}");
    let etag = &read["metadata"]["etag"];
    let started = send("enable", json!({ "etag": etag })).await;
    assert_eq!(started["spec"]["disabled"], false);
    m.s.end().await;
}

/// A provider whose record cannot be read keeps everybody else of the organization out, and an
/// administrator's key does nothing there (Q839): the emergency account deletes it, by the etag that the
/// refusal gives.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_deletes_a_provider_that_cannot_be_read() {
    let m = Emergency::new().await;
    m.s.e.grant(&org(), "admin", "ada").await;
    let ada = m.s.signed("ada").await;
    let cookie = m.cookie().await;
    let damage = |r: &mut Value| r["spec"]["issuer"] = json!("not an address");
    m.s.change(damage).await;
    assert_eq!(m.s.get(NETWORKS, &ada).await.0, 503);
    assert_eq!(m.get(PROVIDER, &cookie).await.0, 503);
    let delete = async |uri: &str| {
        let (status, _, v) = m.s.send(cooked("DELETE", uri, &cookie, json!(null))).await;
        (status.as_u16(), v)
    };
    let (status, v) = delete(PROVIDER).await;
    assert_eq!(status, 400, "{v}");
    let says = v["error"]["message"].as_str().unwrap();
    let etag = says.split("send the etag ").nth(1).unwrap();
    let uri = format!("{PROVIDER}?etag={}", etag.replace('"', "%22"));
    assert_eq!(delete(&uri).await, (200, json!({})));
    assert!(m.s.e.store.get(&at(IDP_KEY)).await.unwrap().is_none());
    assert_eq!(m.get(WHOAMI, &cookie).await.0, 200);
    m.s.end().await;
}

/// A role with a permission that is not known here is given by nobody of an organization, its emergency
/// account neither, which can take that permission out and give it then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_repairs_a_role_before_it_gives_it() {
    let m = Emergency::new().await;
    let with_more = [READS, &["network.networks.dance"]].concat();
    m.s.e.role("ops", 1, &with_more).await;
    let cookie = m.cookie().await;
    let send = async |method: &str, uri: &str, body: Value| {
        let (status, _, v) = m.s.send(cooked(method, uri, &cookie, body)).await;
        (status.as_u16(), v)
    };
    let give = || send("POST", ACME, give_own("ops", "ann"));
    let (status, v) = give().await;
    assert_eq!(status, 400, "{v}");
    assert!(
        enrolment::why(&v).contains("once that permission is taken out of it"),
        "{v}"
    );
    let without = json!({"permissions": READS});
    let (status, v) = send("PATCH", "/v1/orgs/acme/roles/ops", without).await;
    assert_eq!(status, 200, "{v}");
    let (status, v) = give().await;
    assert_eq!(status, 200, "{v}");
    m.s.end().await;
}

/// #556: under a freeze of either level the account stops each way in that it does not trust: it disables a
/// provider and a service account, and deletes the agreement by which guests come. It gives nobody a role.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_stops_every_way_in_under_a_freeze() {
    const ACCOUNT: &str = "/v1/orgs/acme/serviceAccounts/app";
    const AGREED: &str = "/v1/orgs/acme/outsideOrganizations";
    for level in LEVELS {
        let m = Emergency::new().await;
        testing::write_project(&m.s.e.store, "partner", "web").await;
        let partner = format!("{AGREED}/partner");
        let new = "/v1/orgs/acme/serviceAccounts?service_account_id=app";
        m.s.e.done("POST", new, json!({})).await;
        let says = json!({"lets_in": true, "lets_out": false});
        m.s.e.done("PUT", &partner, says).await;
        m.s.e.freeze_to(&org(), level).await;

        let cookie = m.cookie().await;
        let ask = async |method: &str, uri: &str, body: Value| {
            let (status, _, v) = m.s.send(cooked(method, uri, &cookie, body)).await;
            (status.as_u16(), v)
        };
        let ok = async |method: &str, uri: &str, body: Value| {
            let (status, v) = ask(method, uri, body).await;
            assert_eq!(status, 200, "{level} {method} {uri}: {v}");
            v
        };
        ok("POST", &format!("{PROVIDER}:disable"), json!({})).await;
        ok("PATCH", ACCOUNT, json!({"spec": {"disabled": true}})).await;
        let agreed = ok("GET", AGREED, json!(null)).await;
        assert_eq!(agreed["items"].as_array().unwrap().len(), 1, "{agreed}");
        ok("DELETE", &partner, json!({})).await;

        for uri in [PROVIDER, ACCOUNT] {
            let v = ok("GET", uri, json!(null)).await;
            assert_eq!(v["spec"]["disabled"], true, "{level} {uri}: {v}");
        }
        assert_eq!(ask("GET", &partner, json!(null)).await.0, 404, "{level}");
        let ann = json!({"kind": "user", "provider": "idp", "id": "ann"});
        let admin = json!({"spec": {"role": "admin", "principal": ann}});
        let (status, v) = ask("POST", "/v1/orgs/acme/roleBindings", admin).await;
        assert_eq!(status, 403, "{level}: {v}");
        m.s.end().await;
    }
}

/// N2: the log says which organization, session and address, and nothing of the secret, the challenge or
/// the answer; nor of a refused one.
#[tokio::test]
async fn an_emergency_sign_in_is_logged_without_its_secrets() {
    let m = Emergency::new().await;
    let (_set, lines) = crate::places::tests::logged("");
    let answer = m.answered_at("acme", &m.device).await;
    let told = m.s.send(page(SIGN_IN, answer.clone())).await;
    assert_eq!(told.0, 201);
    let again = m.s.send(page(SIGN_IN, answer.clone())).await;
    assert_eq!(again.0, 401);
    let lines = lines();
    let line = |what: &str| lines.iter().find(|l| l.contains(what)).cloned().unwrap();
    let id = told.2["session"]["id"].as_str().unwrap();
    let signed_in = line("the emergency account of an organization signed in");
    assert!(signed_in.contains(id) && signed_in.contains("acme"));
    assert!(line("was refused").contains("Challenge"));
    let cookie = cookie_of(&told);
    let (_, secret) = cookie.split_once('=').unwrap();
    let hash = SessionToken::parse(secret).unwrap().secret_sha256();
    let secret = secret.rsplit('.').next().unwrap();
    let mut never = vec![secret, &hash];
    let parts = answer.as_object().unwrap().values();
    never.extend(parts.filter_map(Value::as_str));
    let all = lines.join("\n");
    for never in never {
        assert!(!all.contains(never), "{never} in {all}");
    }
    m.s.end().await;
}

/// The emergency account asks for no role, as no eligibility names it and it has all; as an administrator it
/// cancels a request, which says that it was the account and not a person.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_asks_for_no_role_and_cancels() {
    const REQUESTS: &str = "/v1/orgs/acme/accessRequests";
    let m = Emergency::new().await;
    let named = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
    let body = json!({"node": {"kind": "organization", "org": "acme"}, "spec": {
        "role": "viewer", "principal": named("ann"), "max_seconds": 3600, "approvers": [named("bob")],
    }});
    let uri = "/v1/orgs/acme/eligibilities";
    let by = m.s.e.done("POST", uri, body).await;
    let asked = json!({"eligibility": by["metadata"]["uid"], "reason": "the disk is full"});
    let cookie = m.cookie().await;
    let ask = cooked("POST", REQUESTS, &cookie, asked.clone());
    let (status, _, v) = m.s.send(ask).await;
    assert_eq!(status, 403, "{v}");
    let ann = m.s.signed("ann").await;
    let (status, _, made) = m.s.send(request("POST", REQUESTS, &ann, asked)).await;
    assert_eq!(status, 200, "{made}");
    let one = format!("{REQUESTS}/{}:cancel", made["uid"].as_str().unwrap());
    let (status, _, v) = m.s.send(cooked("POST", &one, &cookie, json!({}))).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["ended"]["who"], json!({"kind": "emergency_account"}));
    assert_eq!(v["ended"]["cause"], "cancelled");
    m.s.end().await;
}

/// The emergency account answers the platform's support, as when nobody else can sign in: it denies one
/// request and approves another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_answers_support() {
    const ASKS: &str = "/v1/platform/organizations/acme/accessRequests";
    let m = Emergency::new().await;
    let cookie = m.cookie().await;
    for (how, says) in [("deny", "/ended/who"), ("approve", "/approved/who")] {
        let body = json!({"role": "editor", "reason": "nobody can sign in"});
        let made = m.s.e.done("POST", ASKS, body).await;
        let uri = format!(
            "/v1/orgs/acme/accessRequests/{}:{how}",
            made["uid"].as_str().unwrap()
        );
        let (status, _, v) = m.s.send(cooked("POST", &uri, &cookie, json!({}))).await;
        assert_eq!(status, 200, "{how}: {v}");
        let who = v.pointer(says).unwrap();
        assert_eq!(*who, json!({"kind": "emergency_account"}), "{how}");
    }
    m.s.end().await;
}

/// The emergency account ends a role that an approval gave, as an administrator does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_revokes_a_role_for_a_time() {
    const REQUESTS: &str = "/v1/orgs/acme/accessRequests";
    let m = Emergency::new().await;
    let named = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
    let body = json!({"node": {"kind": "organization", "org": "acme"}, "spec": {
        "role": "viewer", "principal": named("ann"), "max_seconds": 3600, "approvers": [named("bob")],
    }});
    let uri = "/v1/orgs/acme/eligibilities";
    let by = m.s.e.done("POST", uri, body).await;
    let asked = json!({"eligibility": by["metadata"]["uid"], "reason": "the disk is full"});
    let ann = m.s.signed("ann").await;
    let (_, _, made) = m.s.send(request("POST", REQUESTS, &ann, asked)).await;
    let one = |how: &str| format!("{REQUESTS}/{}:{how}", made["uid"].as_str().unwrap());
    let bob = m.s.signed("bob").await;
    let approve = request("POST", &one("approve"), &bob, json!({}));
    let (status, _, given) = m.s.send(approve).await;
    assert_eq!(status, 200, "{given}");
    let binding = given["approved"]["binding"].as_str().unwrap();
    let binding = at(&format!("iam/orgs/acme/bindings/{binding}"));
    assert!(m.s.e.store.get(&binding).await.unwrap().is_some());
    let cookie = m.cookie().await;
    let revoke = cooked("POST", &one("revoke"), &cookie, json!({}));
    let (status, _, v) = m.s.send(revoke).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["ended"]["who"], json!({"kind": "emergency_account"}));
    assert!(m.s.e.store.get(&binding).await.unwrap().is_none());
    m.s.end().await;
}

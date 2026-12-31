//! The sign-in of a program on the person's computer (`crate::auth::passkey::program`): the code by a
//! page, and the session by the program.

use sha2::{Digest as _, Sha256};

use super::enrolment::new_answer;
use super::*;
use crate::tokens::StrangerAsks;

const LET_IN: &str = "/v1/orgs/acme/passkeys:signInProgram";
const REDEEM: &str = "/v1/orgs/acme/passkeys:redeem";
const REMOVE: &str = "/v1/orgs/acme/superAdmin:removePasskey";

/// What the page has a challenge asked for with, of a program that has `secret`.
fn for_a_program(secret: &str) -> String {
    let hash = text(&Sha256::digest(secret));
    format!("{CHALLENGE}?purpose=program&program={hash}")
}

/// `req` on the controller's own address.
fn at_loopback(mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut().insert(Listener::Loopback);
    req
}

/// The program's request for its session.
fn redeems(code: &str, secret: &str) -> Request<Body> {
    let body = json!({"code": code, "secret": secret});
    let mut req = request("POST", REDEEM, "", body);
    req.headers_mut().remove(header::AUTHORIZATION);
    req
}

impl SuperAdmin {
    /// What the account's device answers for the program that has [`SECRET`].
    async fn answers_for_it(&self) -> Value {
        let (status, _, v) = self.s.send(page(&for_a_program(SECRET), json!(null))).await;
        assert_eq!(status, 200, "{v}");
        new_answer(&self.device, &v)
    }

    /// The code that the page is given for that program.
    pub(super) async fn given(&self) -> String {
        let answer = self.answers_for_it().await;
        let (status, head, v) = self.s.send(page(LET_IN, answer)).await;
        assert_eq!((status.as_u16(), &v["expires_in"]), (200, &json!(60)));
        assert!(head.get(header::SET_COOKIE).is_none());
        let told = v.as_object().unwrap().keys();
        assert_eq!(told.collect::<Vec<_>>(), ["code", "expires_in"]);
        v["code"].as_str().unwrap().to_owned()
    }

    async fn redeem(&self, code: &str) -> Answered {
        self.s.send(redeems(code, SECRET)).await
    }

    async fn is_refused(&self, code: &str, why: &str) {
        let (status, head, v) = self.redeem(code).await;
        assert_eq!(status, 401, "{why}: {v}");
        assert!(head.get(header::SET_COOKIE).is_none());
    }

    /// The token of a program that signed in.
    async fn program(&self) -> String {
        let (status, head, v) = self.redeem(&self.given().await).await;
        assert_eq!(status, 201, "{v}");
        assert!(!head.contains_key(REGISTRATION), "it is no browser's");
        v["token"].as_str().unwrap().to_owned()
    }
}

/// The code gives a session once, to who has the secret it was made for, on the listener for programs: a
/// bearer, for the hour that the account has always, whatever the organization says of its people's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_redeems_once_with_its_secret_alone() {
    let m = SuperAdmin::new().await;
    let short = json!({"spec": {"cli_session_seconds": 900}});
    assert_eq!(m.s.e.by_key("PATCH", "/v1/orgs/acme", short).await.0, 200);
    let code = m.given().await;
    assert!(m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().is_none());

    let other = text(&[7; 32]);
    for (secret, why) in [(&*other, "another's"), ("", "none"), (&code, "the code")] {
        let told = m.s.send(redeems(&code, secret)).await;
        assert_eq!(told.0, 401, "{why}");
    }
    let elsewhere = redeems(&code, SECRET);
    assert_eq!(m.s.send(from(Some(ORIGIN), elsewhere)).await.0, 401);
    let told = m.s.send(at_loopback(redeems(&code, SECRET))).await;
    assert_eq!(told.0, 401, "loopback");
    let other = REDEEM.replace("acme", "other");
    let mut at_another = redeems(&code, SECRET);
    *at_another.uri_mut() = other.parse().unwrap();
    assert_eq!(m.s.send(at_another).await.0, 401);

    let (status, head, v) = m.redeem(&code).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(head[header::CACHE_CONTROL], "no-store");
    let left = v["session"]["expires_in"].as_i64().unwrap();
    assert!((3590..=SUPER_ADMIN_SESSION_LIFE.whole_seconds()).contains(&left));
    let session = &v["session"];
    let kind = (&session["client"], session.get("renewable_until"));
    assert_eq!(kind, (&json!("cli"), None));
    assert_eq!(v["who"]["provider"], "super-admin");
    assert_eq!(m.stored().await.uses(), 2, "shown, and signed in");
    assert_eq!(m.rows(USES).await, 2);

    let token = v["token"].as_str().unwrap();
    assert_eq!(m.s.get(WHOAMI, token).await.0, 200);
    m.is_refused(&code, "twice").await;
    assert_eq!(m.s.get(WHOAMI, token).await.0, 200, "it stays");
    // Nor when that session is over: nothing but the account's record says that the code was used.
    let end = request("DELETE", CURRENT, token, json!(null));
    assert_eq!(m.s.send(end).await.0, 200);
    m.is_refused(&code, "after its session").await;
    // The seal is of one program: of another, or the same after a restart, it is none.
    let code = m.given().await;
    let again = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let told = again.oneshot(redeems(&code, SECRET)).await.unwrap();
    assert_eq!(told.status(), 401);
    assert_eq!(m.redeem(&code).await.0, 201);
    m.s.end().await;
}

/// What `torngat login --super-admin` asks before it opens a browser, with no code: `400` where a program can
/// be let in, `401` where none is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_no_code_tells_where_a_program_is_let_in() {
    let m = SuperAdmin::new().await;
    let no_code = || {
        let mut req = request("POST", REDEEM, "", json!({}));
        req.headers_mut().remove(header::AUTHORIZATION);
        req
    };
    assert_eq!(m.s.send(no_code()).await.0, 400);
    assert_eq!(m.s.send(at_loopback(no_code())).await.0, 401);
    assert_eq!(m.s.send(from(Some(ORIGIN), no_code())).await.0, 401);
    m.s.end().await;
}

/// Of two requests with one code that both read the account before either wrote, one gives a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_redeemed_twice_at_once_gives_one_session() {
    let mut m = SuperAdmin::new().await;
    let held = m.s.held_after_reading_of(CODE_KEY);
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    held.go.add_permits(1);
    let code = m.given().await;
    let before = held.entered.load(Ordering::SeqCst);
    let both = async {
        held.until_entered(before + 2).await;
        held.go.add_permits(1000);
    };
    let (one, two, ()) = tokio::join!(m.redeem(&code), m.redeem(&code), both);
    let mut told = [one.0.as_u16(), two.0.as_u16()];
    told.sort_unstable();
    assert_eq!(told, [201, 401], "{} {}", one.2, two.2);
    let made = if one.0 == 201 { one.2 } else { two.2 };
    let token = made["token"].as_str().unwrap();
    assert_eq!(m.s.get(WHOAMI, token).await.0, 200);
    assert_eq!(m.stored().await.uses(), 2);
    m.s.end().await;
}

/// What happens to the account between the passkey and the program's request ends the code: a recovery, a
/// passkey that is removed, another sign-in. A suspension does not, as it lets the account sign in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_between_passkey_and_redeem_refuses() {
    let m = SuperAdmin::new().await;
    let code = m.given().await;
    m.recover(Vec::new()).await;
    m.is_refused(&code, "a recovery").await;
    assert!(m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().is_none());
    m.put_back().await;

    let code = m.given().await;
    assert_eq!(m.sign_in().await.0, 201);
    m.is_refused(&code, "a sign-in since").await;

    let code = m.given().await;
    let (mut account, mut other) = (m.stored().await, Device::es256());
    other.id = vec![7; 32];
    let more = torngat_accounts::testing::passkey(&site(), &other);
    account = account.added(more, "safe", now()).unwrap().0;
    m.s.e.put_raw(ACCOUNT_KEY, account.encode().unwrap()).await;
    m.is_refused(&code, "one more passkey").await;
    let code = m.given().await;
    let remove = json!({"name": "blue key"});
    let removed = m.s.e.call(Roles::default(), "POST", REMOVE, remove).await;
    assert_eq!(removed.0, 200);
    m.is_refused(&code, "its passkey is gone").await;
    m.put_back().await;

    let code = m.given().await;
    m.s.e.suspension_to(&org(), "stopped").await;
    assert_eq!(m.redeem(&code).await.0, 201);
    m.s.end().await;
}

/// The program's session is a bearer on its own listener and never a cookie, a browser's the reverse; and
/// there is one of the account at most, whichever way it signed in last.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_s_session_is_no_cookie() {
    let m = SuperAdmin::new().await;
    let browser = m.cookie().await;
    let token = m.program().await;
    assert_eq!(m.get(WHOAMI, &browser).await.0, 401, "its place is taken");
    let (name, _) = browser.split_once('=').unwrap();
    let as_a_cookie = format!("{name}={token}");
    assert_eq!(m.get(WHOAMI, &as_a_cookie).await.0, 401);
    let made =
        m.s.send(request("POST", NEW_NETWORK, &token, network()))
            .await;
    assert_eq!(made.0, 200, "{}", made.2);

    let browser = m.cookie().await;
    assert_eq!(m.s.get(WHOAMI, &token).await.0, 401);
    let (_, text) = browser.split_once('=').unwrap();
    assert_eq!(m.s.get(WHOAMI, text).await.0, 401);
    assert_eq!(m.get(WHOAMI, &browser).await.0, 200);
    m.s.end().await;
}

/// An answer for a browser gives a program no code, one for a program no session of a browser and no
/// enrolment; and a challenge for a program needs that program's hash, which is for no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_for_the_browser_is_no_good_for_a_program() {
    let m = SuperAdmin::new().await;
    let before = m.s.e.store.export().await.unwrap();
    let answer = m.answered_at("acme", &m.device).await;
    assert_eq!(m.s.send(page(LET_IN, answer)).await.0, 401);
    let answer = m.answers_for_it().await;
    assert_eq!(m.s.send(page(SIGN_IN, answer)).await.0, 401);
    let begins = json!({"answer": m.answers_for_it().await});
    assert_eq!(m.step("acme", "beginEnrolment", begins).await.0, 401);
    // Nor is what a challenge is sealed in a code.
    let sealed = m.answers_for_it().await["sealed"].clone();
    m.is_refused(sealed.as_str().unwrap(), "a challenge").await;

    let hash = text(&[7; 32]);
    for query in [
        "purpose=program".to_owned(),
        format!("program={hash}"),
        format!("purpose=enrolment&program={hash}"),
        format!("purpose=program&program={}", text(&[7; 31])),
        "purpose=program&program=***".to_owned(),
    ] {
        let uri = format!("{CHALLENGE}?{query}");
        let (status, _, v) = m.s.send(page(&uri, json!(null))).await;
        assert_eq!(status, 400, "{query}: {v}");
    }
    assert_eq!(m.s.e.store.export().await.unwrap(), before);
    m.s.end().await;
}

/// #559: a program's session of the account goes to no other organization either, though both agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_s_super_admin_session_switches_nobody() {
    let m = SuperAdmin::new().await;
    testing::write_project(&m.s.e.store, "partner", "web").await;
    for (one, other, says) in [
        ("acme", "partner", (false, true)),
        ("partner", "acme", (true, false)),
    ] {
        let uri = format!("/v1/orgs/{one}/externalOrganizations/{other}");
        let says = json!({"inbound_access": says.0, "outbound_access": says.1});
        m.s.e.done("PUT", &uri, says).await;
    }
    let token = m.program().await;
    let body = json!({"organization": "partner"});
    let asked = request("POST", "/v1/orgs/acme/sessions:switch", &token, body);
    assert_eq!(m.s.send(asked).await.0, 403);
    m.s.end().await;
}

/// A code that does not hold counts as a refusal of its address, and those who come with one take no place
/// of those who sign in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn codes_that_do_not_hold_are_bounded_for_each_address() {
    let m = SuperAdmin::new().await;
    let one = an_address();
    let ask = async |req| m.s.send(sent_from(&one, req)).await.0.as_u16();
    for _ in 0..MAX_REFUSALS {
        assert_eq!(ask(redeems("a.b", SECRET)).await, 401);
    }
    let code = m.given().await;
    assert_eq!(ask(redeems(&code, SECRET)).await, 429);
    assert_eq!(m.redeem(&code).await.0, 201);

    let all = SignIn::new(m.s.keys.clone());
    let from_one = all.asked_from(Some(Source::of([192, 0, 2, 1].into())));
    let mut held = Vec::new();
    for _ in 0..AT_ONCE_EACH {
        held.extend(from_one.stranger(StrangerAsks::WithAProgramsCode));
    }
    assert_eq!(held.len(), AT_ONCE_EACH);
    assert!(from_one.stranger(StrangerAsks::WithAProgramsCode).is_none());
    assert!(from_one.stranger(StrangerAsks::ToSignIn).is_some());
    m.s.end().await;
}

/// The log has the organization, the session and its client, and neither the code nor the secret nor the
/// token.
#[tokio::test]
async fn a_program_s_sign_in_is_logged_without_its_secrets() {
    let m = SuperAdmin::new().await;
    let (_set, lines) = crate::places::tests::logged("");
    let code = m.given().await;
    let (status, _, v) = m.redeem(&code).await;
    assert_eq!(status, 201, "{v}");
    m.is_refused(&code, "twice").await;
    let all = lines().join("\n");
    let id = v["session"]["id"].as_str().unwrap();
    assert!(all.contains("was used to sign a program in"), "{all}");
    assert!(all.contains(id) && all.contains("client=\"cli\""), "{all}");
    let secret = v["token"].as_str().unwrap().rsplit('.').next().unwrap();
    for never in [&*code, SECRET, secret] {
        assert!(!all.contains(never), "{never} in {all}");
    }
    m.s.end().await;
}

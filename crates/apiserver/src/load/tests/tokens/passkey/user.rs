//! The sign-in, the enrolment and a program's session of a local user (`crate::auth::passkey::user`), and
//! what comes between a read of the user and the write that rests on it.

use sha2::{Digest as _, Sha256};
use torngat_accounts::User as LocalUser;

use super::super::super::troubleshoot::{CREATE, LIST, question};
use super::super::local::local;
use super::super::users::{ANN, NEW_ANN, USERS, key_of as at_user, uid_of};
use super::enrolment::{made, new_answer, why};
use super::passkeys::device;
use super::*;
use crate::auth::exchange::KEPT_FOR_ROLES;
use crate::tenancy::delete::suspension_key;

const SESSIONS: &str = "iam/orgs/acme/sessions";
const ON_WEB: &str = super::super::super::grants::WEB;

/// A local user with a passkey.
struct Ann {
    uid: Uuid,
    device: Device,
}

/// What a page or a program sends for a local user of `org`.
fn of_user(org: &str, act: &str, body: Value) -> Request<Body> {
    page(
        &format!("/v1/orgs/{org}/emergency:{act}?account=user"),
        body,
    )
}

/// `body` of the enrolment with the `code` of the user `name`.
fn with_code(mut body: Value, name: &str, code: &str) -> Value {
    (body["user"], body["code"]) = (json!(name), json!(code));
    body
}

/// `body` of an enrolment that a passkey began.
fn without_code(mut body: Value) -> Value {
    body.as_object_mut().unwrap().remove("code");
    body
}

fn redeems(code: &str) -> Request<Body> {
    let uri = "/v1/orgs/acme/passkeys:redeem?account=user";
    let mut req = request("POST", uri, "", json!({"code": code, "secret": SECRET}));
    req.headers_mut().remove(header::AUTHORIZATION);
    req
}

/// The device `id`, that says it is of the user `uid`.
fn device_of(id: u8, uid: Uuid) -> Device {
    let mut device = device(id);
    device.account = uid.as_bytes().to_vec();
    device
}

impl SuperAdmin {
    /// With a session of `ada`, who is `admin`.
    async fn with_ada() -> (Self, String) {
        let m = Self::new().await;
        m.s.e.grant(&org(), "admin", "ada").await;
        let ada = m.s.signed("ada").await;
        (m, ada)
    }

    async fn user_step(&self, act: &str, body: Value) -> (u16, Value) {
        let (status, _, v) = self.s.send(of_user("acme", act, body)).await;
        (status.as_u16(), v)
    }

    /// What `device` answers to a new challenge for a user of `org`, asked for with `more`.
    async fn user_answers(&self, org: &str, device: &Device, more: &str) -> Value {
        let uri = format!("/v1/orgs/{org}/passkeys:challenge?account=user{more}");
        let (status, _, v) = self.s.send(page(&uri, json!(null))).await;
        assert_eq!(status, 200, "{v}");
        new_answer(device, &v)
    }

    async fn user_signs_in(&self, device: &Device) -> Answered {
        let answer = self.user_answers("acme", device, "").await;
        self.s.send(of_user("acme", "signIn", answer)).await
    }

    /// The request that confirms a passkey of `device` with the `code` of the user `name`.
    async fn user_until_confirmed(&self, name: &str, code: &str, device: &mut Device) -> Value {
        let begin = with_code(json!({}), name, code);
        let (status, v) = self.user_step("beginEnrolment", begin).await;
        assert_eq!(status, 200, "{v}");
        let body = with_code(made(device, code, &v), name, code);
        let (status, v) = self.user_step("enrol", body).await;
        assert_eq!(status, 200, "{v}");
        let body = json!({"name": "laptop", "answer": new_answer(device, &v)});
        with_code(body, name, code)
    }

    /// The request that confirms one more passkey, `new`, after `by` was shown.
    async fn user_until_added(&self, by: &Device, new: &mut Device) -> Value {
        let answer = self.user_answers("acme", by, "&purpose=enrolment").await;
        let begin = json!({"answer": answer});
        let (status, v) = self.user_step("beginEnrolment", begin).await;
        assert_eq!(status, 200, "{v}");
        let body = without_code(made(new, "", &v));
        let (status, v) = self.user_step("enrol", body).await;
        assert_eq!(status, 200, "{v}");
        json!({"name": "phone", "answer": new_answer(new, &v)})
    }

    /// The code for the program that has [`SECRET`], by the user's `device`.
    async fn user_given(&self, device: &Device) -> String {
        let hash = text(&Sha256::digest(SECRET));
        let of_program = format!("&purpose=program&program={hash}");
        let answer = self.user_answers("acme", device, &of_program).await;
        let (status, v) = self.user_step("signInProgram", answer).await;
        assert_eq!(status, 200, "{v}");
        v["code"].as_str().unwrap().to_owned()
    }

    /// The user at `new`, created by `ada`: their uid and their code.
    async fn created(&self, ada: &str, new: &str) -> (Uuid, String) {
        let made = self.s.does(ada, "POST", new, json!({})).await;
        (
            uid_of(&made["user"]),
            made["code"].as_str().unwrap().to_owned(),
        )
    }

    /// Ann, with the passkey `id`.
    async fn ann(&self, ada: &str, id: u8) -> Ann {
        let (uid, code) = self.created(ada, NEW_ANN).await;
        let mut device = device(id);
        let last = self.user_until_confirmed("ann", &code, &mut device).await;
        assert_eq!(self.user_step("confirmEnrolment", last).await.0, 200);
        Ann { uid, device }
    }

    /// The request of the last `step` of Ann, just `made`, by `device`: all that comes before it is done.
    async fn last_of(&self, step: &str, made: &Value, device: &mut Device) -> Request<Body> {
        let code = made["code"].as_str().unwrap();
        let last = self.user_until_confirmed("ann", code, device).await;
        let last = of_user("acme", "confirmEnrolment", last);
        if step == "enrol with a code" {
            return last;
        }
        assert_eq!(self.s.send(last).await.0, 200, "{step}");
        match step {
            "show for another" => {
                let answer = self.user_answers("acme", device, "&purpose=enrolment");
                of_user("acme", "beginEnrolment", json!({"answer": answer.await}))
            }
            "add" => {
                let body = self
                    .user_until_added(device, &mut passkeys::device(3))
                    .await;
                of_user("acme", "confirmEnrolment", body)
            }
            "sign in" => of_user(
                "acme",
                "signIn",
                self.user_answers("acme", device, "").await,
            ),
            _ => {
                assert_eq!(step, "redeem");
                redeems(&self.user_given(device).await)
            }
        }
    }

    /// Takes away all that is stored of local users.
    async fn without_users(&self) {
        for (key, _) in self.of_users().await {
            self.s.e.delete(key.as_str()).await;
        }
    }

    /// What `act` of `ada` on Ann answers.
    async fn acts(&self, ada: &str, act: &str) -> Value {
        let etag = self.s.does(ada, "GET", ANN, json!(null)).await["metadata"]["etag"].clone();
        let body = match act {
            "enable" => json!({"etag": etag}),
            _ => json!({}),
        };
        self.s
            .does(ada, "POST", &format!("{ANN}:{act}"), body)
            .await
    }

    async fn account_of(&self, uid: Uuid) -> Account {
        let stored = self.s.e.raw(&at_user("accounts", uid)).await;
        Account::decode_of(self.s.e.acme, uid, &stored.value).unwrap()
    }

    /// All that is stored of local users.
    async fn of_users(&self) -> Vec<(Key, torngat_store::Versioned)> {
        let mut all = self.s.everything().await;
        all.retain(|(key, _)| {
            let key = key.as_str().strip_prefix("iam/orgs/acme/local/");
            key.is_some_and(|k| !k.starts_with("emergency/"))
        });
        all
    }

    /// A code as one is written, which nobody was given.
    fn a_code_of_nobody(&self) -> String {
        let kind = torngat_accounts::CodeKind::First;
        let lasts = EnrolmentCode::DEFAULT_TTL;
        let made = CodeRecord::for_account(self.s.e.acme, Uuid::now_v7(), kind, lasts, now());
        made.unwrap().0.encode().to_string()
    }

    /// From here on this API waits each time it has read the record of the user `uid`, once it is told to.
    fn held_at(&mut self, uid: Uuid) -> Arc<Held> {
        let key: &'static str = Box::leak(at_user("users", uid).into_boxed_str());
        let held = self.s.held_after_reading_of(key);
        self.s.app = web_app_at(&self.s.e.st, &self.s.keys, ORIGIN);
        held.go.add_permits(1000);
        held
    }

    /// The answer to `req` when `act` is done once the user was read `after` times and once more.
    async fn meanwhile(
        &self,
        held: &Held,
        after: usize,
        req: Request<Body>,
        act: impl AsyncFnOnce(),
    ) -> Answered {
        held.go.forget_permits(1_000_000);
        held.go.add_permits(after);
        let before = held.entered.load(Ordering::SeqCst);
        let acts = async {
            held.until_entered(before + after + 1).await;
            act().await;
            held.go.add_permits(1000);
        };
        tokio::join!(self.s.send(req), acts).0
    }
}

/// A user enrols with the code of an administrator, which does once, and signs in: the session is one of
/// the organization's as anybody's, for as long as the organization says, with the user's roles.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_enrols_with_a_code_and_signs_in() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let (uid, code) = m.created(&ada, NEW_ANN).await;
    let mut device = device(2);
    let before = m.s.everything().await;
    let last = m.user_until_confirmed("ann", &code, &mut device).await;
    assert_eq!(m.s.everything().await, before, "nothing before the last");
    let done = m.user_step("confirmEnrolment", last.clone()).await;
    assert_eq!(done, (200, json!({})));
    assert_eq!(m.rows(SESSIONS).await, 1, "ada's: it signs nobody in");
    let before = m.s.everything().await;
    let begin = with_code(json!({}), "ann", &code);
    for (step, body) in [("beginEnrolment", begin), ("confirmEnrolment", last)] {
        let (status, v) = m.user_step(step, body).await;
        assert_eq!(status, 401, "{step}, a code does once: {v}");
    }
    assert_eq!(m.s.everything().await, before);

    let short = json!({"spec": {"web_session_seconds": 1800}});
    assert_eq!(m.s.e.by_key("PATCH", "/v1/orgs/acme", short).await.0, 200);
    let told = m.user_signs_in(&device).await;
    let (status, head, v) = &told;
    assert_eq!(*status, 201, "{v}");
    assert_eq!(head[header::CACHE_CONTROL], "no-store");
    assert!(head.contains_key(REGISTRATION) && v.get("token").is_none());
    let left = v["session"]["expires_in"].as_i64().unwrap();
    assert!((1790..=1800).contains(&left), "{left}");
    let cookie = cookie_of(&told);
    let (status, _, who) = m.get(WHOAMI, &cookie).await;
    assert_eq!(status, 200, "{who}");
    let says = (&who["provider"], &who["subject"]);
    assert_eq!(says, (&json!("local"), &json!(uid)));
    assert_eq!(m.s.exact().await, 2, "counted as anybody's");
    assert_eq!(m.rows(USES).await, 0);

    let new = || cooked("POST", NEW_NETWORK, &cookie, network());
    assert_eq!(m.s.send(new()).await.0, 403, "with no role");
    m.s.gives(ON_WEB, "editor", local(None, uid)).await;
    assert_eq!(m.s.send(new()).await.0, 200);
    let ann = m.s.does(&ada, "GET", ANN, json!(null)).await;
    assert_eq!(ann["status"]["state"], "active");
    assert!(ann["status"]["passkeys"][0]["last_use_time"].is_string());
    m.s.end().await;
}

/// What an administrator is told of a user is what the session of the user's own passkey gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_told_of_a_user_is_what_their_own_sign_in_gets() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let Ann { uid, device } = m.ann(&ada, 2).await;
    let cookie = cookie_of(&m.user_signs_in(&device).await);
    let as_own = async || {
        let new = cooked("POST", NEW_NETWORK, &cookie, network());
        let own = [m.get(NETWORKS, &cookie).await.0, m.s.send(new).await.0];
        let own = own.map(|status| status.as_u16());
        for (permission, status) in [LIST, CREATE].into_iter().zip(own) {
            let told =
                m.s.e
                    .why(question(local(None, uid), permission, &web()))
                    .await;
            let want = if status == 403 { "denied" } else { "allowed" };
            assert_eq!(told["access"], want, "{permission}: {status}, {told}");
        }
        own
    };
    assert_eq!(as_own().await, [403, 403]);
    m.s.gives(ON_WEB, "viewer", local(None, uid)).await;
    assert_eq!(as_own().await, [200, 403]);
    m.s.gives(ON_WEB, "editor", local(None, uid)).await;
    assert_eq!(as_own().await, [200, 200]);
    m.s.end().await;
}

/// The newest code alone, and with the name of the user whose it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_s_code_is_the_newest_and_the_user_s_own() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let (_, old) = m.created(&ada, NEW_ANN).await;
    let (_, bobs) = m.created(&ada, &format!("{USERS}?user_id=bob")).await;
    let reset = m.acts(&ada, "resetPasskeys").await;
    let code = reset["code"].as_str().unwrap();
    let before = m.s.everything().await;
    for (name, code) in [
        ("ann", old.as_str()),
        ("ann", &bobs),
        ("bob", code),
        ("eve", code),
    ] {
        let begin = with_code(json!({}), name, code);
        let (status, v) = m.user_step("beginEnrolment", begin).await;
        assert_eq!(status, 401, "{name}: {v}");
    }
    // A name goes with a user's code and with nothing else.
    let two = device(2);
    let answer = m.user_answers("acme", &two, "&purpose=enrolment").await;
    for body in [
        json!({"code": code}),
        json!({"user": "ann", "answer": answer}),
    ] {
        let (status, v) = m.user_step("beginEnrolment", body).await;
        assert_eq!(status, 400, "{v}");
        assert!(why(&v).contains("user"), "{v}");
    }
    let named = with_code(json!({}), "ann", code);
    assert_eq!(m.step("acme", "beginEnrolment", named).await.0, 400);
    assert_eq!(m.s.everything().await, before);
    m.user_until_confirmed("ann", code, &mut device(2)).await;
    m.s.end().await;
}

/// Who is disabled signs in with no passkey, enrols with no code and has no program let in, and is told what
/// anybody is told. Once enabled the passkey does again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disabled_user_does_not_sign_in() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let given = m.user_given(&ann.device).await;
    let (_, _, unknown) = m.user_signs_in(&device(9)).await;
    m.acts(&ada, "disable").await;
    let (status, _, v) = m.user_signs_in(&ann.device).await;
    assert_eq!((status.as_u16(), &v), (401, &unknown));
    let (status, _, v) = m.s.send(redeems(&given)).await;
    assert_eq!(status, 401, "{v}");
    let answer = m.user_answers("acme", &ann.device, "&purpose=enrolment");
    let answer = answer.await;
    m.acts(&ada, "enable").await;
    assert_eq!(m.user_signs_in(&ann.device).await.0, 201);
    m.acts(&ada, "disable").await;
    let reset = m.acts(&ada, "resetPasskeys").await;
    let code = reset["code"].as_str().unwrap().to_owned();
    let before = m.s.everything().await;
    for body in [
        with_code(json!({}), "ann", &code),
        json!({"answer": answer}),
    ] {
        let told = m.user_step("beginEnrolment", body).await;
        assert_eq!(told, (401, unknown.clone()));
    }
    assert_eq!(m.s.everything().await, before);
    m.acts(&ada, "enable").await;
    assert_eq!(m.user_signs_in(&ann.device).await.0, 401, "it was reset");
    let mut new = device(3);
    let last = m.user_until_confirmed("ann", &code, &mut new).await;
    assert_eq!(m.user_step("confirmEnrolment", last).await.0, 200);
    assert_eq!(m.user_signs_in(&new).await.0, 201);
    assert_eq!(m.user_signs_in(&ann.device).await.0, 401);
    m.s.end().await;
}

/// The program of a user gets a session of the length that the organization gives a program's, once; and none
/// after the user was signed out, or disabled and enabled, since the passkey was shown.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_s_program_signs_in_once_and_in_one_generation() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let short = json!({"spec": {"cli_session_seconds": 900}});
    assert_eq!(m.s.e.by_key("PATCH", "/v1/orgs/acme", short).await.0, 200);
    let code = m.user_given(&ann.device).await;
    let (status, head, v) = m.s.send(redeems(&code)).await;
    assert_eq!(status, 201, "{v}");
    assert!(head.get(header::SET_COOKIE).is_none());
    let session = &v["session"];
    let left = session["expires_in"].as_i64().unwrap();
    assert!((890..=900).contains(&left), "{left}");
    let kind = (&session["client"], session.get("renewable_until"));
    assert_eq!(kind, (&json!("cli"), None));
    let token = v["token"].as_str().unwrap();
    let (status, _, who) = m.s.get(WHOAMI, token).await;
    assert_eq!(status, 200);
    assert_eq!(who["user_name"], "ann");
    assert_eq!(v["who"], who);
    assert_eq!(m.s.send(redeems(&code)).await.0, 401, "twice");

    for acts in [&["revokeSessions"][..], &["disable", "enable"]] {
        let code = m.user_given(&ann.device).await;
        for act in acts {
            m.acts(&ada, act).await;
        }
        let rows = m.rows(SESSIONS).await;
        assert_eq!(m.s.send(redeems(&code)).await.0, 401, "{acts:?}");
        assert_eq!(m.rows(SESSIONS).await, rows);
    }
    m.s.end().await;
}

/// A user adds a passkey with one that they have, and not once they were signed out since they showed it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_adds_a_passkey() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let mut more = device(3);
    let body = m.user_until_added(&ann.device, &mut more).await;
    m.acts(&ada, "revokeSessions").await;
    let (status, v) = m.user_step("confirmEnrolment", body).await;
    assert!([400, 401].contains(&status), "{v}");
    assert_eq!(m.account_of(ann.uid).await.labels().count(), 1);
    let body = m.user_until_added(&ann.device, &mut more).await;
    assert_eq!(m.user_step("confirmEnrolment", body).await.0, 200);
    for device in [&ann.device, &more] {
        assert_eq!(m.user_signs_in(device).await.0, 201);
    }
    let read = m.s.does(&ada, "GET", ANN, json!(null)).await;
    let names = &read["status"]["passkeys"];
    assert_eq!(
        (&names[0]["name"], &names[1]["name"]),
        (&json!("laptop"), &json!("phone"))
    );
    m.s.end().await;
}

/// Neither kind of account is opened by a passkey, a code or a challenge of the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn each_kind_of_account_has_its_own_entry() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let before = m.s.everything().await;
    assert_eq!(m.user_signs_in(&m.device).await.0, 401);
    let answer = m.answered_at("acme", &ann.device).await;
    assert_eq!(m.s.send(page(SIGN_IN, answer)).await.0, 401);
    // An answer that held for one, handed in for the other.
    let answer = m.user_answers("acme", &ann.device, "").await;
    assert_eq!(m.s.send(page(SIGN_IN, answer)).await.0, 401);
    let answer = m.answered_at("acme", &m.device).await;
    assert_eq!(m.user_step("signIn", answer).await.0, 401);
    assert_eq!(m.s.everything().await, before);
    let given = m.user_given(&ann.device).await;
    let mut other = redeems(&given);
    *other.uri_mut() = "/v1/orgs/acme/passkeys:redeem".parse().unwrap();
    assert_eq!(m.s.send(other).await.0, 401);
    assert_eq!(m.s.send(redeems(&given)).await.0, 201);
    // The account's own code, handed in by a program that waits for a user.
    let given = m.given().await;
    assert_eq!(m.s.send(redeems(&given)).await.0, 401);
    let mut own = redeems(&given);
    *own.uri_mut() = "/v1/orgs/acme/passkeys:redeem".parse().unwrap();
    assert_eq!(m.s.send(own).await.0, 201);
    let reset = m.acts(&ada, "resetPasskeys").await;
    let of_account = json!({"code": reset["code"]});
    assert_eq!(m.step("acme", "beginEnrolment", of_account).await.0, 401);
    let kind = "/v1/orgs/acme/passkeys:signIn?account=other";
    assert_eq!(m.s.send(page(kind, json!({}))).await.0, 400);
    m.s.end().await;
}

/// Suspended, an organization's users enrol nothing, by a code or a passkey, up to the last write; they sign in, as
/// its other people do, and the suspension holds for what they then ask.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_s_code_gives_no_access_under_a_suspension() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let (_, code) = m.created(&ada, &format!("{USERS}?user_id=bob")).await;
    let by_code = m.user_until_confirmed("bob", &code, &mut device(4)).await;
    let added = m.user_until_added(&ann.device, &mut device(3)).await;
    let suspension = m.s.e.suspension_to(&org(), "stopped").await;
    let answer = m.user_answers("acme", &ann.device, "&purpose=enrolment");
    let answer = answer.await;
    let begin = with_code(json!({}), "bob", &code);
    let before = m.s.everything().await;
    for (step, body) in [
        ("beginEnrolment", begin),
        ("beginEnrolment", json!({"answer": answer})),
        ("confirmEnrolment", by_code),
        ("confirmEnrolment", added),
    ] {
        let (status, v) = m.user_step(step, body).await;
        assert_eq!(status, 403, "{step}: {v}");
    }
    assert_eq!(m.s.everything().await, before);
    let told = m.user_signs_in(&ann.device).await;
    assert_eq!(told.0, 201, "{}", told.2);
    let new = cooked("POST", NEW_NETWORK, &cookie_of(&told), network());
    assert_eq!(m.s.send(new).await.0, 403);
    let given = m.user_given(&ann.device).await;
    assert_eq!(m.s.send(redeems(&given)).await.0, 201);
    m.s.e.resume(&suspension).await;

    // One that comes between the last look and the write.
    let suspended = suspension_key(&org()).unwrap();
    for by_a_code in [true, false] {
        let body = match by_a_code {
            true => m.user_until_confirmed("bob", &code, &mut device(4)).await,
            false => m.user_until_added(&ann.device, &mut device(3)).await,
        };
        let before = m.of_users().await;
        let (looked, go) = m.s.e.store.pause_after_next_get(suspended.clone());
        let suspensions = async {
            looked.await.unwrap();
            let suspension = m.s.e.suspension_to(&org(), "changes").await;
            drop(go);
            suspension
        };
        let last = m.user_step("confirmEnrolment", body);
        let ((status, v), suspension) = tokio::join!(last, suspensions);
        assert_eq!(status, 403, "{by_a_code}: {v}");
        assert_eq!(m.of_users().await, before);
        m.s.e.resume(&suspension).await;
    }
    m.s.end().await;
}

/// The writes of a user, each with how often the user is read before the read that the write rests on.
const WRITES: [(&str, usize); 7] = [
    ("enrol with a code", 0),
    ("show for another", 0),
    ("add", 0),
    // Before the passkey is checked, and before the session is written.
    ("sign in", 0),
    ("sign in", 1),
    ("redeem", 0),
    ("redeem", 1),
];

/// What an administrator does to a user between a read and the write that rests on it stays as it was done, and
/// the user gets nothing by that write: no session and no passkey.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_an_administrator_does_meanwhile_wins() {
    for act in [
        "delete",
        "disable",
        "resetPasskeys",
        "revokeSessions",
        "rename",
    ] {
        let (mut m, ada) = SuperAdmin::with_ada().await;
        // An API that does not wait, for the administrator.
        let calm = m.s.app.clone();
        let done = async |method: &str, uri: &str, body: Value| {
            done_by((&calm, &ada), method, uri, body).await
        };
        for (step, reads) in WRITES {
            let what = format!("{act} while: {step}, {reads}");
            let made = done("POST", NEW_ANN, json!({})).await;
            let held = m.held_at(uid_of(&made["user"]));
            let mut device = device(2);
            let req = m.last_of(step, &made, &mut device).await;
            let sessions = m.rows(SESSIONS).await;
            let mut after = Vec::new();
            let acts = async || {
                let on_ann = format!("{ANN}:{act}");
                match act {
                    "delete" => {
                        done("POST", &format!("{ANN}:disable"), json!({})).await;
                        done("DELETE", ANN, json!({})).await
                    }
                    "rename" => done("POST", &on_ann, json!({"name": "anna"})).await,
                    _ => done("POST", &on_ann, json!({})).await,
                };
                after = m.of_users().await;
            };
            let (status, _, v) = m.meanwhile(&held, reads, req, acts).await;
            assert!([400, 401].contains(&status.as_u16()), "{what}: {v}");
            assert_eq!(m.of_users().await, after, "{what}");
            assert_eq!(m.rows(SESSIONS).await, sessions, "{what}");
            // The passkey of who was signed out or renamed is theirs still, once it was enrolled.
            let is_theirs = ["revokeSessions", "rename"].contains(&act);
            let signs_in = m.user_signs_in(&device).await.0 == 201;
            assert_eq!(signs_in, is_theirs && step != "enrol with a code", "{what}");
            m.without_users().await;
        }
        m.s.end().await;
    }
}

/// Each write of a user rests on the user's record, on the account and on the code, each by itself: when one
/// alone was written since it was read, nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_s_write_rests_on_each_of_their_records() {
    let (mut m, ada) = SuperAdmin::with_ada().await;
    for (step, reads) in WRITES {
        for record in ["users", "accounts", "codes"] {
            // With a code there is no account yet: another enrolment makes one.
            if (step, record) == ("enrol with a code", "accounts") {
                continue;
            }
            let what = format!("{record} while: {step}, {reads}");
            let made = m.s.does(&ada, "POST", NEW_ANN, json!({})).await;
            let uid = uid_of(&made["user"]);
            let held = m.held_at(uid);
            let req = m.last_of(step, &made, &mut device(2)).await;
            let sessions = m.rows(SESSIONS).await;
            let mut after = Vec::new();
            let again = async || {
                let key = at_user(record, uid);
                let as_it_is = m.s.e.raw(&key).await.value;
                m.s.e.put_raw(&key, as_it_is).await;
                after = m.of_users().await;
            };
            let (status, _, v) = m.meanwhile(&held, reads, req, again).await;
            assert!([400, 401].contains(&status.as_u16()), "{what}: {v}");
            assert_eq!(m.of_users().await, after, "{what}");
            assert_eq!(m.rows(SESSIONS).await, sessions, "{what}");
            m.without_users().await;
        }
    }

    // How long the organization lets a session last, too: it is made as long as it says by then.
    let made = m.s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let held = m.held_at(uid_of(&made["user"]));
    let req = m.last_of("sign in", &made, &mut device(2)).await;
    let shortens = async || {
        let short = json!({"spec": {"web_session_seconds": 1800}});
        assert_eq!(m.s.e.by_key("PATCH", "/v1/orgs/acme", short).await.0, 200);
    };
    let (status, _, v) = m.meanwhile(&held, 1, req, shortens).await;
    assert_eq!(status, 201, "{v}");
    let left = v["session"]["expires_in"].as_i64().unwrap();
    assert!((1700..=1800).contains(&left), "{left}");
    m.s.end().await;
}

/// Of two enrolments with one code at once, one is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_that_two_use_at_once_enrols_one() {
    let (mut m, ada) = SuperAdmin::with_ada().await;
    let made = m.s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let (mut one, mut other) = (device(2), device(3));
    // Each at an API of its own, which knows its own challenges alone.
    let calm = m.s.app.clone();
    let fast = m.last_of("enrol with a code", &made, &mut other).await;
    let held = m.held_at(uid_of(&made["user"]));
    let slow = m.last_of("enrol with a code", &made, &mut one).await;
    let enrols = async || assert_eq!(answer_of(calm, fast).await.0, 200);
    let (status, _, v) = m.meanwhile(&held, 0, slow, enrols).await;
    assert_eq!(status, 400, "{v}");
    assert_eq!(m.user_signs_in(&one).await.0, 401);
    assert_eq!(m.user_signs_in(&other).await.0, 201);
    m.s.end().await;
}

/// A disable takes a code away that was not used when it looked. When it is used before that write, the disable
/// looks again and leaves it, as the account is open by it: once enabled, the passkey signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disable_leaves_the_code_that_was_used_meanwhile() {
    let (mut m, ada) = SuperAdmin::with_ada().await;
    let made = m.s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let mut device = device(2);
    let last = m.last_of("enrol with a code", &made, &mut device).await;
    let calm = m.s.app.clone();
    // Once the disable read the user, the account and the code.
    let held = m.held_at(uid_of(&made["user"]));
    let mut told = None;
    let enrols = async || told = Some(answer_of(calm, last).await);
    let disable = request("POST", &format!("{ANN}:disable"), &ada, json!({}));
    let (status, _, v) = m.meanwhile(&held, 0, disable, enrols).await;
    let told = told.unwrap();
    assert_eq!(told.0, 200, "{}", told.2);
    assert_eq!(status, 200, "{v}");
    assert_eq!(v["status"]["passkeys"][0]["name"], "laptop");
    assert_eq!(m.user_signs_in(&device).await.0, 401);
    assert_eq!(m.acts(&ada, "enable").await["status"]["state"], "active");
    assert_eq!(m.user_signs_in(&device).await.0, 201);
    m.s.end().await;
}

/// Who signs in again and again, with a stolen passkey, does not hold back who disables the user: the disable is
/// written at its first try, whatever sign-in came since it looked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disable_is_not_held_back_by_sign_ins() {
    let (mut m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let answer = m.user_answers("acme", &ann.device, "").await;
    let calm = m.s.app.clone();
    let held = m.held_at(ann.uid);
    let before = held.entered.load(Ordering::SeqCst);
    let signs_in = async || {
        let told = answer_of(calm, of_user("acme", "signIn", answer)).await;
        assert_eq!(told.0, 201, "{}", told.2);
    };
    let disable = request("POST", &format!("{ANN}:disable"), &ada, json!({}));
    let (status, _, v) = m.meanwhile(&held, 0, disable, signs_in).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(held.entered.load(Ordering::SeqCst), before + 1);
    assert_eq!(m.user_signs_in(&ann.device).await.0, 401);
    m.s.end().await;
}

/// Which keys are read.
struct Reads(Store, std::sync::Mutex<Vec<String>>);

impl ReadIndexed for Reads {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            let keys = set.keys().iter().map(|k| k.as_str().to_owned());
            self.1.lock().unwrap().extend(keys);
            Ok(self.0.read_set(&set).await?)
        })
    }
}

/// N1 for users: a stranger is told the same, after as many reads, of a name that nobody has, of one that
/// somebody has with a code that is not theirs, of somebody disabled, of one that cannot be read, and in an
/// organization that is not there. The super admin's requests read nothing of any user, and it signs in
/// beside a user that cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stranger_learns_nothing_of_users() {
    let (mut m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let (_, _) = m.created(&ada, &format!("{USERS}?user_id=off")).await;
    let off = format!("{USERS}/off:disable");
    m.s.does(&ada, "POST", &off, json!({})).await;
    let damaged = format!("{USERS}?user_id=damaged");
    let (damaged, _) = m.created(&ada, &damaged).await;
    let unreadable = b"{}".to_vec();
    let record_of = |uid| at_user("users", uid);
    m.s.e.put_raw(&record_of(damaged), unreadable.clone()).await;
    let reads = Arc::new(Reads(m.s.e.store.clone(), std::sync::Mutex::default()));
    m.s.e.st.seam = m.s.e.st.seam.clone().with_read_index(reads.clone());
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let read = || std::mem::take(&mut *reads.1.lock().unwrap());
    let wrong = m.a_code_of_nobody();
    // From an address each, as a tenth refusal of one is told apart.
    let told = async |org: &str, act: &str, body: Value| {
        read();
        let req = sent_from(&an_address(), of_user(org, act, body));
        let (status, _, v) = m.s.send(req).await;
        assert_eq!(status, 401, "{org} {act}: {v}");
        (v, read().len())
    };
    let begins = async |org: &str, name: &str| {
        let begin = with_code(json!({}), name, &wrong);
        told(org, "beginEnrolment", begin).await
    };
    let nobody = begins("acme", "nobody").await;
    for (org, name) in [
        ("acme", "ann"),
        ("acme", "off"),
        ("acme", "damaged"),
        ("nowhere", "ann"),
    ] {
        assert_eq!(begins(org, name).await, nobody, "{org} {name}");
    }
    let signs = async |org: &str, device: &Device| {
        let answer = m.user_answers(org, device, "").await;
        told(org, "signIn", answer).await
    };
    let unknown = signs("acme", &device_of(9, Uuid::now_v7())).await;
    assert_eq!(unknown.0, nobody.0);
    let another = signs("acme", &device_of(9, ann.uid)).await;
    assert_eq!(another, unknown);
    assert_eq!(signs("nowhere", &ann.device).await, unknown);
    // The platform's own organization has none, and nothing is read for it.
    let (v, count) = begins("system", "ann").await;
    assert_eq!((v, count), (nobody.0.clone(), 0));

    let stored = m.s.e.raw(&record_of(ann.uid)).await.value;
    m.s.e.put_raw(&record_of(ann.uid), unreadable).await;
    assert_eq!(signs("acme", &ann.device).await, unknown, "unreadable");
    read();
    assert_eq!(m.sign_in().await.0, 201, "the super admin");
    let keys = read();
    let of_user = |k: &String| k.contains("/local/") && !k.contains("/local/emergency/");
    assert!(!keys.is_empty() && !keys.iter().any(of_user), "{keys:?}");
    m.s.e.put_raw(&record_of(ann.uid), stored).await;
    assert_eq!(m.user_signs_in(&ann.device).await.0, 201);
    m.s.end().await;
}

/// What a stranger tries at a user counts against the stranger's address alone: from any other the user signs in
/// and uses their code.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_stranger_locks_a_user_out() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    let (_, code) = m.created(&ada, &format!("{USERS}?user_id=bob")).await;
    let begin = || with_code(json!({}), "bob", &m.a_code_of_nobody());
    let stranger = an_address();
    let ask = async |act: &str, body: Value| {
        let req = sent_from(&stranger, of_user("acme", act, body));
        m.s.send(req).await.0.as_u16()
    };
    let other = device_of(9, ann.uid);
    for _ in 0..MAX_REFUSALS / 2 {
        assert_eq!(ask("beginEnrolment", begin()).await, 401);
        let answer = m.user_answers("acme", &other, "").await;
        assert_eq!(ask("signIn", answer).await, 401);
    }
    assert_eq!(ask("beginEnrolment", begin()).await, 429);
    assert_eq!(m.user_signs_in(&ann.device).await.0, 201);
    m.user_until_confirmed("bob", &code, &mut device(4)).await;
    m.s.end().await;
}

/// A user has eight sessions, the oldest going first, and in a full organization one with a role on it alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_s_sessions_are_bounded_as_anybody_s() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let ann = m.ann(&ada, 2).await;
    for _ in 0..=8 {
        assert_eq!(m.user_signs_in(&ann.device).await.0, 201);
    }
    assert_eq!(m.s.exact().await, 9, "eight, and ada's");
    m.acts(&ada, "revokeSessions").await;
    // Those of the generation before are over, and go.
    assert_eq!(m.user_signs_in(&ann.device).await.0, 201);
    assert_eq!(m.s.exact().await, 2);
    m.acts(&ada, "revokeSessions").await;
    assert_eq!(m.user_signs_in(&ann.device).await.0, 201);

    // The last places are for who has a role on the organization.
    let full = json!({"v": 1, "sessions": MAX_SESSIONS - KEPT_FOR_ROLES});
    let bobs = m.created(&ada, &format!("{USERS}?user_id=bob")).await;
    let mut device = device(4);
    let last = m.user_until_confirmed("bob", &bobs.1, &mut device).await;
    assert_eq!(m.user_step("confirmEnrolment", last).await.0, 200);
    m.s.e.put(COUNT_KEY, full).await;
    let used = m.account_of(bobs.0).await.uses();
    let (status, _, v) = m.user_signs_in(&device).await;
    assert_eq!(status, 429, "{v}");
    assert_eq!(m.account_of(bobs.0).await.uses(), used);
    let (status, _, v) = m.s.send(redeems(&m.user_given(&device).await)).await;
    assert_eq!(status, 429, "{v}");
    m.s.gives(
        super::super::super::grants::ACME,
        "viewer",
        local(None, bobs.0),
    )
    .await;
    let (status, _, v) = m.user_signs_in(&device).await;
    assert_eq!(status, 201, "with a role on the organization: {v}");
    m.s.end().await;
}

/// A counter that went back is kept with the account, once, and lets nobody in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_s_counter_that_went_back_is_kept() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let mut ann = m.ann(&ada, 2).await;
    ann.device.counter = 5;
    assert_eq!(m.user_signs_in(&ann.device).await.0, 201);
    let before = m.account_of(ann.uid).await;
    assert!(before.counter_back_time().is_none());
    ann.device.counter = 3;
    assert_eq!(m.user_signs_in(&ann.device).await.0, 401);
    let after = m.of_users().await;
    assert_eq!(m.user_signs_in(&ann.device).await.0, 401);
    assert_eq!(m.of_users().await, after);
    assert!(m.account_of(ann.uid).await.counter_back_time().is_some());
    m.s.end().await;
}

/// The log says which user by the uid, what was done and from where; never the name, a code or a token.
#[tokio::test]
async fn a_user_s_sign_in_is_logged_without_its_secrets() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let (uid, code) = m.created(&ada, &format!("{USERS}?user_id=marie-t")).await;
    let (_set, lines) = crate::places::tests::logged("");
    let mut device = device(2);
    let last = m.user_until_confirmed("marie-t", &code, &mut device).await;
    assert_eq!(m.user_step("confirmEnrolment", last).await.0, 200);
    let told = m.user_signs_in(&device).await;
    let cookie = cookie_of(&told);
    let given = m.user_given(&device).await;
    let (status, _, v) = m.s.send(redeems(&given)).await;
    assert_eq!(status, 201, "{v}");
    assert_eq!(m.s.send(redeems(&given)).await.0, 401);
    let begin = with_code(json!({}), "marie-t", &code);
    assert_eq!(m.user_step("beginEnrolment", begin.clone()).await.0, 401);
    let unreadable = || {
        let of_one = |l: &&String| l.contains("cannot be read") && l.contains(&uid.to_string());
        lines().iter().filter(of_one).count()
    };
    assert_eq!(unreadable(), 0);
    m.s.e.put_raw(&at_user("users", uid), b"{}".to_vec()).await;
    assert_eq!(m.user_step("beginEnrolment", begin).await.0, 401);
    assert_eq!(unreadable(), 1, "who runs the platform finds it");
    let all = lines().join("\n");
    let id = v["session"]["id"].as_str().unwrap();
    for said in ["a local user", &uid.to_string(), id] {
        assert!(all.contains(said), "{said} in {all}");
    }
    let secret = |token: &str| token.rsplit('.').next().unwrap().to_owned();
    let token = secret(v["token"].as_str().unwrap());
    for never in [&code, SECRET, &given, &token, &secret(&cookie), "marie-t"] {
        assert!(!all.contains(never), "{never} in {all}");
    }
    m.s.end().await;
}

/// A name that is given to another between the read of the name and that of the record is not that of the user whom
/// the code is for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_goes_with_the_name_that_its_user_has_now() {
    let (m, ada) = SuperAdmin::with_ada().await;
    let (uid, code) = m.created(&ada, NEW_ANN).await;
    let key = at_user("users", uid);
    let stored = m.s.e.raw(&key).await.value;
    let user = LocalUser::decode(m.s.e.acme, uid, &stored).unwrap();
    let renamed = user.renamed("anna", "").unwrap().unwrap();
    m.s.e.put_raw(&key, renamed.encode().unwrap()).await;
    let begin = with_code(json!({}), "ann", &code);
    assert_eq!(m.user_step("beginEnrolment", begin).await.0, 401);
    m.s.e.put_raw(&key, stored).await;
    m.user_until_confirmed("ann", &code, &mut device(2)).await;
    m.s.end().await;
}

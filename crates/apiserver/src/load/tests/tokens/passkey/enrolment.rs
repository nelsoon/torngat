//! The codes of the super admin: how the platform's operator makes one
//! (`crate::platform::super_admin_codes`), and how it is used (`crate::auth::passkey::enrolment`).

use torngat_api::passkey::SuperAdminState;

use super::*;
use crate::tenancy::race_tests::{Meanwhile, change_state};

const FIRST: &str = "newSetupCode";
pub(super) const RECOVERY: &str = "recoverSuperAdmin";
const NAME: &str = "safe, head office";
pub(super) const FRESH_ACCOUNT: &str = "iam/orgs/fresh/local/emergency/account";
pub(super) const FRESH_CODE: &str = "iam/emergency/orgs/fresh";
const OVER: &str = "2026-01-01T00:00:00Z";

pub(super) fn fresh() -> Scope {
    Scope::Organization {
        org: Name::new("fresh").unwrap(),
    }
}

pub(super) fn why(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

/// The answer of `device` to the challenge `v` for a new passkey.
pub(super) fn made(device: &mut Device, code: &str, v: &Value) -> Value {
    device.account = URL_SAFE_NO_PAD
        .decode(v["user_id"].as_str().unwrap())
        .unwrap();
    let answer = device.enrolled(&asked(v));
    json!({
        "code": code,
        "sealed": v["sealed"],
        "client_data_json": text(&answer.client_data_json),
        "attestation_object": text(&answer.attestation_object),
    })
}

/// The answer to the challenge `v` for one sign-in with it.
fn confirmed(device: &Device, code: &str, v: &Value) -> Value {
    json!({"code": code, "name": NAME, "answer": new_answer(device, v)})
}

/// The answer of `device` to the challenge `v`.
pub(super) fn new_answer(device: &Device, v: &Value) -> Value {
    let asked = asked(v);
    handed(&asked.sealed, &device.signed(&asked))
}

fn asked(v: &Value) -> Asked {
    Asked {
        options: json!({"publicKey": {"challenge": v["challenge"]}}),
        sealed: v["sealed"].as_str().unwrap().to_owned(),
    }
}

impl SuperAdmin {
    /// The answer to a request of the administrator's key to the operators' API.
    pub(super) async fn operator(&self, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let told = self.s.e.call(Roles::default(), method, uri, body).await;
        (told.0.as_u16(), parsed(&told.2))
    }

    async fn new_code(&self, org: &str, act: &str) -> (u16, Value) {
        let uri = format!("/v1/platform/organizations/{org}:{act}");
        self.operator("POST", &uri, json!({})).await
    }

    /// The text of a code.
    pub(super) async fn code(&self, org: &str, act: &str) -> String {
        let (status, v) = self.new_code(org, act).await;
        assert_eq!(status, 200, "{act}: {v}");
        v["code"].as_str().unwrap().to_owned()
    }

    /// The organization `fresh`, with nothing in it.
    pub(super) async fn make_fresh(&self) {
        let new = "/v1/platform/organizations?organization_id=fresh";
        let (status, v) = self.operator("POST", new, json!({"spec": {}})).await;
        assert_eq!(status, 200, "{v}");
    }

    pub(super) async fn step(&self, org: &str, step: &str, body: Value) -> (u16, Value) {
        let uri = format!("/v1/orgs/{org}/emergency:{step}");
        let (status, _, v) = self.s.send(page(&uri, body)).await;
        (status.as_u16(), v)
    }

    /// The request that confirms a passkey of `device`, for which `code` was used until then.
    async fn until_confirmed(&self, org: &str, code: &str, device: &mut Device) -> Value {
        let (status, v) = self
            .step(org, "beginEnrolment", json!({"code": code}))
            .await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(v["algorithms"], json!([-7, -257]));
        assert_eq!(v["user_name"], json!(format!("{org} emergency")));
        let (status, v) = self.step(org, "enrol", made(device, code, &v)).await;
        assert_eq!(status, 200, "{v}");
        confirmed(device, code, &v)
    }

    pub(super) async fn enrol(&self, org: &str, code: &str, device: &mut Device) -> (u16, Value) {
        let body = self.until_confirmed(org, code, device).await;
        self.step(org, "confirmEnrolment", body).await
    }

    pub(super) async fn signs_in(&self, org: &str, device: &Device) -> Answered {
        let uri = SIGN_IN.replace("acme", org);
        let answer = self.answered_at(org, device).await;
        self.s.send(page(&uri, answer)).await
    }

    async fn seen(&self, org: &str) -> Value {
        let uri = format!("/v1/orgs/{org}/superAdmin");
        let (status, v) = self.operator("GET", &uri, json!({})).await;
        assert_eq!(status, 200, "{v}");
        v
    }

    async fn all(&self) -> Vec<(Key, torngat_store::Versioned)> {
        self.s.e.store.export().await.unwrap()
    }
}

/// A first code makes the super admin of an organization in which there is nothing, once: with one
/// passkey, which has just signed in. From then on the organization is in use.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_empty_organization_gets_its_super_admin() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let mut device = Device::es256();
    let none = json!({"state": SuperAdminState::None, "passkeys": [], "uses": 0, "changes": 0});
    assert_eq!(m.seen("fresh").await, none);
    let old = m.code("fresh", FIRST).await;
    let code = m.code("fresh", FIRST).await;
    let v = m.seen("fresh").await;
    assert!(
        v["state"] == "none" && v["code_expire_time"].is_string(),
        "{v}"
    );
    let before = m.all().await;
    let (status, _) = m
        .step("fresh", "beginEnrolment", json!({"code": old}))
        .await;
    assert_eq!(status, 401, "the newest alone");
    let last = m.until_confirmed("fresh", &code, &mut device).await;
    assert_eq!(
        m.all().await,
        before,
        "nothing is written before the last step"
    );
    let (status, v) = m.step("fresh", "confirmEnrolment", last.clone()).await;
    assert_eq!((status, v), (200, json!({})));

    let told = m.signs_in("fresh", &device).await;
    assert_eq!(told.0, 201, "{}", told.2);
    let who = m.get("/v1/orgs/fresh/whoami", &cookie_of(&told)).await;
    assert_eq!(
        (who.0.as_u16(), &who.2["provider"]),
        (200, &json!("emergency"))
    );
    let v = m.seen("fresh").await;
    assert_eq!(
        (&v["state"], &v["changes"]),
        (&json!("open"), &json!(1)),
        "{v}"
    );
    assert_eq!(v["passkeys"][0]["name"], NAME);
    assert!(v["passkeys"][0]["last_use_time"].is_string() && v.get("code_expire_time").is_none());

    let before = m.all().await;
    assert_eq!(m.step("fresh", "confirmEnrolment", last).await.0, 401);
    let (status, _) = m
        .step("fresh", "beginEnrolment", json!({"code": code}))
        .await;
    assert_eq!(status, 401, "used");
    let (status, v) = m.new_code("fresh", FIRST).await;
    assert!(
        status == 409 && why(&v).contains("a super admin"),
        "{v}"
    );
    assert_eq!(m.all().await, before);
    m.s.end().await;
}

/// What the platform sees of an organization's super admin, whatever there is of it: whether it opens
/// and since when, by how many passkeys, and whether a code waits. No name of a passkey and no use. It is
/// for the platform's administrator and not its viewer, and of an organization that there is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_sees_whether_an_super_admin_opens() {
    let m = SuperAdmin::new().await;
    let e = &m.s.e;
    m.make_fresh().await;
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    e.grant(&Scope::Platform, "platform.viewer", "vera").await;
    let status = async |who: &str, org: &str| {
        let uri = format!("/v1/platform/organizations/{org}/superAdmin");
        let told = e.call(As::operator(who), "GET", &uri, json!({})).await;
        (told.0.as_u16(), parsed(&told.2))
    };
    let shows = async |what: Value| assert_eq!(status("olga", "fresh").await, (200, what));
    let until = async || m.seen("fresh").await["code_expire_time"].clone();
    let first = async || m.seen("fresh").await["passkeys"][0]["create_time"].clone();
    // The end of the newest code is past.
    let code_is_over = async || {
        let code = e.value(FRESH_CODE).await.unwrap();
        let mut code: Value = serde_json::from_slice(&code).unwrap();
        code["expire_time"] = json!(OVER);
        e.put(FRESH_CODE, code).await;
    };
    shows(json!({"state": "none", "passkey_count": 0})).await;
    m.code("fresh", FIRST).await;
    code_is_over().await;
    shows(json!({"state": "none", "passkey_count": 0})).await;
    let code = m.code("fresh", FIRST).await;
    // A first code is refused where anything is at the account's place, so it does not wait.
    e.put_raw(FRESH_ACCOUNT, b"{}".to_vec()).await;
    shows(json!({"state": "blocked", "passkey_count": 0})).await;
    assert_eq!(until().await, Value::Null);
    let begin = json!({"code": code});
    assert_eq!(m.step("fresh", "beginEnrolment", begin).await.0, 401);
    e.delete(FRESH_ACCOUNT).await;
    let waits = until().await;
    assert!(waits.is_string());
    shows(json!({"state": "none", "passkey_count": 0, "code_expire_time": waits})).await;

    let (made, v) = m.enrol("fresh", &code, &mut passkeys::device(2)).await;
    assert_eq!(made, 200, "{v}");
    let since = first().await;
    shows(json!({"state": "open", "open_since": since, "passkey_count": 1})).await;
    // One more, and then the first goes: open since the oldest that is left.
    let stored = e.store.get(&at(FRESH_ACCOUNT)).await.unwrap().unwrap();
    let account = Account::decode(uid(&e.store, &fresh()).await, &stored.value).unwrap();
    let later = now() + time::Duration::HOUR;
    let another = m.account.passkeys(Some(&m.code)).unwrap().remove(0);
    let (two, _) = account.added(another, "another", later).unwrap();
    let (one, _) = two.removed(NAME, later).unwrap();
    for (account, count) in [(two, 2), (one, 1)] {
        let account = account.encode().unwrap();
        e.put_raw(FRESH_ACCOUNT, account).await;
        let since = first().await;
        shows(json!({"state": "open", "open_since": since, "passkey_count": count})).await;
    }
    assert_ne!(first().await, since);

    // None opens it from the recovery on, until its code is used, nor when it cannot be read.
    m.code("fresh", RECOVERY).await;
    let waits = until().await;
    for _ in 0..2 {
        shows(json!({"state": "blocked", "passkey_count": 0, "code_expire_time": waits})).await;
        e.put_raw(FRESH_ACCOUNT, b"{}".to_vec()).await;
    }
    code_is_over().await;
    shows(json!({"state": "blocked", "passkey_count": 0})).await;
    e.put_raw(FRESH_CODE, b"{}".to_vec()).await;
    shows(json!({"state": "blocked", "passkey_count": 0})).await;

    // The platform's own organization has none, as any other can have none.
    crate::ensure_platform_organization(&e.store).await.unwrap();
    let nothing = json!({"state": "none", "passkey_count": 0});
    assert_eq!(status("olga", "system").await, (200, nothing));
    for (who, org, code) in [("vera", "acme", 403), ("olga", "none", 404)] {
        let (told, v) = status(who, org).await;
        assert_eq!(told, code, "{who} {org}: {v}");
    }
    m.s.end().await;
}

/// F13: a first code is made, and used, only while there is nothing in the organization and it is not
/// suspended, up to the last step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn empty_is_asked_again_when_a_first_code_is_used() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let mut device = Device::es256();
    let code = m.code("fresh", FIRST).await;
    let last = m.until_confirmed("fresh", &code, &mut device).await;
    let suspension = m.s.e.suspension_to(&fresh(), "changes").await;
    let begin = json!({"code": code});
    for (step, body) in [("beginEnrolment", &begin), ("confirmEnrolment", &last)] {
        let (status, v) = m.step("fresh", step, body.clone()).await;
        assert_eq!(status, 403, "{step}: {v}");
    }
    assert_eq!(m.new_code("fresh", FIRST).await.0, 403);
    m.s.e.resume(&suspension).await;

    let last = m.until_confirmed("fresh", &code, &mut device).await;
    let uri = "/v1/orgs/fresh/projects?project_id=web";
    let (status, v) = m.operator("POST", uri, json!({"spec": {}})).await;
    assert_eq!(status, 200, "{v}");
    let before = m.all().await;
    for (step, body) in [("beginEnrolment", begin), ("confirmEnrolment", last)] {
        let (status, v) = m.step("fresh", step, body).await;
        assert!(status == 409 && why(&v).contains("a project"), "{v}");
    }
    let (status, v) = m.new_code("fresh", FIRST).await;
    assert!(status == 409 && why(&v).contains("a project"), "{v}");
    assert_eq!(m.all().await, before);
    m.s.end().await;
}

/// An organization in use that never had the account gets it by the administrator's key, suspended or not: a
/// first code that waited is over then, and the new one lets one passkey in, which signs in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_in_use_gets_an_account_by_the_administrator_s_key() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let first = m.code("fresh", FIRST).await;
    let uri = "/v1/orgs/fresh/projects?project_id=web";
    let (status, v) = m.operator("POST", uri, json!({"spec": {}})).await;
    assert_eq!(status, 200, "{v}");
    let suspension = m.s.e.suspension_to(&fresh(), "stopped").await;
    let code = m.code("fresh", RECOVERY).await;
    let v = m.seen("fresh").await;
    assert!(
        v["state"] == "none" && v["code_expire_time"].is_string(),
        "{v}"
    );
    let begin = json!({"code": first});
    let (status, v) = m.step("fresh", "beginEnrolment", begin).await;
    assert_eq!(status, 401, "{v}");
    let mut device = Device::es256();
    let (status, v) = m.enrol("fresh", &code, &mut device).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(m.seen("fresh").await["state"], "open");
    m.s.e.resume(&suspension).await;
    let told = m.signs_in("fresh", &device).await;
    assert_eq!(told.0, 201, "{}", told.2);
    m.s.end().await;
}

/// A service account and an agreement with another organization make an organization not empty too: no
/// first code is made, and one that was made before lets nobody in, up to its last step.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_code_is_refused_where_others_could_have_let_somebody_in() {
    let account = "/v1/orgs/fresh/serviceAccounts?service_account_id=app";
    let agreement = "/v1/orgs/fresh/externalOrganizations/partner";
    let says = json!({"inbound_access": false, "outbound_access": true});
    for (method, uri, body, what) in [
        ("POST", account, json!({}), "a service account"),
        ("PUT", agreement, says, "an agreement with another"),
    ] {
        let m = SuperAdmin::new().await;
        m.make_fresh().await;
        let mut device = Device::es256();
        let code = m.code("fresh", FIRST).await;
        let last = m.until_confirmed("fresh", &code, &mut device).await;
        let (status, v) = m.operator(method, uri, body).await;
        assert_eq!(status, 200, "{v}");
        let before = m.all().await;
        let begin = json!({"code": code});
        let refused = |(status, v): (u16, Value)| {
            assert!(status == 409 && why(&v).contains(what), "{what}: {v}");
        };
        refused(m.step("fresh", "beginEnrolment", begin).await);
        refused(m.step("fresh", "confirmEnrolment", last).await);
        refused(m.new_code("fresh", FIRST).await);
        assert_eq!(m.all().await, before, "{what}");
        m.s.end().await;
    }
}

/// Of two codes made at once both are answered, and only the one that was written last is one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_codes_made_at_once_one_is_good() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    for (org, of, act) in [("fresh", fresh(), FIRST), ("acme", self::org(), RECOVERY)] {
        let state = state_key(&of).unwrap();
        let (read, go) = m.s.e.store.pause_after_next_get(state);
        let meanwhile = async {
            read.await.unwrap();
            let code = m.code(org, act).await;
            drop(go);
            code
        };
        let (last, first) = tokio::join!(m.code(org, act), meanwhile);
        for (code, status) in [(first, 401), (last, 200)] {
            let told = m.step(org, "beginEnrolment", json!({"code": code})).await;
            assert_eq!(told.0, status, "{act}: {}", told.1);
        }
    }
    m.s.end().await;
}

/// A recovery that was held when it had read the account blocks also the passkey that another code let in
/// meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_blocks_what_was_enrolled_while_it_ran() {
    let m = SuperAdmin::new().await;
    let mut device = Device::es256();
    device.id = vec![9; 32];
    let old = m.code("acme", RECOVERY).await;
    let last = m.until_confirmed("acme", &old, &mut device).await;
    let (read, go) = m.s.e.store.pause_after_next_get(at(ACCOUNT_KEY));
    let meanwhile = async {
        read.await.unwrap();
        let (status, v) = m.step("acme", "confirmEnrolment", last).await;
        assert_eq!(status, 200, "{v}");
        let told = m.signs_in("acme", &device).await;
        assert_eq!(told.0, 201, "{}", told.2);
        drop(go);
        cookie_of(&told)
    };
    let (code, cookie) = tokio::join!(m.code("acme", RECOVERY), meanwhile);
    assert_eq!(m.get(WHOAMI, &cookie).await.0, 401);
    assert_eq!(m.signs_in("acme", &device).await.0, 401);
    assert_eq!(m.seen("acme").await["state"], "blocked");
    let (status, v) = m.enrol("acme", &code, &mut device).await;
    assert_eq!(status, 200, "{v}");
    m.s.end().await;
}

/// Something that comes into the organization and the use of a first code never both win: the account is
/// not made when a service account came after it saw an empty organization that is not suspended.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_first_code_loses_to_what_came_into_the_organization_first() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let mut device = Device::es256();
    let code = m.code("fresh", FIRST).await;
    let last = m.until_confirmed("fresh", &code, &mut device).await;
    let suspension = crate::tenancy::delete::suspension_key(&fresh()).unwrap();
    let (read, go) = m.s.e.store.pause_after_next_get(suspension);
    let meanwhile = async {
        read.await.unwrap();
        let uri = "/v1/orgs/fresh/serviceAccounts?service_account_id=app";
        let (status, v) = m.operator("POST", uri, json!({})).await;
        assert_eq!(status, 200, "{v}");
        drop(go);
    };
    let (lost, ()) = tokio::join!(m.step("fresh", "confirmEnrolment", last), meanwhile);
    assert!(
        lost.0 == 409 && why(&lost.1).contains("a service account"),
        "{lost:?}"
    );
    let all = m.all().await.into_iter().map(|(k, _)| k.to_string());
    let left: Vec<_> = all
        .filter(|k| k.starts_with("iam/orgs/fresh/local/"))
        .collect();
    assert_eq!(left, Vec::<String>::new());
    m.s.end().await;
}

/// F15, F16: from the answer to a recovery on no passkey signs in and the session is over, whoever has
/// them, in a suspended organization too; its code lets one passkey in, and those before stay out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recovery_ends_every_passkey_at_once_and_lets_one_in() {
    let m = SuperAdmin::new().await;
    let cookie = m.cookie().await;
    m.s.e.suspension_to(&org(), "stopped").await;
    let code = m.code("acme", RECOVERY).await;
    assert_eq!(m.get(WHOAMI, &cookie).await.0, 401);
    assert_eq!(m.signs_in("acme", &m.device).await.0, 401);
    assert!(m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().is_none());
    let v = m.seen("acme").await;
    assert!(
        v["state"] == "blocked" && v["code_expire_time"].is_string(),
        "{v}"
    );

    let mut next = Device::es256();
    next.id = vec![9; 32];
    let (status, v) = m.enrol("acme", &code, &mut next).await;
    assert_eq!(status, 200, "{v}");
    assert_eq!(m.signs_in("acme", &m.device).await.0, 401);
    let told = m.signs_in("acme", &next).await;
    assert_eq!(told.0, 201, "{}", told.2);
    let v = m.seen("acme").await;
    let shown = (
        &v["state"],
        &v["changes"],
        v["passkeys"].as_array().unwrap().len(),
    );
    assert_eq!(shown, (&json!("open"), &json!(2), 1), "{v}");

    // The account's record cannot be read, or is lost: it is recovered all the same.
    let session = cookie_of(&told);
    for damaged in [true, false] {
        match damaged {
            true => m.s.e.put_raw(ACCOUNT_KEY, b"{}".to_vec()).await,
            false => m.s.e.delete(ACCOUNT_KEY).await,
        }
        let code = m.code("acme", RECOVERY).await;
        let (status, v) = m.enrol("acme", &code, &mut next).await;
        assert_eq!(status, 200, "{damaged}: {v}");
        assert_eq!(m.get(WHOAMI, &session).await.0, 401);
        assert_eq!(m.signs_in("acme", &next).await.0, 201);
    }
    m.s.end().await;
}

/// No code is made for the platform's own organization, for one that is not there, nor for one that is
/// being deleted, and none by a role that does not have the permission.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_is_for_an_organization_that_can_have_the_account() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let e = &m.s.e;
    let of = uid(&e.store, &fresh()).await;
    e.grant(&Scope::Platform, "platform.admin", "olga").await;
    e.grant(&Scope::Platform, "platform.viewer", "vera").await;
    let before = m.all().await;
    for (who, act) in [("vera", FIRST), ("vera", RECOVERY), ("olga", RECOVERY)] {
        let uri = format!("/v1/platform/organizations/fresh:{act}");
        let told = e.call(As::operator(who), "POST", &uri, json!({})).await;
        assert_eq!(told.0, 403, "{who} {act}: {}", told.2);
    }
    for act in [FIRST, RECOVERY] {
        assert_eq!(m.new_code("system", act).await.0, 400, "{act}");
        assert_eq!(m.new_code("none", act).await.0, 404, "{act}");
    }
    assert_eq!(m.all().await, before);
    let uri = format!("/v1/platform/organizations/fresh:{FIRST}");
    let made = e.call(As::operator("olga"), "POST", &uri, json!({})).await;
    assert_eq!(made.0, 200, "{}", made.2);
    change_state(&e.st, &fresh(), of, Meanwhile::DeleteBegan).await;
    let before = m.all().await;
    for act in [FIRST, RECOVERY] {
        let (status, v) = m.new_code("fresh", act).await;
        assert!(status == 400 && why(&v).contains("is being deleted"), "{v}");
    }
    assert_eq!(m.all().await, before);
    m.s.end().await;
}

/// The use of a code takes the account's session away, also one that was written after the recovery.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_use_of_a_code_leaves_no_session() {
    let m = SuperAdmin::new().await;
    m.cookie().await;
    let session = m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().unwrap();
    let code = m.code("acme", RECOVERY).await;
    m.s.e.put_raw(SESSION_KEY, session.value).await;
    let (status, v) = m.enrol("acme", &code, &mut Device::es256()).await;
    assert_eq!(status, 200, "{v}");
    assert!(m.s.e.store.get(&at(SESSION_KEY)).await.unwrap().is_none());
    m.s.end().await;
}

/// A code that is not the newest, is over, was changed or is no code is told as a sign-in that did not
/// hold, in every organization, one that is not there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_that_does_not_hold_tells_nothing() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let first = m.signs_in("nobody", &m.device).await;
    assert_eq!(first.0, 401);
    let old = m.code("acme", RECOVERY).await;
    let good = m.code("acme", RECOVERY).await;
    let (head, secret) = good.rsplit_once('.').unwrap();
    let turned: String = secret.chars().rev().collect();
    let changed = format!("{head}.{turned}");
    let codes = [&old, &changed, "torngate1", ""].map(str::to_owned);
    let told = async |org: &str, code: &str| {
        let uri = format!("/v1/orgs/{org}/passkeys:beginEnrolment");
        let told = m.s.send(page(&uri, json!({"code": code}))).await;
        assert_eq!(told, first, "{org} {code}");
    };
    for code in &codes {
        told("acme", code).await;
    }
    for org in ["nobody", "fresh"] {
        told(org, &good).await;
    }
    let over = m.s.e.value(CODE_KEY).await.unwrap();
    let mut over: Value = serde_json::from_slice(&over).unwrap();
    over["expire_time"] = json!(OVER);
    m.s.e.put(CODE_KEY, over).await;
    told("acme", &good).await;
    m.s.end().await;
}

/// The passkey is bound to the code and to the origin of the sign-in's pages: an answer from another
/// origin, or to a challenge that was given for another code, enrols nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_enrolment_is_bound_to_its_code_and_its_page() {
    let m = SuperAdmin::new().await;
    let begin = async |code: &str| {
        let (status, v) = m
            .step("acme", "beginEnrolment", json!({"code": code}))
            .await;
        assert_eq!(status, 200, "{v}");
        v
    };
    let mut device = Device::es256();
    let old = m.code("acme", RECOVERY).await;
    let of_old = begin(&old).await;
    let code = m.code("acme", RECOVERY).await;
    let before = m.all().await;
    let (status, v) = m
        .step("acme", "enrol", made(&mut device, &code, &of_old))
        .await;
    assert!(status == 400 && why(&v).contains("ask for another"), "{v}");

    let challenge = begin(&code).await;
    device.client = |text| text.replace(ORIGIN, "https://evil.example");
    let (status, v) = m
        .step("acme", "enrol", made(&mut device, &code, &challenge))
        .await;
    assert!(status == 400 && why(&v).contains("another page"), "{v}");
    device.client = |text| text;
    let (status, v) = m
        .step("acme", "enrol", made(&mut device, &code, &challenge))
        .await;
    assert_eq!(status, 200, "{v}");
    device.client = |text| text.replace(ORIGIN, "https://evil.example");
    let body = confirmed(&device, &code, &v);
    let (status, v) = m.step("acme", "confirmEnrolment", body).await;
    assert!(status == 400 && why(&v).contains("another page"), "{v}");
    device.client = |text| text;

    // A device that does not check who holds it.
    let v = begin(&code).await;
    device.flags = torngat_accounts::testing::TOUCHED;
    let (status, v) = m.step("acme", "enrol", made(&mut device, &code, &v)).await;
    assert!(status == 400 && why(&v).contains("PIN"), "{v}");
    assert_eq!(m.all().await, before);
    m.s.end().await;
}

/// The last step is written only over the records it was checked against; what others change in the
/// organization meanwhile does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_newer_code_stops_an_enrolment_under_way() {
    let mut m = SuperAdmin::new().await;
    let code = m.code("acme", RECOVERY).await;
    let mut device = Device::es256();
    // One program all along: it takes no challenge of another.
    let held = m.s.held_after_reading_of(CODE_KEY);
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    // The code is read once by each of the steps before the last.
    held.go.add_permits(4);
    let mut last = Vec::new();
    for _ in 0..2 {
        last.push(m.until_confirmed("acme", &code, &mut device).await);
    }
    let at_the_state = state_key(&org()).unwrap();
    let mut told = Vec::new();
    for (body, key) in last.into_iter().zip([at(CODE_KEY), at_the_state]) {
        let before = held.entered.load(Ordering::SeqCst);
        let meanwhile = async {
            held.until_entered(before + 1).await;
            let value = m.s.e.store.get(&key).await.unwrap().unwrap().value;
            let put = m.s.e.store.put(key.clone(), value, Precondition::None);
            put.await.unwrap();
            held.go.add_permits(2);
        };
        let (one, ()) = tokio::join!(m.step("acme", "confirmEnrolment", body), meanwhile);
        told.push(one);
    }
    assert!(
        told[0].0 == 400 && why(&told[0].1).contains("ask for another"),
        "{told:?}"
    );
    assert_eq!(told[1].0, 200, "{told:?}");
    m.s.end().await;
}

/// Sign-ins that take all the places of an address keep the use of a code by the same address in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sign_ins_do_not_keep_a_code_out() {
    let mut m = SuperAdmin::new().await;
    let held = m.s.held_after_reading_of(ACCOUNT_KEY);
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let one = an_address();
    let send = |req| tokio::spawn(m.s.app.clone().oneshot(sent_from(&one, req)));
    let here = join_all((0..AT_ONCE_EACH).map(|_| m.request())).await;
    let here: Vec<_> = here.into_iter().map(send).collect();
    held.until_entered(AT_ONCE_EACH).await;
    let ask = async |uri, body| m.s.send(sent_from(&one, page(uri, body))).await.0;
    assert_eq!(ask(CHALLENGE, json!(null)).await, 503);
    let begin = "/v1/orgs/acme/passkeys:beginEnrolment";
    // No code, so it is refused with no read.
    assert_eq!(ask(begin, json!({"code": "torngate1"})).await, 401);
    held.go.add_permits(1000);
    join_all(here).await;
    m.s.end().await;
}

/// #556: under a suspension, somebody who stops a provider that is disabled already, at each try of the making
/// of a code and of its use, holds back neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stop_sent_again_holds_back_no_code() {
    let mut m = SuperAdmin::new().await;
    let mut corp = provider(&org(), Uuid::from_u128(9));
    corp["metadata"]["name"] = json!("corp");
    corp["spec"]["disabled"] = json!(true);
    m.s.e.put(CORP_KEY, corp).await;
    m.s.e.grant(&org(), "admin", "ann").await;
    m.s.e.suspension_to(&org(), "stopped").await;
    let ann = m.s.e.user("ann");
    let stop = async |e: &Env| {
        let uri = "/v1/orgs/acme/identityProviders/corp:disable";
        let (status, _, body) = e.call(ann.clone(), "POST", uri, json!({})).await;
        assert_eq!(status, 200, "{body}");
    };

    let store = &m.s.e.store;
    let stops = async {
        let (mut read, mut go) = store.pause_after_next_get(at(CODE_KEY));
        loop {
            read.await.unwrap();
            stop(&m.s.e).await;
            let next = store.pause_after_next_get(at(CODE_KEY));
            drop(std::mem::replace(&mut go, next.1));
            read = next.0;
        }
    };
    let code = tokio::select! {
        biased;
        () = stops => unreachable!("they do not end"),
        code = m.code("acme", RECOVERY) => code,
    };

    let mut device = Device::es256();
    device.id = vec![9; 32];
    let held = m.s.held_after_reading_of(CODE_KEY);
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let stops = async {
        let mut n = 0;
        loop {
            n += 1;
            held.until_entered(n).await;
            stop(&m.s.e).await;
            held.go.add_permits(1);
        }
    };
    let (status, v) = tokio::select! {
        biased;
        () = stops => unreachable!("they do not end"),
        used = m.enrol("acme", &code, &mut device) => used,
    };
    assert_eq!(status, 200, "{v}");
    held.go.add_permits(1000);
    assert_eq!(m.signs_in("acme", &device).await.0, 201);
    m.s.end().await;
}

/// What a deleted organization leaves has its code too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_leaves_no_code() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let code = m.code("fresh", FIRST).await;
    let (status, v) = m.enrol("fresh", &code, &mut Device::es256()).await;
    assert_eq!(status, 200, "{v}");
    let uri = "/v1/platform/organizations/fresh";
    let (status, v) = m.operator("DELETE", uri, json!({})).await;
    assert_eq!(status, 200, "{v}");
    let status = format!("{uri}/superAdmin");
    assert_eq!(m.operator("GET", &status, json!({})).await.0, 404);
    let left = m.all().await.into_iter().map(|(k, _)| k.to_string());
    let left: Vec<_> = left
        .filter(|k| k.starts_with("iam/") && k.contains("/fresh"))
        .collect();
    assert_eq!(left, Vec::<String>::new());
    m.s.end().await;
}

/// Q839: how the operator deletes the organization of a customer who left (docs/admin/organizations.md), with
/// the key on the operators' API alone and the account's session on the customers': a recovery, whose code
/// the operator uses, ends the customer's passkeys; the session deletes what is in the organization; and
/// then the key deletes it. Under a suspension, which holds neither the recovery nor the code's use, the
/// deletes are refused until the suspension allows them, and the organization's own until it is resumed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_operator_deletes_the_organization_of_a_customer_who_left() {
    const PROJECT: &str = "/v1/orgs/acme/projects/web";
    const ACME_S: &str = "/v1/platform/organizations/acme";
    for suspension in [None, Some("changes"), Some("stopped")] {
        let m = SuperAdmin::new().await;
        m.s.e.done("POST", NEW_NETWORK, network()).await;
        let of = uid(&m.s.e.store, &web()).await;
        let project = format!("{PROJECT}?uid={of}");
        let suspension = match suspension {
            Some(level) => Some(m.s.e.suspension_to(&org(), level).await),
            None => None,
        };
        // The key empties nothing itself, and an organization with a project in it stays.
        let by_key = m.s.send_by_key(request("DELETE", PROJECT, "", json!(null)));
        let (status, _, v) = by_key.await;
        let refused = json!("ADMIN_KEY_REFUSED");
        assert_eq!((status.as_u16(), reason(&v)), (403, &refused));
        assert_ne!(m.operator("DELETE", ACME_S, json!({})).await.0, 200);

        let code = m.code("acme", RECOVERY).await;
        let mut mine = Device::es256();
        mine.id = vec![9; 32];
        let (status, v) = m.enrol("acme", &code, &mut mine).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(m.signs_in("acme", &m.device).await.0, 401, "the customer's");
        let cookie = cookie_of(&m.signs_in("acme", &mine).await);
        let delete = async |uri: &str| {
            let (status, _, v) = m.s.send(cooked("DELETE", uri, &cookie, json!(null))).await;
            (status.as_u16(), v)
        };
        if let Some(suspension) = &suspension {
            let (status, v) = delete(NETWORK).await;
            assert_eq!((status, reason(&v)), (403, &json!("SUSPENDED")));
            m.s.e.say(suspension, "allowed").await;
        }
        for uri in [NETWORK, &project] {
            let (status, v) = delete(uri).await;
            assert_eq!(status, 200, "{uri}: {v}");
        }
        if let Some(suspension) = &suspension {
            assert_ne!(m.operator("DELETE", ACME_S, json!({})).await.0, 200);
            m.s.e.resume(suspension).await;
        }
        let (status, v) = m.operator("DELETE", ACME_S, json!({})).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(m.get(WHOAMI, &cookie).await.0, 401);
        assert_eq!(m.operator("GET", ACME_S, json!({})).await.0, 404);
        m.s.end().await;
    }
}

/// The log says that a code was made, by whom, and that it was used: not the code. A recovery is a
/// warning, with the word for an alert.
#[tokio::test]
async fn a_code_is_not_in_the_log() {
    let m = SuperAdmin::new().await;
    m.make_fresh().await;
    let (_set, lines) = crate::places::tests::logged("");
    let mut codes = Vec::new();
    for (org, act) in [("fresh", FIRST), ("acme", RECOVERY)] {
        let code = m.code(org, act).await;
        let (status, v) = m.enrol(org, &code, &mut Device::es256()).await;
        assert_eq!(status, 200, "{v}");
        codes.push(code);
    }
    let lines = lines();
    let alerts = lines.iter().filter(|l| l.contains("operator_recovery"));
    let alerts: Vec<_> = alerts.collect();
    assert_eq!(alerts.len(), 1, "{alerts:?}");
    let uid = format!("uid={}", m.s.e.acme);
    for said in [
        "WARN",
        "object=orgs/acme ",
        &uid,
        "by_name=test",
        "known=true",
    ] {
        assert!(alerts[0].contains(said), "{said}: {}", alerts[0]);
    }
    let enrolled = lines
        .iter()
        .filter(|l| l.contains("a passkey was enrolled"));
    assert_eq!(enrolled.count(), 2);
    let all = lines.join("\n");
    for code in &codes {
        let secret = code.rsplit('.').next().unwrap();
        assert!(!all.contains(secret), "{all}");
    }
    m.s.end().await;
}

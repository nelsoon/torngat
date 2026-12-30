//! An organization's local users as its administrators make and change them (`crate::users`), and what each
//! act does to the user's sessions.

use torngat_accounts::testing::{Device, ORIGIN, passkey, site};
use torngat_accounts::{Account, CodeRecord, EnrolmentCode, Found, User as LocalUser};
use torngat_api::access::MAX_ELIGIBILITIES_PER_ORGANIZATION;
use torngat_api::session::SESSION_ENDED;
use torngat_api::user::{MAX_USERS_PER_ORGANIZATION, UserState};

use super::super::accounts::acme_s;
use super::super::conditions::{Says, cond};
use super::super::grants::WEB;
use super::account::by as by_account;
use super::emergency::Emergency;
use super::local::{ELIGIBLE, all_of, gives, lets_ask, local, rule};
use super::web::{cooked, web_app_at};
use super::*;

pub(super) const USERS: &str = "/v1/orgs/acme/users";
pub(super) const NEW_ANN: &str = "/v1/orgs/acme/users?user_id=ann";
pub(super) const ANN: &str = "/v1/orgs/acme/users/ann";
const NAME_KEY: &str = "iam/orgs/acme/local/usernames/ann";
const NEW_TEAM: &str = "/v1/orgs/acme/folders?folder_id=team";
const ON_TEAM: &str = "/v1/orgs/acme/folders/team/roleBindings";

pub(super) fn key_of(kind: &str, uid: Uuid) -> String {
    format!("iam/orgs/acme/local/{kind}/{uid}")
}

fn message(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

fn acknowledged() -> Value {
    json!({"acknowledge_lock_out": true})
}

/// The folder that [`NEW_TEAM`] makes.
fn team() -> Value {
    json!({"kind": "folder", "org": "acme", "folder": "team"})
}

/// Eligibilities for `role` on `on` that name the local user `uid`: as who may ask, and as who approves.
fn naming(on: &Value, role: &str, uid: Uuid) -> [Value; 2] {
    let zoe = || json!({"kind": "user", "provider": "idp", "id": "zoe"});
    let who = || local(None, uid);
    [
        lets_ask(on.clone(), role, who(), zoe()),
        lets_ask(on.clone(), role, zoe(), who()),
    ]
}

/// An eligibility for `role` on `on` that names the user `id` of the provider, as who may ask and as one of two who
/// approve.
fn naming_as(on: &Value, role: &str, id: &str) -> Value {
    let who = |id: &str| json!({"kind": "user", "provider": "idp", "id": id});
    let mut asked = lets_ask(on.clone(), role, who(id), who(id));
    asked["spec"]["approvers"] = json!([who(id), who("rob")]);
    asked
}

pub(super) fn uid_of(user: &Value) -> Uuid {
    serde_json::from_value(user["metadata"]["uid"].clone()).unwrap()
}

/// [`SignedIn`] with a session of `ada`, who is `admin` of the organization.
pub(super) async fn with_ada() -> (SignedIn, String) {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    (s, ada)
}

impl SignedIn {
    /// The answer to who has the session `token`.
    pub(super) async fn by(
        &self,
        token: &str,
        method: &str,
        uri: &str,
        body: Value,
    ) -> (u16, Value) {
        let (status, _, v) = self.send(request(method, uri, token, body)).await;
        (status.as_u16(), v)
    }

    /// [`SignedIn::by`], done.
    pub(super) async fn does(&self, token: &str, method: &str, uri: &str, body: Value) -> Value {
        let (status, v) = self.by(token, method, uri, body).await;
        assert_eq!(status, 200, "{method} {uri}: {v}");
        v
    }

    /// Makes the eligibility `body`: where it is.
    async fn lets(&self, body: Value) -> String {
        let made = self.e.done("POST", ELIGIBLE, body).await;
        format!("{ELIGIBLE}/{}", made["metadata"]["uid"].as_str().unwrap())
    }

    /// What is stored of the user `uid`.
    pub(super) async fn user_at(&self, uid: Uuid) -> LocalUser {
        let value = self.e.raw(&key_of("users", uid)).await.value;
        LocalUser::decode(self.e.acme, uid, &value).unwrap()
    }

    pub(super) async fn everything(&self) -> Vec<(Key, torngat_store::Versioned)> {
        self.e.store.export().await.unwrap()
    }
}

impl Env {
    /// What is stored at `key`.
    async fn found(&self, key: &str) -> Option<Vec<u8>> {
        let found = self.store.get(&at(key)).await.unwrap();
        found.map(|v| v.value)
    }

    /// Stores the account of the user in `made`, an answer with a code, once passkeys of these names are
    /// enrolled, the first with the code, as another hand does it: no route does yet.
    pub(in crate::load::tests) async fn enrols(&self, made: &Value, names: &[&str]) {
        let uid = uid_of(&made["user"]);
        let code = EnrolmentCode::parse(made["code"].as_str().unwrap()).unwrap();
        let record = self.raw(&key_of("codes", uid)).await.value;
        let record = CodeRecord::decode_of(self.acme, uid, &record).unwrap();
        let was = self.found(&key_of("accounts", uid)).await;
        let was = Found::decode_of(self.acme, uid, was.as_deref());
        // Each of a device of its own, as an account has no passkey twice.
        let new = |name: &str| {
            let device = Device {
                id: name.into(),
                ..Device::es256()
            };
            passkey(&site(), &device)
        };
        let opened = record.enrolled(&code, &was, new(names[0]), names[0], now());
        let mut account = opened.unwrap().0;
        for name in &names[1..] {
            account = account.added(new(name), name, now()).unwrap().0;
        }
        let put = Operation::Put {
            key: at(&key_of("accounts", uid)),
            value: account.encode().unwrap(),
        };
        self.moves(&org(), vec![put]).await;
    }
}

/// The names of the passkeys of `user`.
fn passkeys_of(user: &Value) -> Vec<&str> {
    let all = user["status"]["passkeys"].as_array().unwrap();
    all.iter().map(|p| p["name"].as_str().unwrap()).collect()
}

fn named_as(user: &Value) -> Value {
    json!({"etag": user["metadata"]["etag"]})
}

/// A user is created by an administrator, with a code that is shown in that answer and nowhere else, and that
/// enrols the user's passkey. An auditor reads the users, and nobody else does. What their state says follows
/// what is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_is_created_with_a_code_shown_once() {
    let (s, ada) = with_ada().await;
    s.e.grant(&org(), "auditor", "bob").await;
    s.e.grant(&org(), "editor", "eve").await;
    let (bob, eve) = (s.signed("bob").await, s.signed("eve").await);
    let asked = json!({"spec": {"display_name": "Ann B."}, "code_ttl_seconds": 600});
    for (who, status) in [(&bob, 403), (&eve, 403), (&ada, 200)] {
        let (found, head, v) = s.send(request("POST", NEW_ANN, who, asked.clone())).await;
        assert_eq!(found, status, "{v}");
        if status != 200 {
            continue;
        }
        assert_eq!(head["cache-control"], "no-store");
        let (user, text) = (&v["user"], v["code"].as_str().unwrap());
        assert_eq!(user["metadata"]["name"], "ann");
        assert_eq!(user["spec"], json!({"display_name": "Ann B."}));
        assert_eq!(user["status"]["state"], "invited");
        assert_eq!(user["status"]["passkeys"], json!([]));
        let by = user["metadata"]["created_by"].as_str().unwrap();
        assert!(by.contains("ada"), "{by}");

        let uid = uid_of(user);
        let get = s.does(&bob, "GET", ANN, json!(null)).await;
        assert_eq!(get, *user, "as it was answered");
        let list = s.does(&bob, "GET", USERS, json!(null)).await;
        assert_eq!(list["items"], json!([user]));
        for uri in [USERS, ANN] {
            assert_eq!(s.get(uri, &eve).await.0, 403, "{uri}");
        }
        for (key, value) in s.everything().await {
            let value = String::from_utf8_lossy(&value.value).into_owned();
            assert!(!value.contains(text), "{key:?}");
        }

        // The code opens an account of this user and no other's.
        let code = EnrolmentCode::parse(text).unwrap();
        let record = s.e.raw(&key_of("codes", uid)).await.value;
        let record = CodeRecord::decode_of(s.e.acme, uid, &record).unwrap();
        let mine = passkey(&site(), &Device::es256());
        let opened = record.enrolled(&code, &Found::Nothing, mine, "laptop", now());
        let account = opened.unwrap().0.encode().unwrap();
        let state = async || {
            let user = s.does(&ada, "GET", ANN, json!(null)).await;
            user["status"].clone()
        };
        let until = user["status"]["code_expire_time"].clone();
        assert!(until.is_string(), "{user}");
        assert_eq!(state().await["code_expire_time"], until);
        s.e.put_raw(&key_of("accounts", uid), account.clone()).await;
        let active = state().await;
        assert_eq!(active["state"], "active");
        assert_eq!(active["passkeys"][0]["name"], "laptop");
        assert_eq!(active.get("code_expire_time"), None, "it was used");

        // The code of an account that is not theirs opens nothing.
        s.e.delete(&key_of("codes", uid)).await;
        assert_eq!(state().await["state"], "reset");
        let (_, of_another) = first_code(s.e.acme, Uuid::now_v7());
        s.e.put_raw(&key_of("codes", uid), of_another.encode().unwrap())
            .await;
        assert_eq!(state().await["state"], "reset");
        for value in [another_s_account(s.e.acme), b"x".to_vec()] {
            s.e.put_raw(&key_of("accounts", uid), value).await;
            let found = state().await;
            let none = json!({"state": "reset", "passkeys": [], "groups": []});
            assert_eq!(found, none);
        }
        s.e.put_raw(&key_of("accounts", uid), account).await;
        let disable = format!("{ANN}:disable");
        let user = s.does(&ada, "POST", &disable, json!({})).await;
        assert_eq!(user["status"]["state"], "disabled");
    }
    for (uri, body, status, why) in [
        (NEW_ANN, json!({}), 409, "exists"),
        ("/v1/orgs/acme/users?user_id=Ann", json!({}), 400, "user"),
        (
            "/v1/orgs/acme/users?user_id=bob",
            json!({"code_ttl_seconds": 59}),
            400,
            "code_ttl_seconds",
        ),
        (
            "/v1/orgs/acme/users?user_id=bob",
            json!({"spec": {"display_name": "a\u{202E}b"}}),
            400,
            "display_name",
        ),
    ] {
        let was = s.everything().await;
        let (found, v) = s.by(&ada, "POST", uri, body).await;
        assert_eq!(found, status, "{uri}: {v}");
        assert!(message(&v).contains(why), "{uri}: {v}");
        assert_eq!(s.everything().await, was, "{uri}");
    }
    assert_eq!(s.get("/v1/orgs/acme/users/bob", &ada).await.0, 404);
    s.end().await;
}

fn first_code(org: Uuid, uid: Uuid) -> (EnrolmentCode, CodeRecord) {
    let kind = torngat_accounts::CodeKind::First;
    CodeRecord::for_account(org, uid, kind, EnrolmentCode::DEFAULT_TTL, now()).unwrap()
}

/// The stored account of another user of `org`.
fn another_s_account(org: Uuid) -> Vec<u8> {
    let (code, record) = first_code(org, Uuid::now_v7());
    let key = passkey(&site(), &Device::es256());
    let opened = record.enrolled(&code, &Found::Nothing, key, "laptop", now());
    let account: Account = opened.unwrap().0;
    account.encode().unwrap()
}

/// Of two who take the last place at once, one gets it, and so of two who take one name. A user who cannot be
/// read counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_place_is_given_once() {
    let (s, ada) = with_ada().await;
    for _ in 1..MAX_USERS_PER_ORGANIZATION - 1 {
        let key = key_of("users", Uuid::now_v7());
        s.e.put_raw(&key, b"x".to_vec()).await;
    }
    let new = |name: &str| format!("{USERS}?user_id={name}");
    let both = async |a: &str, b: &str| {
        let (a, b) = (new(a), new(b));
        let (a, b) = tokio::join!(
            s.by(&ada, "POST", &a, json!({})),
            s.by(&ada, "POST", &b, json!({}))
        );
        let (made, refused) = if a.0 == 200 { (a, b) } else { (b, a) };
        assert_eq!(made.0, 200, "{}, {}", made.1, refused.1);
        (refused.0, message(&refused.1).to_owned())
    };
    let (status, why) = both("ann", "ann").await;
    assert_eq!(status, 409, "{why}");
    let (status, why) = both("bob", "eve").await;
    assert!(status == 400 && why.contains("256 local users"), "{why}");
    let (status, v) = s.by(&ada, "POST", &new("max"), json!({})).await;
    assert_eq!(status, 400, "{v}");
    s.end().await;
}

/// A page has as many users as it is asked for, whatever number is read in one view.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_users_are_listed_in_pages() {
    let (s, ada) = with_ada().await;
    let names: Vec<_> = (0..13).map(|n| format!("u{n:02}")).collect();
    for name in &names {
        let new = format!("{USERS}?user_id={name}");
        s.does(&ada, "POST", &new, json!({})).await;
    }
    // One in the middle whose uid nobody can read, and one whose record is another's.
    s.e.put_raw("iam/orgs/acme/local/usernames/u06", b"x".to_vec())
        .await;
    let other = uid_of(
        &s.does(&ada, "GET", &format!("{USERS}/u08"), json!(null))
            .await,
    );
    let value = s.e.raw("iam/orgs/acme/local/usernames/u08").await.value;
    s.e.put_raw("iam/orgs/acme/local/usernames/u07", value)
        .await;
    let (mut found, mut token) = (Vec::new(), String::new());
    loop {
        let uri = format!("{USERS}?page_size=7{token}");
        let page = s.does(&ada, "GET", &uri, json!(null)).await;
        found.extend(page["items"].as_array().unwrap().iter().cloned());
        match page["next_page_token"].as_str() {
            Some(next) => token = format!("&page_token={next}"),
            None => break,
        }
    }
    let shown: Vec<_> = found.iter().map(|u| &u["metadata"]["name"]).collect();
    assert_eq!(shown, names.iter().collect::<Vec<_>>());
    for (n, user) in found.iter().enumerate() {
        let is_read = n != 6 && n != 7;
        let state = if is_read { "invited" } else { "unreadable" };
        assert_eq!(user["status"]["state"], state, "{user}");
        assert_eq!(user.get("spec").is_some(), is_read, "{user}");
    }
    assert_eq!(found[6]["metadata"].get("uid"), None);
    assert_eq!(uid_of(&found[7]), other);
    // Nothing is done to who cannot be read, nor to the user whose record is there.
    let was = s.everything().await;
    for name in ["u06", "u07"] {
        for how in ["disable", "revokeSessions"] {
            let uri = format!("{USERS}/{name}:{how}");
            assert_eq!(s.by(&ada, "POST", &uri, json!({})).await.0, 503, "{uri}");
        }
    }
    assert_eq!(s.everything().await, was);
    s.end().await;
}

/// A disable, an enable and the end of the sessions, each on what it finds. One that finds nothing to change
/// writes nothing, so that sent again and again it holds no other write back. An enable names the user as they
/// were read, and gives no session back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_act_that_changes_nothing_writes_nothing() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let act = |how: &str| format!("{ANN}:{how}");
    let (disable, enable, revoke) = (act("disable"), act("enable"), act("revokeSessions"));
    let named = |user: &Value| json!({"etag": user["metadata"]["etag"]});
    let ended = async |token: &str| {
        let (status, _, v) = s.get(WHOAMI, token).await;
        status == 401 && reason(&v) == SESSION_ENDED
    };

    let session = s.session_of(&s.user_at(uid).await).await;
    assert_eq!(s.get(WHOAMI, &session).await.0, 200);
    let was = s.everything().await;
    let same = s.does(&ada, "POST", &enable, named(&made["user"])).await;
    assert_eq!(same, made["user"]);
    assert_eq!(s.everything().await, was, "nobody was disabled");

    let off = s.does(&ada, "POST", &disable, json!({})).await;
    assert!(ended(&session).await);
    assert_ne!(off["metadata"]["etag"], made["user"]["metadata"]["etag"]);
    let was = s.everything().await;
    for body in [json!({}), acknowledged()] {
        assert_eq!(s.does(&ada, "POST", &disable, body).await, off);
    }
    for (body, status) in [(json!({}), 400), (named(&made["user"]), 409)] {
        let (found, v) = s.by(&ada, "POST", &enable, body).await;
        assert_eq!(found, status, "{v}");
    }
    assert_eq!(s.everything().await, was, "they were disabled already");
    let on = s.does(&ada, "POST", &enable, named(&off)).await;
    assert_eq!(on["status"]["state"], "invited");
    assert!(ended(&session).await);

    // The end of the sessions is asked for again and again, and each is another one.
    let mut user = s.user_at(uid).await;
    for _ in 0..2 {
        let session = s.session_of(&user).await;
        assert_eq!(s.get(WHOAMI, &session).await.0, 200);
        s.does(&ada, "POST", &revoke, json!({})).await;
        assert!(ended(&session).await);
        user = s.user_at(uid).await;
        assert!(!user.is_disabled());
    }
    for uri in [&disable, &revoke, &enable] {
        let gone = uri.replace("/ann:", "/bob:");
        let body = if uri == &enable {
            named(&on)
        } else {
            json!({})
        };
        assert_eq!(s.by(&ada, "POST", &gone, body).await.0, 404, "{gone}");
    }
    s.end().await;
}

/// A code that was not used goes with a disable, and an enable does not give it back: it could have leaked. The
/// code that the account was opened by stays, so an enable gives back the passkeys.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_that_waits_goes_with_a_disable() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let (code_at, account_at) = (key_of("codes", uid), key_of("accounts", uid));
    let (disable, enable) = (format!("{ANN}:disable"), format!("{ANN}:enable"));
    let off_and_on = async || {
        let off = s.does(&ada, "POST", &disable, json!({})).await;
        assert_eq!(off["status"].get("code_expire_time"), None, "{off}");
        let read = s.does(&ada, "GET", ANN, json!(null)).await;
        assert_eq!(read, off, "as it was answered");
        let named = json!({"etag": off["metadata"]["etag"]});
        s.does(&ada, "POST", &enable, named).await["status"].clone()
    };
    let is_there = async |key: &str| {
        let found = s.e.store.get(&at(key)).await.unwrap();
        found.is_some()
    };
    assert!(is_there(&code_at).await);
    let on = off_and_on().await;
    let invited = json!({"state": "invited", "passkeys": [], "groups": []});
    assert_eq!(on, invited);
    assert!(!is_there(&code_at).await);

    let (code, record) = first_code(s.e.acme, uid);
    let key = passkey(&site(), &Device::es256());
    let opened = record.enrolled(&code, &Found::Nothing, key, "laptop", now());
    let account = opened.unwrap().0.encode().unwrap();
    s.e.put_raw(&account_at, account).await;
    s.e.put_raw(&code_at, record.encode().unwrap()).await;
    let on = off_and_on().await;
    assert_eq!(on["state"], "active", "{on}");
    assert_eq!(on["passkeys"][0]["name"], "laptop");

    // A newer one, which closed the account and was not used.
    let kind = torngat_accounts::CodeKind::Recovery;
    let ttl = EnrolmentCode::DEFAULT_TTL;
    let (_, newer) = CodeRecord::for_account(s.e.acme, uid, kind, ttl, now()).unwrap();
    s.e.put_raw(&code_at, newer.encode().unwrap()).await;
    assert_eq!(off_and_on().await["state"], "reset");
    assert!(!is_there(&code_at).await && is_there(&account_at).await);

    // One that cannot be read goes too: whoever holds it is not known.
    s.e.put_raw(&code_at, b"{".to_vec()).await;
    assert_eq!(off_and_on().await["state"], "reset");
    assert!(!is_there(&code_at).await);

    // One that a reset made while the user was disabled goes when they are disabled again.
    s.does(&ada, "POST", &disable, json!({})).await;
    let reset = format!("{ANN}:resetPasskeys");
    s.does(&ada, "POST", &reset, json!({})).await;
    assert!(is_there(&code_at).await);
    assert_eq!(off_and_on().await["state"], "reset");
    assert!(!is_there(&code_at).await);
    // Then there is nothing to change.
    s.does(&ada, "POST", &disable, json!({})).await;
    let was = s.everything().await;
    s.does(&ada, "POST", &disable, json!({})).await;
    assert_eq!(s.everything().await, was);
    s.end().await;
}

/// Somebody of another organization who is `admin` creates and disables local users here as any other `admin`
/// does. The user is there once the two organizations no longer agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guest_who_is_admin_creates_and_disables_a_user() {
    let s = SignedIn::agreed().await;
    let org = Name::new("partner").unwrap();
    let guest = s.visits(&s.signed("ann").await).await;
    let new = "/v1/orgs/partner/users?user_id=max";
    assert_eq!(s.by(&guest, "POST", new, json!({})).await.0, 403);
    s.grant_guest(&Scope::Organization { org }, "admin", "ann")
        .await;
    let made = s.does(&guest, "POST", new, json!({})).await;
    let by = made["user"]["metadata"]["created_by"].as_str().unwrap();
    assert!(by.contains("orgs/acme/") && by.contains("ann"), "{by}");
    let max = "/v1/orgs/partner/users/max";
    let off = s
        .does(&guest, "POST", &format!("{max}:disable"), json!({}))
        .await;
    assert_eq!(off["status"]["state"], "disabled");
    let lets_out = "/v1/orgs/acme/outsideOrganizations/partner";
    s.e.done("DELETE", lets_out, json!({})).await;
    assert_eq!(s.get(max, &guest).await.0, 401);
    let read = s.e.done("GET", max, json!(null)).await;
    assert_eq!(read, off);
    s.end().await;
}

/// After a reset no passkey of the user signs in and no session of theirs lets anybody in, until the new code,
/// which that answer alone shows, is used: also if it never is. A code before it is good for nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_closes_the_account_until_its_code_is_used() {
    let (s, ada) = with_ada().await;
    let reset = format!("{ANN}:resetPasskeys");
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let record_of = async || {
        let value = s.e.raw(&key_of("codes", uid)).await.value;
        CodeRecord::decode_of(s.e.acme, uid, &value).unwrap()
    };
    let takes = async |answer: &Value| {
        let code = EnrolmentCode::parse(answer["code"].as_str().unwrap()).unwrap();
        let account = s.e.found(&key_of("accounts", uid)).await;
        let account = Found::decode_of(s.e.acme, uid, account.as_deref());
        record_of().await.takes(&code, &account, now()).is_ok()
    };
    assert!(takes(&made).await);

    // Of a user who lost their first code: they stay invited.
    let ttl = json!({"code_ttl_seconds": 600});
    let (status, head, first) = s.send(request("POST", &reset, &ada, ttl)).await;
    assert_eq!(
        (status.as_u16(), &head["cache-control"]),
        (200, &"no-store".parse().unwrap())
    );
    assert_eq!(first["user"]["status"]["state"], "invited");
    assert_eq!(record_of().await.kind(), torngat_accounts::CodeKind::First);
    assert!(takes(&first).await && !takes(&made).await);

    s.e.enrols(&first, &["laptop", "phone"]).await;
    let read = s.does(&ada, "GET", ANN, json!(null)).await;
    assert_eq!(read["status"]["state"], "active");
    let session = s.session_of(&s.user_at(uid).await).await;
    assert_eq!(s.get(WHOAMI, &session).await.0, 200);
    let again = s.does(&ada, "POST", &reset, json!({})).await;
    assert_eq!(s.get(WHOAMI, &session).await.0, 401);
    let user = &again["user"];
    assert_eq!(user["status"]["state"], "reset");
    assert!(user["status"]["code_expire_time"].is_string(), "{user}");
    assert_eq!(s.does(&ada, "GET", ANN, json!(null)).await, *user);
    for (key, value) in s.everything().await {
        let value = String::from_utf8_lossy(&value.value).into_owned();
        assert!(!value.contains(again["code"].as_str().unwrap()), "{key:?}");
    }
    s.e.enrols(&again, &["new"]).await;
    let read = s.does(&ada, "GET", ANN, json!(null)).await;
    assert_eq!(read["status"]["state"], "active");
    assert_eq!(passkeys_of(&read), ["new"], "it replaced them all");

    // Of one who is disabled, before they are enabled: a passkey that was stolen does not sign in between.
    let disable = format!("{ANN}:disable");
    s.does(&ada, "POST", &disable, json!({})).await;
    let off = s.does(&ada, "POST", &reset, json!({})).await;
    assert_eq!(off["user"]["status"]["state"], "disabled");
    let enable = format!("{ANN}:enable");
    let on = s.does(&ada, "POST", &enable, named_as(&off["user"])).await;
    assert_eq!(on["status"]["state"], "reset");
    assert!(takes(&off).await);

    // Of an account that nobody can read.
    s.e.put_raw(&key_of("accounts", uid), b"x".to_vec()).await;
    let last = s.does(&ada, "POST", &reset, json!({})).await;
    s.e.enrols(&last, &["key"]).await;
    let read = s.does(&ada, "GET", ANN, json!(null)).await;
    assert_eq!(read["status"]["state"], "active");

    let was = s.everything().await;
    let short = json!({"code_ttl_seconds": 59});
    assert_eq!(s.by(&ada, "POST", &reset, short).await.0, 400);
    let bob = reset.replace("/ann:", "/bob:");
    assert_eq!(s.by(&ada, "POST", &bob, json!({})).await.0, 404);
    assert_eq!(s.everything().await, was);
    s.end().await;
}

/// One passkey of a user is taken away, and every session of theirs ends. The last one stays, and what was
/// written to the account meanwhile stays too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_passkey_is_taken_away_but_never_the_last() {
    let (mut s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let remove = format!("{ANN}:removePasskey");
    let named = |name: &str| json!({"name": name});
    assert_eq!(s.by(&ada, "POST", &remove, named("a")).await.0, 404);
    s.e.enrols(&made, &["a", "b"]).await;
    let session = s.session_of(&s.user_at(uid).await).await;

    let at_account = key_of("accounts", uid);
    let held = s.held_after_reading_of(at_account.clone().leak());
    s.app = customers(&s.e.st, &s.keys);
    let another = async {
        held.until_entered(1).await;
        let value = s.e.raw(&at_account).await.value;
        let account = Account::decode_of(s.e.acme, uid, &value).unwrap();
        let new = passkey(&site(), &Device::es256());
        let (account, _) = account.added(new, "c", now()).unwrap();
        s.e.put_raw(&at_account, account.encode().unwrap()).await;
        // This read, and those that come after it.
        held.go.add_permits(100);
    };
    let removed = s.does(&ada, "POST", &remove, named("a"));
    let (user, ()) = tokio::join!(removed, another);
    assert_eq!(passkeys_of(&user), ["b", "c"]);
    assert_eq!(user["status"]["state"], "active");
    assert_eq!(s.does(&ada, "GET", ANN, json!(null)).await, user);
    assert_eq!(s.get(WHOAMI, &session).await.0, 401);

    assert_eq!(s.by(&ada, "POST", &remove, named("a")).await.0, 404);
    let user = s.does(&ada, "POST", &remove, named("b")).await;
    assert_eq!(passkeys_of(&user), ["c"]);
    let was = s.everything().await;
    let (status, v) = s.by(&ada, "POST", &remove, named("c")).await;
    assert_eq!(status, 409, "{v}");
    assert_eq!(v["error"]["status"], "WOULD_LOCK_OUT");
    assert!(message(&v).contains("the last passkey"), "{v}");
    assert_eq!(s.everything().await, was);
    s.end().await;
}

/// A user who is renamed is the same one: their roles and their sessions stay, and the earlier name is free.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renamed_user_is_the_same_one() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let user = &made["user"];
    let uid = uid_of(user);
    s.gives(ACME, "viewer", local(None, uid)).await;
    let session = s.session_of(&s.user_at(uid).await).await;
    s.does(&ada, "POST", &format!("{USERS}?user_id=bob"), json!({}))
        .await;
    let rename = format!("{ANN}:rename");
    let was = s.everything().await;
    let stale = json!({"name": "eve", "etag": s.does(&ada, "GET", "/v1/orgs/acme/users/bob", json!(null)).await["metadata"]["etag"]});
    for (body, status, word) in [
        (json!({"name": "bob"}), 409, "ALREADY_EXISTS"),
        (json!({"name": "Eve"}), 400, "INVALID_ARGUMENT"),
        (json!({}), 400, "INVALID_ARGUMENT"),
        (stale, 409, "ABORTED"),
        // It is hers already.
        (json!({"name": "ann"}), 200, ""),
    ] {
        let (found, v) = s.by(&ada, "POST", &rename, body.clone()).await;
        assert_eq!(found, status, "{body}: {v}");
        let says = v["error"]["status"].as_str().unwrap_or_default();
        assert_eq!(says, word, "{body}");
        assert_eq!(s.everything().await, was, "{body}");
    }
    let mut to = named_as(user);
    to["name"] = json!("anna");
    let renamed = s.does(&ada, "POST", &rename, to).await;
    assert_eq!(renamed["metadata"]["name"], "anna");
    assert_eq!(uid_of(&renamed), uid);
    assert_eq!(s.by(&ada, "GET", ANN, json!(null)).await.0, 404);
    let anna = "/v1/orgs/acme/users/anna";
    assert_eq!(s.does(&ada, "GET", anna, json!(null)).await, renamed);
    assert_eq!(s.get("/v1/orgs/acme", &session).await.0, 200);
    let another = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    assert_ne!(uid_of(&another["user"]), uid);
    s.end().await;
}

/// A change of a user takes the user as they were read, and changes the display name alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_sent_back_as_read_is_taken_and_no_other() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let user = made["user"].clone();
    let was = s.everything().await;
    let with = |part: &str, field: &str, value: Value| {
        let mut sent = user.clone();
        sent[part][field] = value;
        sent
    };
    for (body, status) in [
        (user.clone(), 200),
        (json!({"spec": {"display_name": ""}}), 200),
        (with("metadata", "name", json!("anna")), 400),
        (with("metadata", "uid", json!(Uuid::now_v7())), 400),
        (with("status", "state", json!("active")), 400),
        (with("spec", "display_name", json!("a\u{202E}b")), 400),
        (with("spec", "disabled", json!(true)), 400),
        (json!({"labels": {"a": "b"}}), 400),
    ] {
        let (found, v) = s.by(&ada, "PATCH", ANN, body.clone()).await;
        assert_eq!(found, status, "{body}: {v}");
        assert_eq!(s.everything().await, was, "{body}");
    }
    let mut asked = named_as(&user);
    asked["spec"] = json!({"display_name": "Ann B."});
    let changed = s.does(&ada, "PATCH", ANN, asked.clone()).await;
    assert_eq!(changed["spec"], asked["spec"]);
    assert_eq!(s.does(&ada, "GET", ANN, json!(null)).await, changed);
    asked["spec"] = json!({"display_name": "Eve"});
    assert_eq!(s.by(&ada, "PATCH", ANN, asked).await.0, 409, "it changed");
    s.end().await;
}

/// A user is deleted once they are disabled and nothing names them, with all that is stored of them. One who
/// is created under the name is another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_is_deleted_once_disabled_and_not_named() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    s.e.enrols(&made, &["laptop"]).await;
    let refused = async |why: &str| {
        let was = s.everything().await;
        let (status, v) = s.by(&ada, "DELETE", ANN, json!(null)).await;
        assert_eq!(status, 400, "{v}");
        assert!(message(&v).contains(why), "{why}: {v}");
        assert_eq!(s.everything().await, was);
    };
    refused("is not disabled").await;
    let off = s
        .does(&ada, "POST", &format!("{ANN}:disable"), json!({}))
        .await;
    let who = || local(None, uid);
    s.e.done("POST", NEW_TEAM, json!({"spec": {}})).await;
    for uri in [ACME, WEB, ON_TEAM] {
        let given = s.gives(uri, "viewer", who()).await;
        let id = given["metadata"]["uid"].as_str().unwrap().to_owned();
        refused(&id).await;
        s.e.done("DELETE", &format!("{uri}/{id}"), json!({})).await;
    }
    let new = |name: &str| format!("{RULES}?deny_rule_id={name}");
    s.e.done("POST", &new("r"), rule("acme", &[who()], &[]))
        .await;
    refused("orgs/acme/denyRules/r").await;
    s.e.done("DELETE", &format!("{RULES}/r"), json!({})).await;
    for on in [all_of("acme"), json!(node(&web())), team()] {
        for one in naming(&on, "viewer", uid) {
            let at = s.lets(one).await;
            refused(at.strip_prefix("/v1/").unwrap()).await;
            if on == team() {
                // Of a folder that is gone too: it is there, and names her.
                let folder = "/v1/orgs/acme/folders/team";
                let team = s.e.done("GET", folder, json!(null)).await;
                let gone = format!("{folder}?uid={}", uid_of(&team));
                s.e.done("DELETE", &gone, json!(null)).await;
                refused(at.strip_prefix("/v1/").unwrap()).await;
                s.e.done("POST", NEW_TEAM, json!({"spec": {}})).await;
            }
            s.e.done("DELETE", &at, json!({})).await;
        }
    }
    // One of a provider's user whose identifier is the text of her uid does not name her.
    s.lets(naming_as(&all_of("acme"), "viewer", &uid.to_string()))
        .await;
    // One that cannot be read lets nobody ask, and holds nobody back.
    s.e.put("iam/orgs/acme/eligible/damaged", json!({"v": 99}))
        .await;
    // An exception for her holds nothing back: it then lets nobody through.
    let caller = json!({"kind": "user", "provider": "idp", "id": "ada"});
    let open = rule("acme", &[json!({"kind": "all"})], &[who(), caller]);
    s.e.done("POST", &new("open"), open).await;
    let with_etag = |user: &Value| {
        let etag = user["metadata"]["etag"].as_str().unwrap();
        format!("{ANN}?etag={}", etag.replace('"', "%22"))
    };
    let stale = with_etag(&made["user"]);
    assert_eq!(s.by(&ada, "DELETE", &stale, json!(null)).await.0, 409);
    s.does(&ada, "DELETE", &with_etag(&off), json!(null)).await;
    let below = Prefix::new("iam", ["orgs", "acme", "local"]).unwrap();
    assert!(s.e.store.list(&below, None, 9).await.unwrap().is_empty());
    for (method, uri) in [("GET", ANN), ("DELETE", ANN)] {
        assert_eq!(s.by(&ada, method, uri, json!(null)).await.0, 404);
    }
    let another = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    assert_ne!(uid_of(&another["user"]), uid);
    s.end().await;
}

/// A user of whom something cannot be read is deleted all the same, with what is stored of them and nothing
/// of anybody else, and not while something names them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_who_cannot_be_read_is_deleted() {
    let (s, ada) = with_ada().await;
    let bob = s
        .does(&ada, "POST", &format!("{USERS}?user_id=bob"), json!({}))
        .await;
    let bob = uid_of(&bob["user"]);
    let below = Prefix::new("iam", ["orgs", "acme", "local"]).unwrap();
    let left = s.e.store.list(&below, None, 99).await.unwrap();
    let at_name_of = |uid: Uuid| super::local::named(s.e.acme, uid, "x").at_name().unwrap();
    for (what, at_name, record) in [
        ("the name", Some(b"x".to_vec()), None),
        ("the name, which is bob's uid", Some(at_name_of(bob)), None),
        ("the record", None, Some(Some(b"x".to_vec()))),
        ("the record, which is gone", None, Some(None)),
    ] {
        let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
        let uid = uid_of(&made["user"]);
        let given = s.gives(WEB, "viewer", local(None, uid)).await;
        if let Some(value) = at_name {
            s.e.put_raw(NAME_KEY, value).await;
        }
        match record {
            Some(Some(value)) => s.e.put_raw(&key_of("users", uid), value).await,
            Some(None) => s.e.delete(&key_of("users", uid)).await,
            None => {}
        }
        let read = s.does(&ada, "GET", ANN, json!(null)).await;
        assert_eq!(read["status"]["state"], "unreadable", "{what}");
        let id = given["metadata"]["uid"].as_str().unwrap();
        let (status, v) = s.by(&ada, "DELETE", ANN, json!(null)).await;
        assert!(status == 400 && message(&v).contains(id), "{what}: {v}");
        s.e.done("DELETE", &format!("{WEB}/{id}"), json!({})).await;
        s.does(&ada, "DELETE", ANN, json!(null)).await;
        let now = s.e.store.list(&below, None, 99).await.unwrap();
        assert_eq!(now, left, "{what}");
    }
    s.end().await;
}

/// Of a delete and a write that names the user, made once the delete has looked for one, the delete is decided
/// again and refused: on a project and a folder too, whose own state keys the delete does not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_named_beside_their_delete_stays() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    s.does(&ada, "POST", &format!("{ANN}:disable"), json!({}))
        .await;
    s.e.done("POST", NEW_TEAM, json!({"spec": {}})).await;
    let new_rule = format!("{RULES}?deny_rule_id=r");
    let named = |uri| (uri, gives("viewer", local(None, uid)));
    let mut writes = [ACME, WEB, ON_TEAM].map(named).to_vec();
    writes.push((&new_rule, rule("acme", &[local(None, uid)], &[])));
    for on in [all_of("acme"), json!(node(&web())), team()] {
        writes.extend(naming(&on, "viewer", uid).map(|one| (ELIGIBLE, one)));
    }
    for (uri, body) in writes {
        // What the delete reads last.
        let eligible = Prefix::new("iam", ["orgs", "acme", "eligible"]).unwrap();
        let (read, go) = s.e.store.pause_after_next_list(eligible);
        let naming = async {
            read.await.unwrap();
            let named = s.e.done("POST", uri, body).await;
            drop(go);
            named
        };
        let delete = s.by(&ada, "DELETE", ANN, json!(null));
        let ((status, v), named) = tokio::join!(delete, naming);
        assert_eq!(status, 400, "{uri}: {v}");
        assert!(message(&v).contains("first"), "{uri}: {v}");
        let one = match uri == new_rule {
            true => format!("{RULES}/r"),
            false => format!("{uri}/{}", named["metadata"]["uid"].as_str().unwrap()),
        };
        s.e.done("DELETE", &one, json!({})).await;
    }
    s.end().await;
}

/// Between the read of a name and that of who has it, a user can be renamed or deleted: then nobody has the
/// name, and nothing is damaged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_who_went_between_two_reads_is_not_unreadable() {
    let (s, ada) = with_ada().await;
    for (n, how) in ["rename", "delete"].into_iter().enumerate() {
        s.does(&ada, "POST", NEW_ANN, json!({})).await;
        let goes = async || {
            if how == "delete" {
                s.e.done("POST", &format!("{ANN}:disable"), json!({})).await;
                s.e.done("DELETE", ANN, json!({})).await;
            } else {
                let to = json!({"name": format!("anna{n}")});
                s.e.done("POST", &format!("{ANN}:rename"), to).await;
            }
        };
        let (read, go) = s.e.store.pause_after_next_get(at(NAME_KEY));
        let meanwhile = async {
            read.await.unwrap();
            goes().await;
            drop(go);
        };
        let ((status, v), ()) = tokio::join!(s.by(&ada, "GET", ANN, json!(null)), meanwhile);
        assert_eq!(status, 404, "{how}: {v}");

        s.does(&ada, "POST", NEW_ANN, json!({})).await;
        let names = Prefix::new("iam", ["orgs", "acme", "local", "usernames"]).unwrap();
        let (read, go) = s.e.store.pause_after_next_list(names);
        let meanwhile = async {
            read.await.unwrap();
            if how == "delete" {
                goes().await;
            } else {
                let to = json!({"name": "eve"});
                s.e.done("POST", &format!("{ANN}:rename"), to).await;
            }
            drop(go);
        };
        let (list, ()) = tokio::join!(s.does(&ada, "GET", USERS, json!(null)), meanwhile);
        let states = list["items"].as_array().unwrap().iter();
        let states: Vec<_> = states
            .map(|u| (&u["metadata"]["name"], &u["status"]["state"]))
            .collect();
        assert!(
            states
                .iter()
                .all(|(name, state)| *name != "ann" && *state == "invited"),
            "{states:?}"
        );
    }
    s.end().await;
}

/// A deny rule says of the organization's own local users that it names what name they have, and which are
/// disabled or gone, among its exceptions too, and says nothing of another organization's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_says_who_is_gone_or_disabled() {
    let s = SignedIn::agreed().await;
    s.agree_both_ways().await;
    let mut all = Vec::new();
    for name in ["on", "off", "gone", "damaged"] {
        all.push(s.local_user(name).await);
    }
    let of = |n: usize| local(None, all[n].uid());
    let foreign = local(Some("partner"), Uuid::now_v7());
    let about = [of(0), of(1), foreign];
    let new = format!("{RULES}?deny_rule_id=r");
    let made =
        s.e.done("POST", &new, rule("acme", &about, &[of(2), of(3)]))
            .await;
    let shown = |n: usize, name: Option<&str>, state: &str| {
        let mut one = json!({"id": all[n].uid(), "state": state});
        if let Some(name) = name {
            one["name"] = json!(name);
        }
        one
    };
    let status = |mut said: Vec<Value>| {
        said.sort_by_key(|one| one["id"].as_str().map(str::to_owned));
        json!({"state": "active", "local_users": said})
    };
    let there = ["on", "off", "gone", "damaged"].into_iter().enumerate();
    let there = there.map(|(n, name)| shown(n, Some(name), "active"));
    assert_eq!(made["status"], status(there.collect()));
    let off = all[1].disabled().unwrap().encode().unwrap();
    s.e.put_raw(&key_of("users", all[1].uid()), off).await;
    s.e.delete(&key_of("users", all[2].uid())).await;
    s.e.put_raw(&key_of("users", all[3].uid()), b"x".to_vec())
        .await;
    let read = s.e.done("GET", &format!("{RULES}/r"), json!(null)).await;
    let list = s.e.done("GET", RULES, json!(null)).await;
    assert_eq!(list["items"], json!([read]));
    let said = vec![
        shown(0, Some("on"), "active"),
        shown(1, Some("off"), "disabled"),
        shown(2, None, "gone"),
    ];
    assert_eq!(read["status"], status(said));
    s.end().await;
}

/// Reads as the store does, but for local users' records alone, which it reads so many times and no more. It
/// counts in how many reads it did not.
pub(super) struct UsersUnread(
    pub(super) Store,
    pub(super) AtomicUsize,
    pub(super) AtomicUsize,
);

impl ReadIndexed for UsersUnread {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            let of_user = |k: &Key| k.as_str().contains("/local/users/");
            let is_it = !set.keys().is_empty() && set.keys().iter().all(of_user);
            let left = |n: usize| n.checked_sub(1);
            if is_it
                && (self
                    .1
                    .fetch_update(Ordering::SeqCst, Ordering::SeqCst, left))
                .is_err()
            {
                self.2.fetch_add(1, Ordering::SeqCst);
                return Err("no answer".into());
            }
            Ok(self.0.read_set(&set).await?)
        })
    }
}

/// When the users that a deny rule names cannot be read, who made the rule is told that it is there, and the
/// rules are listed: what is not known of the users is left out.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_is_shown_when_its_users_are_not_read() {
    let mut s = SignedIn::new().await;
    let off = s.local_user("off").await;
    let disabled = off.disabled().unwrap().encode().unwrap();
    s.e.put_raw(&key_of("users", off.uid()), disabled).await;
    // Once for the check of who is named, and not for the answer.
    let (reads, failed) = (AtomicUsize::new(1), AtomicUsize::new(0));
    let source = Arc::new(UsersUnread(s.e.store.clone(), reads, failed));
    s.e.st.seam = s.e.st.seam.clone().with_read_index(source.clone());
    let about = || rule("acme", &[local(None, off.uid())], &[]);
    let new = |name: &str| format!("{RULES}?deny_rule_id={name}");
    let made = s.e.done("POST", &new("r"), about()).await;
    assert_eq!(made["status"], json!({"state": "active"}));
    source.2.store(0, Ordering::SeqCst);
    let one = s.e.done("GET", &format!("{RULES}/r"), json!(null)).await;
    assert_eq!(one, made);
    let for_one = source.2.swap(0, Ordering::SeqCst);
    source.1.store(1, Ordering::SeqCst);
    let second = s.e.done("POST", &new("s"), about()).await;
    source.2.store(0, Ordering::SeqCst);
    let list = s.e.done("GET", RULES, json!(null)).await;
    assert_eq!(list["items"], json!([made, second]));
    // The second rule does not ask again.
    assert_eq!(source.2.load(Ordering::SeqCst), for_one);
    assert!(for_one > 0);
    s.end().await;
}

/// Who may delete a user and not list the deny rules is told that one names the user, and not which.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_names_a_deny_rule_to_who_may_list_them() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    s.does(&ada, "POST", &format!("{ANN}:disable"), json!({}))
        .await;
    let about = rule("acme", &[local(None, uid_of(&made["user"]))], &[]);
    let new = format!("{RULES}?deny_rule_id=secret-name");
    s.e.done("POST", &new, about).await;
    s.e.role("remover", 1, &["iam.users.delete"]).await;
    s.e.give_own(ACME, "remover", "eve").await;
    let eve = s.signed("eve").await;
    for (who, is_told) in [(&ada, true), (&eve, false)] {
        let (status, v) = s.by(who, "DELETE", ANN, json!(null)).await;
        let says = message(&v);
        assert!(status == 400 && says.contains("deny rules name"), "{v}");
        assert_eq!(says.contains("secret-name"), is_told, "{v}");
    }
    s.end().await;
}

/// So is who may not list the eligibilities of one that names the user.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_names_an_eligibility_to_who_may_list_them() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    s.does(&ada, "POST", &format!("{ANN}:disable"), json!({}))
        .await;
    let [asks, _] = naming(&all_of("acme"), "viewer", uid_of(&made["user"]));
    let at = s.lets(asks).await;
    s.e.role("remover", 1, &["iam.users.delete"]).await;
    s.e.give_own(ACME, "remover", "eve").await;
    let eve = s.signed("eve").await;
    for (who, is_told) in [(&ada, true), (&eve, false)] {
        let (status, v) = s.by(who, "DELETE", ANN, json!(null)).await;
        let says = message(&v);
        assert!(status == 400 && says.contains("these eligibilities"), "{v}");
        let is_named = says.contains(at.strip_prefix("/v1/").unwrap());
        assert_eq!(is_named, is_told, "{v}");
    }
    s.end().await;
}

/// A write that a user was let in for is refused once an administrator disabled them or ended their sessions.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_write_decided_before_a_disable_is_refused() {
    let (s, ada) = with_ada().await;
    s.e.done("POST", NEW_NETWORK, network()).await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    s.gives(WEB, "editor", local(None, uid)).await;
    for how in ["revokeSessions", "disable"] {
        let session = s.session_of(&s.user_at(uid).await).await;
        assert_eq!(s.patch(&session, async || ()).await.0, 200, "{how}");
        let was = s.e.raw(NETWORK_KEY).await;
        let act = async || {
            s.does(&ada, "POST", &format!("{ANN}:{how}"), json!({}))
                .await;
        };
        let (status, v) = s.patch(&session, act).await;
        assert_eq!(status, 401, "{how}: {v}");
        assert_eq!(s.e.raw(NETWORK_KEY).await, was, "{how}");
    }
    s.end().await;
}

/// Who asks for a user by name does not change another, who has the name by the time of the write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_user_of_the_name_is_not_meant() {
    let (s, ada) = with_ada().await;
    s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let other = super::local::named(s.e.acme, Uuid::now_v7(), "ann");
    let (read, go) = s.e.store.pause_after_next_get(at(NAME_KEY));
    let meanwhile = async {
        read.await.unwrap();
        let put = |key: &str, value| Operation::Put {
            key: at(key),
            value,
        };
        let writes = vec![
            put(NAME_KEY, other.at_name().unwrap()),
            put(&key_of("users", other.uid()), other.encode().unwrap()),
        ];
        s.e.moves(&org(), writes).await;
        drop(go);
    };
    let uri = format!("{ANN}:disable");
    let disable = s.by(&ada, "POST", &uri, json!({}));
    let ((status, v), ()) = tokio::join!(disable, meanwhile);
    assert_eq!((status, &v["error"]["status"]), (409, &json!("ABORTED")));
    assert!(!s.user_at(other.uid()).await.is_disabled());
    s.end().await;
}

/// While the organization is frozen a user can still be disabled, and read. They cannot be created or let in
/// again, and their sessions are not ended by themselves: that writes each time it is asked for. So does a
/// reset; a passkey that was stolen is taken away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_are_not_revoked_under_a_freeze() {
    for level in LEVELS {
        let (s, ada) = with_ada().await;
        let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
        s.e.enrols(&made, &["laptop", "stolen"]).await;
        let uid = uid_of(&made["user"]);
        let session = s.session_of(&s.user_at(uid).await).await;
        s.e.freeze_to(&org(), level).await;
        let named = json!({"etag": made["user"]["metadata"]["etag"]});
        for (method, uri, body) in [
            ("POST", format!("{USERS}?user_id=bob"), json!({})),
            ("POST", format!("{ANN}:enable"), named),
            ("POST", format!("{ANN}:revokeSessions"), json!({})),
            ("POST", format!("{ANN}:resetPasskeys"), json!({})),
            ("POST", format!("{ANN}:rename"), json!({"name": "eve"})),
            ("PATCH", ANN.to_owned(), json!({"spec": {}})),
            ("DELETE", ANN.to_owned(), json!({})),
        ] {
            let (status, v) = s.by(&ada, method, &uri, body).await;
            assert_eq!(status, 403, "{level}, {method} {uri}: {v}");
            assert_eq!(reason(&v), "FROZEN", "{level}, {method} {uri}: {v}");
        }
        assert_eq!(s.get(WHOAMI, &session).await.0, 200, "{level}");
        let remove = format!("{ANN}:removePasskey");
        let user = s.does(&ada, "POST", &remove, json!({"name": "stolen"}));
        assert_eq!(passkeys_of(&user.await), ["laptop"], "{level}");
        assert_eq!(s.get(WHOAMI, &session).await.0, 401, "{level}");
        let session = s.session_of(&s.user_at(uid).await).await;
        let disable = format!("{ANN}:disable");
        s.does(&ada, "POST", &disable, json!({})).await;
        assert_eq!(s.get(WHOAMI, &session).await.0, 401, "{level}");
        for uri in [USERS, ANN] {
            assert_eq!(s.get(uri, &ada).await.0, 200, "{level}, {uri}");
        }
        s.end().await;
    }
}

/// Nobody disables themself, or the only one left who administers the organization, without saying that they
/// know it. Who says so does: a passkey that was stolen can always be stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_disable_that_locks_out_is_acknowledged() {
    let m = Emergency::new().await;
    let s = &m.s;
    let mut both = Vec::new();
    for name in ["ann", "bob"] {
        let new = format!("{USERS}?user_id={name}");
        let made = s.e.done("POST", &new, json!({})).await;
        let uid = uid_of(&made["user"]);
        s.gives(ACME, "admin", local(None, uid)).await;
        both.push(uid);
    }
    let disable = |name: &str| format!("{USERS}/{name}:disable");
    let (ann, bob) = (disable("ann"), disable("bob"));
    let locks = |(status, v): (u16, Value), why: &str| {
        assert_eq!(status, 409, "{v}");
        assert_eq!(v["error"]["status"], "WOULD_LOCK_OUT", "{v}");
        assert!(message(&v).contains(why), "{v}");
    };
    let by_key = async |uri: &str, body: Value| {
        let (status, v) = s.e.by_key("POST", uri, body).await;
        (status.as_u16(), v)
    };
    let session = s.session_of(&s.user_at(both[0]).await).await;
    let reset = |uri: &str| uri.replace(":disable", ":resetPasskeys");
    for uri in [&ann, &reset(&ann)] {
        locks(s.by(&session, "POST", uri, json!({})).await, "this is you");
    }

    // Of the last two, both at once: one is left.
    let (a, b) = tokio::join!(by_key(&ann, json!({})), by_key(&bob, json!({})));
    let (done, left, uri) = if a.0 == 200 {
        (a, b, &bob)
    } else {
        (b, a, &ann)
    };
    assert_eq!(done.0, 200, "{}", done.1);
    locks(left, "nobody else has the role admin");
    // A role with a condition, another role, and one on a project administer nothing here.
    s.e.grant_under(&org(), "admin", "eve", cond("yes")).await;
    s.e.grant(&org(), "editor", "eve").await;
    s.e.grant(&web(), "admin", "eve").await;
    locks(
        by_key(uri, json!({})).await,
        "nobody else has the role admin",
    );
    // Somebody of an identity provider does.
    let binding = s.e.grant(&org(), "admin", "ada").await;
    let on = by_key(uri, json!({})).await.1;
    assert_eq!(on["status"]["state"], "disabled");
    let named = json!({"etag": on["metadata"]["etag"]});
    let (status, v) = by_key(&uri.replace(":disable", ":enable"), named).await;
    assert_eq!(status, 200, "{v}");
    s.e.revoke(&org(), &binding).await;
    locks(
        by_key(uri, json!({})).await,
        "nobody else has the role admin",
    );

    // A reset of the last one shuts everybody out until the code is used, and is asked for in the same way, of
    // the one account that may reset an administrator.
    let cookie = m.cookie().await;
    let by_account = async |body: Value| {
        let (status, _, v) = s.send(cooked("POST", &reset(uri), &cookie, body)).await;
        (status.as_u16(), v)
    };
    locks(
        by_account(json!({})).await,
        "nobody else has the role admin",
    );
    assert_eq!(by_account(acknowledged()).await.0, 200);

    // By themself, who is the last one too.
    let (n, name) = if *uri == ann { (0, "ann") } else { (1, "bob") };
    let session = s.session_of(&s.user_at(both[n]).await).await;
    let v = s.does(&session, "POST", uri, acknowledged()).await;
    assert_eq!(v["metadata"]["name"], name);
    assert_eq!(s.get(WHOAMI, &session).await.0, 401);
    // With no administrator at all there is none to be the last.
    s.e.done("POST", &format!("{USERS}?user_id=max"), json!({}))
        .await;
    s.e.done("POST", &disable("max"), json!({})).await;
    m.s.end().await;
}

/// That a reset was refused as one of the emergency account's alone.
fn refused_for_the_account((status, v): &(u16, Value)) {
    assert_eq!(*status, 403, "{v}");
    let reason = &v["error"]["details"][0]["reason"];
    assert_eq!(reason, "EMERGENCY_ACCOUNT_ONLY", "{v}");
    assert!(message(v).contains("Sign in with it"), "{v}");
}

/// Owner's decision Q864: whoever has a user's code is that user, so nobody who has `admin`, for good or for a
/// time, a person or a program, resets another administrator, nor does the operator. The emergency account does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_alone_resets_an_administrator() {
    let mut m = Emergency::new().await;
    let says = Says::new();
    let _program = m.s.e.judged_by(move |request| says.of(request));
    m.s.app = web_app_at(&m.s.e.st, &m.s.keys, ORIGIN);
    let s = &m.s;
    s.e.grant(&org(), "admin", "ada").await;
    s.e.grant_under(&org(), "admin", "tim", cond("x")).await;
    s.e.grant(&org(), "viewer", "eve").await;
    s.e.new_account("app").await;
    s.e.new_key("app", "ci", 1).await;
    s.e.done("POST", ACME, acme_s("admin", "app")).await;
    let (ada, tim) = (s.signed("ada").await, s.signed("tim").await);
    let eve = s.signed("eve").await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let new_bob = format!("{USERS}?user_id=bob");
    s.does(&ada, "POST", &new_bob, json!({})).await;
    let reset = format!("{ANN}:resetPasskeys");
    let bobs = format!("{USERS}/bob:resetPasskeys");
    let by_app = async |uri: &str| {
        let (status, _, v) = s.send(by_account(1, "POST", uri, json!({}))).await;
        (status.as_u16(), v)
    };
    // Another role, and `admin` on a project, keep nobody from it.
    s.gives(ACME, "editor", local(None, uid)).await;
    s.gives(WEB, "admin", local(None, uid)).await;
    s.does(&tim, "POST", &reset, json!({})).await;
    assert_eq!(by_app(&reset).await.0, 200);

    s.gives(ACME, "admin", local(None, uid)).await;
    let before = s.everything().await;
    for body in [json!({}), acknowledged()] {
        for who in [&ada, &tim] {
            refused_for_the_account(&s.by(who, "POST", &reset, body.clone()).await);
        }
        let (status, v) = s.e.by_key("POST", &reset, body).await;
        refused_for_the_account(&(status.as_u16(), v));
    }
    refused_for_the_account(&by_app(&reset).await);
    // Who may reset nobody learns nothing by it of who is an administrator.
    let told = async |uri: &str| {
        let (status, v) = s.by(&eve, "POST", uri, json!({})).await;
        (status, v["error"]["details"].clone())
    };
    let told_of_bob = told(&bobs).await;
    assert_eq!(told_of_bob.0, 403);
    assert_eq!(told(&reset).await, told_of_bob);
    assert_eq!(s.everything().await, before);

    // Everybody else is still reset, and an administrator by themself once they say that they know.
    s.does(&tim, "POST", &bobs, json!({})).await;
    let ann = s.session_of(&s.user_at(uid).await).await;
    assert_eq!(s.by(&ann, "POST", &reset, json!({})).await.0, 409);
    s.does(&ann, "POST", &reset, acknowledged()).await;
    let cookie = m.cookie().await;
    let (status, _, v) = s.send(cooked("POST", &reset, &cookie, json!({}))).await;
    assert_eq!(status, 200, "{v}");
    assert!(v["code"].is_string());
    // What lets nobody in as them is every administrator's.
    s.does(&tim, "POST", &format!("{ANN}:disable"), json!({}))
        .await;
    refused_for_the_account(&s.by(&ada, "POST", &reset, json!({})).await);
    m.s.end().await;
}

/// Q864: a role binding counts whatever its condition says now, and one that cannot be read may be of that user:
/// neither opens a reset to an administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_role_that_does_not_apply_now_still_guards_a_reset() {
    let m = Emergency::new().await;
    let s = &m.s;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let reset = format!("{ANN}:resetPasskeys");
    let given = s.gives(ACME, "admin", local(None, uid)).await;
    let id = given["metadata"]["uid"].as_str().unwrap();
    let key = format!("iam/orgs/acme/bindings/{id}");
    let mut under: Value = serde_json::from_slice(&s.e.raw(&key).await.value).unwrap();
    under["condition"] = cond("no");
    for stored in [under, json!({"v": 99})] {
        s.e.put(&key, stored.clone()).await;
        refused_for_the_account(&s.by(&ada, "POST", &reset, json!({})).await);
        let cookie = m.cookie().await;
        let (status, _, v) = s.send(cooked("POST", &reset, &cookie, json!({}))).await;
        assert_eq!(status, 200, "{stored}: {v}");
    }
    s.e.delete(&key).await;
    s.does(&ada, "POST", &reset, json!({})).await;
    m.s.end().await;
}

/// Q864: whom an eligibility lets ask for `admin` on the organization, or approve it, is reset by the emergency
/// account alone, as one can become an administrator and the other makes them. One that cannot be read could say
/// so. Another role, another place and a role of the organization's own with the name keep nobody from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_emergency_account_alone_resets_who_may_become_administrator() {
    let m = Emergency::new().await;
    let s = &m.s;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    s.e.done("POST", NEW_TEAM, json!({"spec": {}})).await;
    s.e.role("admin", 1, &["network.networks.list"]).await;
    let reset = format!("{ANN}:resetPasskeys");
    let all = all_of("acme");
    for (on, role) in [
        (&all, "viewer"),
        (&json!(node(&web())), "admin"),
        (&team(), "admin"),
    ] {
        for one in naming(on, role, uid) {
            s.lets(one).await;
        }
    }
    let [asks, approves] = naming(&all, "admin", uid);
    for mut own in [asks.clone(), approves.clone()] {
        own["spec"]["role_owner"] = json!("organization");
        s.lets(own).await;
    }
    // Nor does one for somebody else, one whose identifier at the provider is the text of her uid too.
    s.lets(naming_as(&all, "admin", &uid.to_string())).await;
    let [bob_s, _] = naming(&all, "admin", Uuid::now_v7());
    let bob = json!({"kind": "user", "provider": "idp", "id": "bob"});
    let mut bob_s = bob_s;
    bob_s["spec"]["principal"] = bob;
    s.lets(bob_s).await;
    s.does(&ada, "POST", &reset, json!({})).await;

    let refused_but_to_the_account = async || {
        let before = s.everything().await;
        for body in [json!({}), acknowledged()] {
            refused_for_the_account(&s.by(&ada, "POST", &reset, body.clone()).await);
            let (status, v) = s.e.by_key("POST", &reset, body).await;
            refused_for_the_account(&(status.as_u16(), v));
        }
        assert_eq!(s.everything().await, before);
        let cookie = m.cookie().await;
        let (status, _, v) = s.send(cooked("POST", &reset, &cookie, json!({}))).await;
        assert_eq!(status, 200, "{v}");
    };
    for one in [asks, approves] {
        let at = s.lets(one).await;
        refused_but_to_the_account().await;
        s.e.done("DELETE", &at, json!({})).await;
        s.does(&ada, "POST", &reset, json!({})).await;
    }
    let damaged = "iam/orgs/acme/eligible/damaged";
    s.e.put(damaged, json!({"v": 99})).await;
    refused_but_to_the_account().await;
    s.e.delete(damaged).await;
    s.does(&ada, "POST", &reset, json!({})).await;
    m.s.end().await;
}

/// All eligibilities that an organization can have are looked through for the user, the last one too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_last_eligibility_of_many_names_a_user_too() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let [asks, _] = naming(&all_of("acme"), "admin", uid_of(&made["user"]));
    let last = s.lets(asks).await;
    let zoe_s = s.lets(naming_as(&all_of("acme"), "viewer", "zoe")).await;
    let key_of = |id: &str| format!("iam/orgs/acme/eligible/{id}");
    let zoe_s = zoe_s.rsplit('/').next().unwrap();
    let stored = s.e.raw(&key_of(zoe_s)).await.value;
    let mut stored: Value = serde_json::from_slice(&stored).unwrap();
    s.e.delete(&key_of(zoe_s)).await;
    for n in 1..u128::try_from(MAX_ELIGIBILITIES_PER_ORGANIZATION).unwrap() {
        let id = Uuid::from_u128(n).to_string();
        stored["uid"] = json!(id);
        s.e.put(&key_of(&id), stored.clone()).await;
    }
    let reset = format!("{ANN}:resetPasskeys");
    let (status, v) = s.by(&ada, "POST", &reset, json!({})).await;
    refused_for_the_account(&(status, v.clone()));
    assert!(message(&v).contains("may ask for the role admin"), "{v}");
    s.does(&ada, "POST", &format!("{ANN}:disable"), json!({}))
        .await;
    let (status, v) = s.by(&ada, "DELETE", ANN, json!(null)).await;
    let named = message(&v).contains(last.strip_prefix("/v1/").unwrap());
    assert!(status == 400 && named, "{v}");
    s.end().await;
}

/// Q864: of a reset and an eligibility for `admin` that names the user, or a role `admin` for them, given once the
/// reset has looked for one, the reset is decided again and refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_made_administrator_beside_a_reset_is_not_reset() {
    let (s, ada) = with_ada().await;
    let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let [asks, approves] = naming(&all_of("acme"), "admin", uid);
    let role = gives("admin", local(None, uid));
    for (uri, body) in [(ELIGIBLE, asks), (ELIGIBLE, approves), (ACME, role)] {
        // The reset reads the state key first of all, and again once it has looked for the role, for the
        // question who else administers the organization.
        let state = crate::tenancy::state_key(&org()).unwrap();
        let (first, go) = s.e.store.pause_next_get(state.clone());
        let naming = async {
            first.await.unwrap();
            let (again, go_on) = s.e.store.pause_next_get(state);
            drop(go);
            again.await.unwrap();
            let made = s.e.done("POST", uri, body).await;
            let stored = s.e.raw(&key_of("codes", uid)).await;
            drop(go_on);
            (made, stored)
        };
        let reset = format!("{ANN}:resetPasskeys");
        let reset = s.by(&ada, "POST", &reset, json!({}));
        let (told, (made, code)) = tokio::join!(reset, naming);
        refused_for_the_account(&told);
        assert_eq!(s.e.raw(&key_of("codes", uid)).await, code);
        let one = format!("{uri}/{}", made["metadata"]["uid"].as_str().unwrap());
        s.e.done("DELETE", &one, json!({})).await;
    }
    s.end().await;
}

/// An organization that wants no local users has a deny rule on `iam.users.create`, `iam.users.update` and
/// `iam.users.resetPasskeys`: then nobody makes one or lets one in again, its administrators neither,
/// who can still disable one. It holds while the rule is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_turns_local_users_off() {
    let (s, ada) = with_ada().await;
    s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let rule = json!({"node": node(&org()), "spec": {
        "principals": [{"kind": "all"}],
        "permissions": ["iam.users.create", "iam.users.update", "iam.users.resetPasskeys"],
    }});
    let new = format!("{RULES}?deny_rule_id=no-users");
    s.does(&ada, "POST", &new, rule).await;
    let new = format!("{USERS}?user_id=bob");
    let (disable, enable) = (format!("{ANN}:disable"), format!("{ANN}:enable"));
    let off = s.does(&ada, "POST", &disable, json!({})).await;
    let named = json!({"etag": off["metadata"]["etag"]});
    for (uri, body, permission) in [
        (&new, json!({}), "iam.users.create"),
        (&enable, named.clone(), "iam.users.update"),
        (
            &format!("{ANN}:resetPasskeys"),
            json!({}),
            "iam.users.resetPasskeys",
        ),
    ] {
        let (status, v) = s.by(&ada, "POST", uri, body).await;
        assert_eq!(status, 403, "{v}");
        let details = denied_by(permission, "orgs/acme", &["no-users"]);
        assert_eq!(v["error"]["details"], details);
    }
    let one = format!("{RULES}/no-users");
    s.does(&ada, "DELETE", &one, json!({})).await;
    s.does(&ada, "POST", &enable, named).await;
    s.does(&ada, "POST", &new, json!({})).await;
    s.end().await;
}

/// The guide's limit: whoever has `admin` for a time only can make a user, who is there afterwards, and with
/// the right to give roles make them an administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_user_outlives_the_role_of_who_made_them() {
    let (s, ada) = with_ada().await;
    let binding = s.e.grant(&org(), "admin", "tim").await;
    let tim = s.signed("tim").await;
    let made = s.does(&tim, "POST", NEW_ANN, json!({})).await;
    let uid = uid_of(&made["user"]);
    let role = gives("viewer", local(None, uid));
    s.does(&tim, "POST", ACME, role).await;
    s.e.revoke(&org(), &binding).await;
    assert_eq!(s.get(USERS, &tim).await.0, 403);
    let ann = s.does(&ada, "GET", ANN, json!(null)).await;
    assert_eq!(ann["status"]["state"], json!(UserState::Invited));
    let by = ann["metadata"]["created_by"].as_str().unwrap();
    assert!(by.contains("tim"), "{by}");
    s.end().await;
}

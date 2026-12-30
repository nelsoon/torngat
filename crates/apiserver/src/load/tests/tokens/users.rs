//! An organization's local users as its administrators make and change them (`crate::users`), and what each
//! act does to the user's sessions.

use torngat_accounts::testing::{Device, passkey, site};
use torngat_accounts::{Account, CodeRecord, EnrolmentCode, Found, User as LocalUser};
use torngat_api::session::SESSION_ENDED;
use torngat_api::user::{MAX_USERS_PER_ORGANIZATION, UserState};

use super::super::conditions::cond;
use super::super::grants::WEB;
use super::local::{gives, local};
use super::*;

const USERS: &str = "/v1/orgs/acme/users";
const NEW_ANN: &str = "/v1/orgs/acme/users?user_id=ann";
const ANN: &str = "/v1/orgs/acme/users/ann";
const NAME_KEY: &str = "iam/orgs/acme/local/usernames/ann";

fn key_of(kind: &str, uid: Uuid) -> String {
    format!("iam/orgs/acme/local/{kind}/{uid}")
}

fn message(v: &Value) -> &str {
    v["error"]["message"].as_str().unwrap()
}

fn acknowledged() -> Value {
    json!({"acknowledge_lock_out": true})
}

fn uid_of(user: &Value) -> Uuid {
    serde_json::from_value(user["metadata"]["uid"].clone()).unwrap()
}

/// [`SignedIn`] with a session of `ada`, who is `admin` of the organization.
async fn with_ada() -> (SignedIn, String) {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ada").await;
    let ada = s.signed("ada").await;
    (s, ada)
}

impl SignedIn {
    /// The answer to who has the session `token`.
    async fn by(&self, token: &str, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, _, v) = self.send(request(method, uri, token, body)).await;
        (status.as_u16(), v)
    }

    /// [`SignedIn::by`], done.
    async fn does(&self, token: &str, method: &str, uri: &str, body: Value) -> Value {
        let (status, v) = self.by(token, method, uri, body).await;
        assert_eq!(status, 200, "{method} {uri}: {v}");
        v
    }

    /// What is stored of the user `uid`.
    async fn user_at(&self, uid: Uuid) -> LocalUser {
        let value = self.e.raw(&key_of("users", uid)).await.value;
        LocalUser::decode(self.e.acme, uid, &value).unwrap()
    }

    pub(super) async fn everything(&self) -> Vec<(Key, torngat_store::Versioned)> {
        self.e.store.export().await.unwrap()
    }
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
            assert_eq!(found, json!({"state": "reset", "passkeys": []}));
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
    assert_eq!(on, json!({"state": "invited", "passkeys": []}));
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
/// again, and their sessions are not ended by themselves: that writes each time it is asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_are_not_revoked_under_a_freeze() {
    for level in LEVELS {
        let (s, ada) = with_ada().await;
        let made = s.does(&ada, "POST", NEW_ANN, json!({})).await;
        let session = s.session_of(&s.user_at(uid_of(&made["user"])).await).await;
        s.e.freeze_to(&org(), level).await;
        let named = json!({"etag": made["user"]["metadata"]["etag"]});
        for (uri, body) in [
            (format!("{USERS}?user_id=bob"), json!({})),
            (format!("{ANN}:enable"), named),
            (format!("{ANN}:revokeSessions"), json!({})),
        ] {
            let (status, v) = s.by(&ada, "POST", &uri, body).await;
            assert_eq!(status, 403, "{level}, {uri}: {v}");
            assert_eq!(reason(&v), "FROZEN", "{level}, {uri}: {v}");
        }
        assert_eq!(s.get(WHOAMI, &session).await.0, 200, "{level}");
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
    let s = SignedIn::new().await;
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
    locks(s.by(&session, "POST", &ann, json!({})).await, "this is you");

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
    s.end().await;
}

/// An organization that wants no local users has a deny rule on `iam.users.create` and `iam.users.update`: then
/// nobody makes one or lets one in again, its administrators neither, who can still disable one. It holds
/// while the rule is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_turns_local_users_off() {
    let (s, ada) = with_ada().await;
    s.does(&ada, "POST", NEW_ANN, json!({})).await;
    let rule = json!({"node": node(&org()), "spec": {
        "principals": [{"kind": "all"}], "permissions": ["iam.users.create", "iam.users.update"],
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

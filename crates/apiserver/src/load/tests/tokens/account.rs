//! A service account's key as the credential of a request (`crate::auth::account`).

use torngat_api::iam::{ACCOUNT_DISABLED, KEY_EXPIRED};
use torngat_members::leader::{Current, Leader};
use torngat_pki::admin::AdminFingerprint;

use super::super::accounts::{ALL, acme_s, is_disabled, key};
use super::super::grants::{ACME, WEB};
use super::super::operations::OPERATIONS;
use super::exchange::{Applied, Sees};
use super::session::nothing;
use super::*;
use crate::auth::{MAX_REFUSALS, account, session};

/// The request of a connection that proved the key number `n`.
pub(super) fn by(n: u8, method: &str, uri: &str, body: Value) -> Request<Body> {
    let mut req = request(method, uri, "", body);
    req.headers_mut().remove(header::AUTHORIZATION);
    let proved = testing::proved(Some(AdminFingerprint([n; 32])));
    req.extensions_mut().insert(proved);
    req
}

/// Where the key number `n` of `org` is stored.
fn stored_at(org: &str, n: u8) -> String {
    let half = format!("{n:02x}").repeat(16);
    format!("iam/orgs/{org}/accountkeys/{half}/{half}")
}

impl Env {
    pub(super) async fn uid_of_account(&self, name: &str) -> String {
        let account = self.done("GET", &format!("{ALL}/{name}"), json!({})).await;
        account["metadata"]["uid"].as_str().unwrap().to_owned()
    }
}

impl SignedIn {
    /// With the account `app` of `acme`, whose key `ci` has the number 1.
    pub(super) async fn with_app() -> Self {
        let s = Self::new().await;
        s.e.new_account("app").await;
        s.e.new_key("app", "ci", 1).await;
        s
    }

    /// Gives `app` the role on what `uri` lists the role bindings of: the path of that binding.
    async fn give_app(&self, uri: &str, role: &str) -> String {
        let made = self.e.done("POST", uri, acme_s(role, "app")).await;
        format!("{uri}/{}", made["metadata"]["uid"].as_str().unwrap())
    }

    /// The answer to the request of who proved the key number `n`.
    async fn asks(&self, n: u8, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, _, v) = self.send(by(n, method, uri, body)).await;
        (status.as_u16(), v)
    }

    async fn reads(&self, n: u8, uri: &str) -> (u16, Value) {
        self.asks(n, "GET", uri, json!(null)).await
    }

    /// Changes the stored record of the key number `n`.
    pub(super) async fn change_key(&self, n: u8, change: impl FnOnce(&mut Value)) {
        let path = stored_at("acme", n);
        let was = self.e.store.get(&at(&path)).await.unwrap().unwrap();
        let mut record = serde_json::from_slice(&was.value).unwrap();
        change(&mut record);
        self.e.put(&path, record).await;
    }

    /// Has the key number `n` end at `end`.
    pub(super) async fn key_ends(&self, n: u8, end: time::OffsetDateTime) {
        let end = end.to_offset(time::UtcOffset::UTC);
        let end = end.format(&time::format_description::well_known::Rfc3339);
        self.change_key(n, |r| r["expire_time"] = json!(end.unwrap()))
            .await;
    }

    /// The answer to a request of `app` that writes the network `n1`, with `meanwhile` between its
    /// decision and its write.
    async fn app_writes(&self, meanwhile: impl AsyncFnOnce()) -> (u16, Value) {
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let req = by(1, "PATCH", NETWORK, body);
        self.write(req, NETWORK_KEY, meanwhile).await
    }
}

/// Who proved a key of an account is that account, in that organization, without any role; it does
/// what the roles given to it give, from their commit on and until they are taken away. It calls
/// nothing outside its organization, and no route about a session.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_has_what_is_granted_to_it() {
    let s = SignedIn::with_app().await;
    let me = json!({
        "kind": "service_account", "name": "orgs/acme/serviceAccounts/app",
        "uid": s.e.uid_of_account("app").await,
    });
    assert_eq!(s.reads(1, WHOAMI).await, (200, me));
    assert_eq!(s.reads(1, NETWORKS).await.0, 403);
    let viewer = s.give_app(WEB, "viewer").await;
    assert_eq!(s.reads(1, NETWORKS).await.0, 200);
    assert_eq!(s.asks(1, "POST", NEW_NETWORK, network()).await.0, 403);
    let editor = s.give_app(ACME, "editor").await;
    let (status, v) = s.asks(1, "POST", NEW_NETWORK, network()).await;
    assert_eq!(status, 200, "{v}");
    for binding in [editor, viewer] {
        assert_eq!(s.reads(1, NETWORKS).await.0, 200);
        s.e.done("DELETE", &binding, json!({})).await;
    }
    assert_eq!(s.reads(1, NETWORKS).await.0, 403);

    let nothing = nothing(&s).await;
    for (method, uri) in [
        ("GET", "/v1/version"),
        ("GET", "/v1/roles"),
        ("GET", "/v1/platform/operations/1"),
        ("GET", "/v1/nothing"),
        ("GET", "/v1/platform/nodes"),
        ("GET", "/v1/orgs/system/whoami"),
        ("POST", SESSIONS),
    ] {
        let told = s.asks(1, method, uri, json!({})).await;
        assert_eq!(told, (401, nothing.clone()), "{method} {uri}");
    }
    let (status, v) = s.reads(1, CURRENT).await;
    let said = v["error"]["message"].as_str().unwrap();
    assert!(status == 400 && said.contains("has no session"), "{v}");
    s.end().await;
}

/// Q762 a: a service account stops a provider beside one that cannot be read, as a person of another one
/// does: its own record vouches for it. It needs the permission, and nothing else of it goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_stops_a_provider_beside_a_damaged_one() {
    let s = SignedIn::with_app().await;
    let viewer = s.give_app(ACME, "viewer").await;
    s.damage(DAMAGED_KEY).await;
    assert_eq!(s.asks(1, "POST", STOP_IDP, json!({})).await.0, 403);
    assert!(!s.is_stopped(IDP_KEY).await);

    s.e.delete(DAMAGED_KEY).await;
    s.give_app(ACME, "admin").await;
    s.damage(DAMAGED_KEY).await;
    let enable = format!("{PROVIDER}:enable");
    for (method, uri) in [
        ("GET", WHOAMI),
        ("GET", PROVIDERS),
        ("DELETE", &viewer),
        ("POST", &enable),
    ] {
        let (status, v) = s.asks(1, method, uri, json!({})).await;
        assert_eq!(status, 503, "{method} {uri}: {v}");
    }
    assert_eq!(s.asks(1, "POST", STOP_IDP, json!({})).await.0, 200);
    assert!(s.is_stopped(IDP_KEY).await);
    s.end().await;
}

/// A person who signed in and a service account with its key follow the operations of a project they were
/// given a role on (#555), and of no other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_person_and_a_service_account_follow_an_operation() {
    let s = SignedIn::with_app().await;
    let ann = s.signed("ann").await;
    s.e.operation_of_web(1).await;
    let one = format!("{OPERATIONS}/{}", Uuid::from_u128(1));
    let read = async |uri: &str| {
        let (by_ann, _, _) = s.get(uri, &ann).await;
        [by_ann.as_u16(), s.reads(1, uri).await.0]
    };
    for uri in [&one, OPERATIONS] {
        assert_eq!(read(uri).await, [403, 403], "{uri}");
    }
    s.e.grant(&web(), "viewer", "ann").await;
    s.give_app(WEB, "viewer").await;
    for uri in [&one, OPERATIONS] {
        assert_eq!(read(uri).await, [200, 200], "{uri}");
        let elsewhere = uri.replace("web", "dev");
        assert_eq!(read(&elsewhere).await, [403, 403], "{elsewhere}");
    }
    s.end().await;
}

/// S-R2: a request with a certificate is judged by it alone, whatever bearer comes too: a good session
/// adds nothing to an account's key and does not stand in for a key that is nobody's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_header_is_read_with_an_account_key() {
    let s = SignedIn::with_app().await;
    s.e.grant(&web(), "viewer", "ann").await;
    let ann = s.signed("ann").await;
    assert_eq!(s.get(NETWORKS, &ann).await.0, 200);
    let with = |n: u8, uri: &str| {
        let mut req = request("GET", uri, &ann, json!(null));
        let proved = testing::proved(Some(AdminFingerprint([n; 32])));
        req.extensions_mut().insert(proved);
        req
    };
    let (_, _, v) = s.send(with(1, WHOAMI)).await;
    assert_eq!(v["kind"], "service_account");
    assert_eq!(s.send(with(1, NETWORKS)).await.0, 403);
    let nothing = nothing(&s).await;
    let (status, _, v) = s.send(with(2, NETWORKS)).await;
    assert_eq!((status.as_u16(), v), (401, nothing));
    s.end().await;
}

/// S-R2: a key that the list of administrators has is an administrator's, though an account has it too;
/// an account's is no administrator's; and while that list cannot be read, nobody is told who they are.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_certificate_is_the_key_an_account_or_nothing() {
    let s = SignedIn::with_app().await;
    assert_eq!(s.reads(1, WHOAMI).await.1["kind"], "service_account");
    assert_eq!(s.reads(2, WHOAMI).await, (401, nothing(&s).await));

    let ci = AdminFingerprint([1; 32]);
    let keys = crate::admin_keys::AdminKeys::one(Name::new("laptop").unwrap(), ci);
    testing::write_keys(&s.e.store, &keys).await;
    tokio::time::sleep(crate::admin_keys::CACHE_MAX_AGE).await;
    // An administrator's does nothing on the customers' side.
    let (status, v) = s.reads(1, WHOAMI).await;
    assert_eq!((status, reason(&v)), (403, &json!("ADMIN_KEY_REFUSED")));
    s.e.put_raw("platform/settings/adminkeys", b"{}".to_vec())
        .await;
    tokio::time::sleep(crate::admin_keys::CACHE_MAX_AGE).await;
    assert_eq!(s.reads(1, WHOAMI).await.0, 500);
    s.end().await;
}

/// A service account's key is a credential where a session is: on the network listener of the customers'
/// side, where a program gives the gate what it needs for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_the_customers_network_listener_takes_an_account_key() {
    let s = SignedIn::with_app().await;
    let whoami = |listener: Option<Listener>| {
        let mut req = by(1, "GET", WHOAMI, json!(null));
        req.extensions_mut().remove::<Listener>();
        listener.map(|l| req.extensions_mut().insert(l));
        req
    };
    for (listener, want) in [
        (Some(Listener::Network), 200),
        (Some(Listener::Loopback), 401),
        (None, 401),
    ] {
        assert_eq!(s.send(whoami(listener)).await.0, want, "{listener:?}");
    }
    let app = crate::router(s.e.st.clone());
    let answer = app.oneshot(whoami(Some(Listener::Network))).await.unwrap();
    assert_eq!(answer.status(), 401);
    s.end().await;
}

/// S-R3: a key is looked up under the organization of the path: on another's it is nobody's, also with
/// its record copied there. Recorded in both, it is the account of each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_key_of_one_organization_is_401_on_another_s_path() {
    const THERE: &str = "/v1/orgs/beta/whoami";
    let s = SignedIn::with_app().await;
    testing::write_project(&s.e.store, "beta", "web").await;
    let nothing = nothing(&s).await;
    for uri in [THERE, "/v1/orgs/none/whoami"] {
        assert_eq!(s.reads(1, uri).await, (401, nothing.clone()), "{uri}");
    }
    let record = s.e.store.get(&at(&stored_at("acme", 1))).await;
    let record = record.unwrap().unwrap().value;
    s.e.put_raw(&stored_at("beta", 1), record).await;
    assert_eq!(s.reads(1, THERE).await, (401, nothing));
    s.e.delete(&stored_at("beta", 1)).await;

    let of_beta = ALL.replace("acme", "beta");
    let make = format!("{of_beta}?service_account_id=robot");
    s.e.done("POST", &make, json!({})).await;
    let keys = format!("{of_beta}/robot/keys");
    s.e.done("POST", &keys, key("ci", 1)).await;
    for (uri, name) in [
        (THERE, "orgs/beta/serviceAccounts/robot"),
        (WHOAMI, "orgs/acme/serviceAccounts/app"),
    ] {
        assert_eq!(s.reads(1, uri).await.1["name"], name);
    }
    s.end().await;
}

/// S-R5: a key is refused from the commit on that takes it away: its removal, the delete of its
/// account, the end of its organization; and so is one whose record cannot be read, of another version
/// or with a field that nothing enforces yet. All of them as a key that nobody knows.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_account_key_is_refused_at_once() {
    let s = SignedIn::with_app().await;
    let nothing = nothing(&s).await;
    let refused = async |what: &str| {
        for uri in [WHOAMI, NETWORKS] {
            assert_eq!(s.reads(1, uri).await, (401, nothing.clone()), "{what}");
        }
    };
    let good = async || assert_eq!(s.reads(1, WHOAMI).await.0, 200);
    good().await;
    let was = s.e.store.get(&at(&stored_at("acme", 1))).await;
    let was = was.unwrap().unwrap().value;
    for (field, value) in [
        ("v", json!(2)),
        ("ceiling", json!("read")),
        ("owner", json!({"kind": "project", "project": "web"})),
        ("organization_uid", json!(Uuid::from_u128(9))),
    ] {
        s.change_key(1, |r| r[field] = value).await;
        refused(field).await;
        s.e.put_raw(&stored_at("acme", 1), was.clone()).await;
    }
    good().await;
    s.e.done("DELETE", &format!("{ALL}/app/keys/ci"), json!({}))
        .await;
    refused("removed").await;
    s.e.new_key("app", "ci", 1).await;
    good().await;
    s.e.done("DELETE", &format!("{ALL}/app"), json!({})).await;
    refused("the account deleted").await;
    s.e.new_account("app").await;
    s.e.new_key("app", "ci", 1).await;
    good().await;
    s.gone(Vec::new()).await;
    refused("the organization gone").await;
    s.end().await;
}

/// S-R5: what takes a key away between the decision and the commit wins: nothing is written, and the
/// answer is the one to a new request. Every write of an account moves the organization's state key,
/// on which the write rests too; the last case is without that: the key's record alone is enough.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_removed_between_the_two_reads_makes_no_write() {
    let ci = format!("{ALL}/app/keys/ci");
    let app = format!("{ALL}/app");
    for (method, uri, body, why) in [
        ("DELETE", &ci, json!({}), json!(null)),
        ("DELETE", &app, json!({}), json!(null)),
        ("PATCH", &app, is_disabled(true), json!(ACCOUNT_DISABLED)),
        ("the record", &stored_at("acme", 1), json!({}), json!(null)),
    ] {
        let s = SignedIn::with_app().await;
        s.give_app(WEB, "editor").await;
        assert_eq!(s.asks(1, "POST", NEW_NETWORK, network()).await.0, 200);
        let stored = async || s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
        let (status, v) = s.app_writes(async || {}).await;
        assert_eq!(status, 200, "{v}");
        let was = stored().await;
        let taken = async || match method {
            "the record" => s.e.delete(uri).await,
            _ => drop(s.e.done(method, uri, body).await),
        };
        let (status, v) = s.app_writes(taken).await;
        assert_eq!((status, reason(&v)), (401, &why), "{method} {uri}: {v}");
        assert_eq!(stored().await, was, "{method} {uri}");
        s.end().await;
    }
}

/// S-R5: a request is of one account from its decision to its write. A key that is another's by then,
/// one with the same role, writes nothing: not as the other, nor as the one that is gone. So for an
/// account made again under the name, and for an administrator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_is_another_s_by_its_write_makes_none() {
    for by_then in ["other", "app", "an administrator"] {
        let s = SignedIn::with_app().await;
        s.give_app(WEB, "editor").await;
        assert_eq!(s.asks(1, "POST", NEW_NETWORK, network()).await.0, 200);
        let was = s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
        let moved = async || {
            s.e.done("DELETE", &format!("{ALL}/app"), json!({})).await;
            if by_then == "an administrator" {
                let ci = AdminFingerprint([1; 32]);
                let keys = crate::admin_keys::AdminKeys::one(Name::new("laptop").unwrap(), ci);
                testing::write_keys(&s.e.store, &keys).await;
                return tokio::time::sleep(crate::admin_keys::CACHE_MAX_AGE).await;
            }
            s.e.new_account(by_then).await;
            s.e.new_key(by_then, "ci", 1).await;
            s.e.done("POST", WEB, acme_s("editor", by_then)).await;
        };
        let (status, v) = s.app_writes(moved).await;
        assert_eq!((status, reason(&v)), (401, &json!(null)), "{by_then}: {v}");
        assert_eq!(s.e.store.get(&at(NETWORK_KEY)).await.unwrap(), was);
        // Whose it is now does what they may, which is nothing here for an administrator.
        let body = json!({"labels": {"at": Uuid::now_v7()}});
        let may = if by_then == "an administrator" {
            403
        } else {
            200
        };
        assert_eq!(s.asks(1, "PATCH", NETWORK, body).await.0, may, "{by_then}");
        s.end().await;
    }
}

/// Who proved a key that is over, or of a disabled account, reads the answer that says so, also when
/// they were still sending their request, and then has no connection any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn who_came_with_an_ended_key_reads_why() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let s = SignedIn::with_app().await;
    let proved = testing::proved(Some(AdminFingerprint([1; 32])));
    let app = s.app.clone().layer(axum::Extension(proved));
    let at = super::console::serve(app, &an_address()).await;
    let half = vec![b' '; 1 << 20];
    let head = format!(
        "POST {NEW_NETWORK} HTTP/1.1\r\nhost: api\r\ncontent-type: application/json\r\n\
         content-length: {}\r\n\r\n",
        2 * half.len()
    );
    let asked = async || {
        let mut conn = tokio::net::TcpStream::connect(at).await.unwrap();
        conn.write_all(head.as_bytes()).await.unwrap();
        // The answer is there before the rest is sent.
        let mut first = [0; 12];
        conn.read_exact(&mut first).await.unwrap();
        for _ in 0..2 {
            conn.write_all(&half).await.unwrap();
        }
        let mut rest = String::new();
        conn.read_to_string(&mut rest).await.unwrap();
        assert_eq!(&first, b"HTTP/1.1 401");
        rest
    };
    let told = async || {
        let read = tokio::time::timeout(Duration::from_secs(30), asked()).await;
        assert!(read.is_ok(), "stalled: no answer read to its end");
        read.unwrap()
    };
    s.key_ends(1, now()).await;
    assert!(told().await.contains(KEY_EXPIRED));
    let app = format!("{ALL}/app");
    s.e.done("PATCH", &app, is_disabled(true)).await;
    assert!(told().await.contains(ACCOUNT_DISABLED));
    s.end().await;
}

/// S-R5: who proved a key that is over, or of a disabled account, is told so: it is theirs. That is no
/// guess: it costs their address nothing. An account enabled again has its keys again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_ended_key_is_refused_with_its_reason() {
    let s = SignedIn::with_app().await;
    let from = an_address();
    let whoami = async || {
        let mut req = by(1, "GET", WHOAMI, json!(null));
        req.extensions_mut().insert(from.clone());
        let (status, head, v) = s.send(req).await;
        assert!(head.get("retry-after").is_none());
        (status.as_u16(), reason(&v).clone())
    };
    let app = format!("{ALL}/app");
    s.e.done("PATCH", &app, is_disabled(true)).await;
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(whoami().await, (401, json!(ACCOUNT_DISABLED)));
    }
    let read = s.e.done("GET", &app, json!({})).await;
    let mut enabled = is_disabled(false);
    enabled["etag"] = read["metadata"]["etag"].clone();
    s.e.done("PATCH", &app, enabled).await;
    assert_eq!(whoami().await.0, 200);
    s.key_ends(1, now()).await;
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(whoami().await, (401, json!(KEY_EXPIRED)));
    }
    s.end().await;
}

/// S-R5: a key that ends while its request runs writes nothing, though nothing changed in the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_that_ended_before_the_commit_writes_nothing() {
    let s = SignedIn::with_app().await;
    s.give_app(WEB, "editor").await;
    assert_eq!(s.asks(1, "POST", NEW_NETWORK, network()).await.0, 200);
    let was = s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
    // Long enough for a busy machine to be let in before.
    let ends = now() + Duration::from_secs(10);
    s.key_ends(1, ends).await;
    let over = async || {
        while now() <= ends {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let (status, v) = s.app_writes(over).await;
    assert_eq!((status, reason(&v)), (401, &json!(KEY_EXPIRED)), "{v}");
    assert_eq!(s.e.store.get(&at(NETWORK_KEY)).await.unwrap(), was);
    s.end().await;
}

/// S-R7: a role is given to an account by its uid: one made again under the name, with the same key, has
/// none of what the first one had.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_grant_to_an_account_made_again_does_not_apply() {
    let s = SignedIn::with_app().await;
    s.give_app(WEB, "viewer").await;
    assert_eq!(s.reads(1, NETWORKS).await.0, 200);
    let was = s.reads(1, WHOAMI).await.1;
    s.e.done("DELETE", &format!("{ALL}/app"), json!({})).await;
    s.e.new_account("app").await;
    s.e.new_key("app", "ci", 1).await;
    let (status, is) = s.reads(1, WHOAMI).await;
    assert_eq!((status, &is["name"]), (200, &was["name"]));
    assert_ne!(is["uid"], was["uid"]);
    assert_eq!(s.reads(1, NETWORKS).await.0, 403);
    s.end().await;
}

/// S-R4: a key that nobody recorded costs one small read and begins none for a decision. At most 64 are
/// made at once: one more, of a good key too, is told to come again and is not counted. They have those
/// places for themselves: a person with a session goes on, and an administrator's key has its answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_account_keys_cost_a_bounded_number_of_reads() {
    let mut s = SignedIn::with_app().await;
    s.give_app(WEB, "viewer").await;
    let ann = s.signed("ann").await;
    let held = s.held();
    assert_eq!((account::READS, session::READS), (64, 64));
    let send = |req: Request<Body>| tokio::spawn(s.app.clone().oneshot(req));
    let guesses: Vec<_> = (0..account::READS)
        .map(|_| send(by(2, "GET", NETWORKS, json!(null))))
        .collect();
    held.until_entered(account::READS).await;
    let from = an_address();
    for n in [1, 3] {
        for _ in 0..2 * MAX_REFUSALS {
            let mut req = by(n, "GET", NETWORKS, json!(null));
            req.extensions_mut().insert(from.clone());
            let (status, head, _) = s.send(req).await;
            assert_eq!(status, 503, "{n}");
            assert_eq!(head["retry-after"], "1");
        }
    }
    assert_eq!(held.entered.load(Ordering::SeqCst), account::READS);
    // The session's own read. An administrator's key has none, but for what support was approved (#552).
    let person = send(request("GET", WHOAMI, &ann, json!(null)));
    held.until_entered(account::READS + 1).await;
    let mut admin = by(1, "GET", NETWORKS, json!(null));
    admin.extensions_mut().insert(testing::admin());
    let admin = send(admin);
    held.until_entered(account::READS + 2).await;
    // The person's decision reads too.
    let reads = account::READS + 3;
    held.go.add_permits(reads);
    assert_eq!(admin.await.unwrap().unwrap().status(), 403);
    assert_eq!(person.await.unwrap().unwrap().status(), 200);
    for told in guesses {
        assert_eq!(told.await.unwrap().unwrap().status(), 401);
    }
    assert_eq!(held.entered.load(Ordering::SeqCst), reads);
    held.go.add_permits(2);
    assert_eq!(s.reads(1, NETWORKS).await.0, 200);
    assert_eq!(held.entered.load(Ordering::SeqCst), reads + 2);
    s.end().await;
}

/// S-R4: a key that nobody recorded counts against its address, once however often it comes: past ten such
/// keys the address is held back, and nothing more is read for it. A good key never counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_account_key_costs_its_address_a_refusal() {
    let mut s = SignedIn::with_app().await;
    let held = s.held();
    held.go.add_permits(1000);
    let from = an_address();
    let whoami = async |n: u8| {
        let mut req = by(n, "GET", WHOAMI, json!(null));
        req.extensions_mut().insert(from.clone());
        s.send(req).await.0.as_u16()
    };
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(whoami(1).await, 200);
    }
    let before = held.entered.load(Ordering::SeqCst);
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(whoami(2).await, 401);
    }
    assert_eq!(whoami(1).await, 200);
    for n in 3..=11 {
        assert_eq!(whoami(n).await, 401);
    }
    for n in [1, 2] {
        assert_eq!(whoami(n).await, 429);
    }
    let reads = held.entered.load(Ordering::SeqCst) - before;
    assert_eq!(reads, 3 * MAX_REFUSALS as usize + 1);
    s.end().await;
}

/// While a key cannot be told from another, nobody is refused for good: `503` to come again, and never
/// `401`: where the store does not answer, and where the organization's state cannot be read.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_key_that_cannot_be_read_is_told_to_come_again() {
    let mut s = SignedIn::with_app().await;
    let whole = s.app.clone();
    let fails = Arc::new(Fails(AtomicUsize::new(0)));
    s.e.st.seam = s.e.st.seam.clone().with_read_index(fails);
    s.app = customers(&s.e.st, &s.keys);
    let from = an_address();
    let again = async |s: &SignedIn| {
        for _ in 0..=MAX_REFUSALS {
            let mut req = by(1, "GET", WHOAMI, json!(null));
            req.extensions_mut().insert(from.clone());
            let (status, head, v) = s.send(req).await;
            assert_eq!(status, 503, "{v}");
            assert_eq!(head["retry-after"], "1");
        }
    };
    again(&s).await;
    s.app = whole;
    s.e.put_raw(state_key(&org()).unwrap().as_str(), b"{}".to_vec())
        .await;
    again(&s).await;
    s.end().await;
}

/// Off the leader a key that is no administrator's is not looked for: it is told to come again, a good one
/// as a bad one, with no address, and is not counted. An administrator's is not sent on: the
/// leader would refuse it too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_the_leader_an_account_key_is_told_to_come_again() {
    let s = SignedIn::with_app().await;
    let mut st = s.e.st.clone();
    let peer = (
        Name::new("other").unwrap(),
        "192.0.2.7:7000".parse().unwrap(),
    );
    st.leader = Leader::new(Sees(Some(2)), Arc::new(move |_| Some(peer.clone())));
    st.current = Current::new(Sees(Some(2)));
    assert!(st.current.read_from(Arc::new(Applied)));
    let app = customers(&st, &s.keys);
    let from = an_address();
    let send = async |mut req: Request<Body>| {
        req.extensions_mut().insert(from.clone());
        app.clone().oneshot(req).await.unwrap()
    };
    for n in [1, 2] {
        for _ in 0..=MAX_REFUSALS {
            let told = send(by(n, "GET", WHOAMI, json!(null))).await;
            assert_eq!(told.status(), 503, "{n}");
            assert_eq!(told.headers()["retry-after"], "1");
            assert!(told.headers().get("location").is_none());
        }
    }
    let mut admin = by(1, "GET", WHOAMI, json!(null));
    admin.extensions_mut().insert(testing::admin());
    let told = send(admin).await;
    assert_eq!(told.status(), 403);
    assert!(told.headers().get("location").is_none());
    s.end().await;
}

/// A deny rule holds back an account that has the role: one about all accounts, and one about this one.
/// With `admin` the account may delete the rule (owner's decision Q749 b): a rule stops a mistake, not
/// who holds `admin`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_refuses_a_service_account_which_with_admin_deletes_it() {
    let s = SignedIn::with_app().await;
    s.give_app(ACME, "admin").await;
    assert_eq!(s.asks(1, "POST", NEW_NETWORK, network()).await.0, 200);
    let one = json!({
        "kind": "service_account", "owner": {"kind": "organization", "org": "acme"},
        "account": "app", "account_uid": s.e.uid_of_account("app").await,
    });
    for about in [json!({"kind": "service_accounts"}), one] {
        s.rule_about("quiet", json!([about])).await;
        let label = async || {
            let body = json!({"labels": {"at": Uuid::now_v7()}});
            s.asks(1, "PATCH", NETWORK, body).await
        };
        refused_by("quiet", label().await);
        assert_eq!(s.reads(1, NETWORKS).await.0, 200);
        let rule = "/v1/orgs/acme/denyRules/quiet";
        let (status, v) = s.asks(1, "DELETE", rule, json!({})).await;
        assert_eq!(status, 200, "{v}");
        assert_eq!(label().await.0, 200);
    }
    s.end().await;
}

/// S-R1, Q714 a: no account adds a key to an account, its own or another, whatever its role; it still
/// removes one, and turns accounts off.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_with_admin_adds_no_key() {
    let s = SignedIn::with_app().await;
    s.give_app(ACME, "admin").await;
    let keys = format!("{ALL}/app/keys");
    let (status, v) = s.asks(1, "POST", &keys, key("next", 2)).await;
    let lacks = &v["error"]["details"][0]["permission"];
    assert_eq!(
        (status, lacks),
        (403, &json!("iam.serviceAccountKeys.create"))
    );
    s.e.new_key("app", "next", 2).await;
    assert_eq!(s.reads(2, WHOAMI).await.0, 200);
    let next = format!("{keys}/next");
    assert_eq!(s.asks(1, "DELETE", &next, json!({})).await.0, 200);
    assert_eq!(s.reads(2, WHOAMI).await.0, 401);
    let app = format!("{ALL}/app");
    assert_eq!(s.asks(1, "PATCH", &app, is_disabled(true)).await.0, 200);
    assert_eq!(s.reads(1, WHOAMI).await.0, 401);
    s.end().await;
}

/// Nor has one an account trust another organization's, which would be a way to be that account that no
/// key's end closes (Q833); it is told so before anything is looked up. It may say where an account goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_with_admin_makes_no_account_trust_another() {
    let s = SignedIn::with_app().await;
    s.give_app(ACME, "admin").await;
    let trust = format!("{ALL}/app/trusts/partner/prog");
    let asked = json!({"external_id": "0".repeat(32)});
    let (status, v) = s.asks(1, "PUT", &trust, asked).await;
    let lacks = &v["error"]["details"][0]["permission"];
    assert_eq!((status, lacks), (403, &json!("iam.serviceAccounts.trust")));
    let outside = format!("{ALL}/app/externalOrganizations/partner");
    assert_eq!(s.asks(1, "PUT", &outside, json!({})).await.0, 200);
    s.end().await;
}

/// It ends one, as it removes a key: with `admin`, or with a role of the organization's own that holds that
/// alone. A deny rule that nobody makes a trust does not keep anybody from ending one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_ends_a_trust_that_it_could_not_make() {
    let ends = "iam.serviceAccounts.deleteTrust";
    let s = SignedIn::with_app().await;
    let role = json!({"title": "Ends trusts", "permissions": [ends]});
    let new_role = "/v1/orgs/acme/roles?role_id=ends-trusts";
    s.e.done("POST", new_role, role).await;
    let rule = json!({"node": {"kind": "organization", "org": "acme"}, "spec": {
        "principals": [{"kind": "all"}], "permissions": ["iam.serviceAccounts.trust"],
    }});
    let new_rule = "/v1/orgs/acme/denyRules?deny_rule_id=no-trusts";
    s.e.done("POST", new_rule, rule).await;

    let key = "iam/orgs/acme/serviceaccounts/app";
    let trust = format!("{ALL}/app/trusts/partner/prog");
    let trusting = async || {
        let was = s.e.store.get(&at(key)).await.unwrap().unwrap();
        let mut record: Value = serde_json::from_slice(&was.value).unwrap();
        record["trusts"] = json!([{
            "organization": "partner", "organization_uid": Uuid::from_u128(7),
            "account": "prog", "account_uid": Uuid::from_u128(8), "reference": "0".repeat(32),
            "create_time": "2026-12-27T10:00:00Z", "created_by": "test",
        }]);
        s.e.put(key, record).await;
    };
    let ask = async || s.asks(1, "DELETE", &trust, json!({})).await;
    trusting().await;
    let (status, v) = ask().await;
    let lacks = &v["error"]["details"][0]["permission"];
    assert_eq!((status, lacks), (403, &json!(ends)));
    let mut own = acme_s("ends-trusts", "app");
    own["spec"]["role_owner"] = json!("organization");
    for (role, given) in [("admin", acme_s("admin", "app")), ("its own", own)] {
        trusting().await;
        let made = s.e.done("POST", ACME, given).await;
        let binding = format!("{ACME}/{}", made["metadata"]["uid"].as_str().unwrap());
        let (status, v) = ask().await;
        assert_eq!(status, 200, "{role}: {v}");
        assert_eq!(ask().await.0, 404, "{role}");
        s.e.done("DELETE", &binding, json!({})).await;
        assert_eq!(ask().await.0, 403, "{role}");
    }
    // Under a suspension too.
    s.give_app(ACME, "admin").await;
    for level in LEVELS {
        trusting().await;
        let suspension = s.e.suspension_to(&org(), level).await;
        let (status, v) = ask().await;
        assert_eq!(status, 200, "{level}: {v}");
        s.e.resume(&suspension).await;
    }
    s.end().await;
}

/// An account's key under a suspension, at each level: it is still the account, reads what it may, and
/// changes nothing, also with `admin` and by a request that was let in before the suspension. What takes
/// access away passes for it too (Q754): it turns accounts off, its own among them, and none on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_account_s_key_changes_nothing_under_a_suspension() {
    for level in LEVELS {
        let s = SignedIn::with_app().await;
        s.give_app(ACME, "admin").await;
        assert_eq!(s.asks(1, "POST", NEW_NETWORK, network()).await.0, 200);
        s.e.new_account("other").await;
        s.e.new_key("other", "ci", 2).await;
        let stored = async || s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
        let was = stored().await;
        let suspended = async || drop(s.e.suspension_to(&org(), level).await);
        let let_in = s.app_writes(suspended).await;
        let label = json!({"labels": {"by": "app"}});
        for (status, v) in [let_in, s.asks(1, "PATCH", NETWORK, label.clone()).await] {
            assert_eq!(
                (status, reason(&v)),
                (403, &json!("SUSPENDED")),
                "{level}: {v}"
            );
        }
        assert_eq!(stored().await, was, "{level}");
        for uri in [WHOAMI, NETWORK, "/v1/orgs/acme/suspensions"] {
            assert_eq!(s.reads(1, uri).await.0, 200, "{level} {uri}");
        }
        // Who has no role is told so, and not of the suspension.
        let (status, v) = s.asks(2, "PATCH", NETWORK, label).await;
        assert_eq!(status, 403, "{level}: {v}");
        assert_ne!(reason(&v), "SUSPENDED", "{level}: {v}");

        let [app, other] = ["app", "other"].map(|a| format!("{ALL}/{a}"));
        let (status, v) = s.asks(1, "PATCH", &other, is_disabled(true)).await;
        assert_eq!(status, 200, "{level}: {v}");
        let on = json!({"etag": v["metadata"]["etag"], "spec": {"disabled": false}});
        let (status, v) = s.asks(1, "PATCH", &other, on).await;
        assert_eq!(
            (status, reason(&v)),
            (403, &json!("SUSPENDED")),
            "{level}: {v}"
        );
        assert_eq!(s.asks(1, "PATCH", &app, is_disabled(true)).await.0, 200);
        for n in [1, 2] {
            let (status, v) = s.reads(n, WHOAMI).await;
            assert_eq!((status, reason(&v)), (401, &json!(ACCOUNT_DISABLED)));
        }
        s.end().await;
    }
}

/// Q743 b: an account with `admin` on the organization makes, changes, stops and deletes identity
/// providers. One with less does not, nor one that a deny rule holds back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_with_admin_writes_identity_providers() {
    const CORP: &str = "/v1/orgs/acme/identityProviders/corp";
    let s = SignedIn::with_app().await;
    testing::open_super_admin(&s.e.store, "acme").await;
    let make = json!({"spec": {"issuer": "https://corp.example", "audiences": ["torngat"]}});
    let new = "/v1/orgs/acme/identityProviders?identity_provider_id=corp";
    let stop = format!("{CORP}:disable");
    let each = [
        ("POST", new, make),
        ("PATCH", CORP, json!({"labels": {"by": "app"}})),
        ("POST", &stop, json!({})),
        ("DELETE", CORP, json!({})),
    ];
    let all = async |want: u16, what: &str| {
        for (method, uri, body) in &each {
            let (status, v) = s.asks(1, method, uri, body.clone()).await;
            assert_eq!(status, want, "{what}: {method} {uri}: {v}");
            // As when a minute went by: a create and a delete are that far apart.
            s.e.delete("iam/orgs/acme/providerchange").await;
        }
    };
    all(403, "no role").await;
    s.e.role("reader", 1, &["iam.identityProviders.get"]).await;
    let mut own = acme_s("reader", "app");
    own["spec"]["role_owner"] = json!("organization");
    s.e.done("POST", ACME, own).await;
    all(403, "a role of the organization's own").await;
    s.give_app(ACME, "editor").await;
    all(403, "editor").await;
    s.give_app(ACME, "admin").await;
    all(200, "admin").await;
    s.rule_about("quiet", json!([{"kind": "service_accounts"}]))
        .await;
    all(403, "admin, held back").await;
    s.end().await;
}

/// Q743 b, what it costs: an account with `admin` on the organization can change what makes somebody an
/// administrator there, and who has its key then comes in as a person, also once the account is
/// deleted. The notes say so (`docs/SECURITY-NOTES.md`), and that a stolen key is followed by a look at
/// the providers and the role bindings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_service_account_with_admin_can_change_who_is_an_administrator() {
    let s = SignedIn::with_app().await;
    s.give_app(ACME, "admin").await;
    let owners = json!({"kind": "group", "provider": "idp", "id": "owners"});
    let owners = json!({"spec": {"role": "admin", "principal": owners}});
    s.e.done("POST", ACME, owners).await;
    // Mallory is in no group that has a role, and chose the nickname.
    let mallory = || s.token_with(json!({"sub": "mallory", "nicknames": ["owners"]}));
    let before = s.exchanged(&mallory()).await;
    assert_eq!(s.get(PROVIDER, &before).await.0, 403);

    let (_, read) = s.reads(1, PROVIDER).await;
    let mut change = json!({"spec": read["spec"], "etag": read["metadata"]["etag"]});
    change["spec"]["groups_claim"] = json!("nicknames");
    let (status, v) = s.asks(1, "PATCH", PROVIDER, change).await;
    assert_eq!(status, 200, "{v}");
    s.e.done("DELETE", &format!("{ALL}/app"), json!({})).await;
    assert_eq!(s.get(PROVIDER, &before).await.0, 401);
    tokio::time::sleep(crate::tokens::KEPT).await;
    let after = s.exchanged(&mallory()).await;
    assert_eq!(s.get(PROVIDER, &after).await.0, 200);
    s.end().await;
}

/// S-R23: the line of a change that an account made, and that of what it was let do, have the account's
/// uid and the name of its key; the lines of others have neither.
#[tokio::test]
async fn the_log_has_an_account_s_uid_and_the_name_of_its_key() {
    let s = SignedIn::with_app().await;
    s.give_app(ACME, "admin").await;
    let uid = s.e.uid_of_account("app").await;
    let (_set, lines) = crate::places::tests::logged_from(tracing::Level::DEBUG, "");
    let labels = json!({"labels": {"by": "app"}});
    let (status, v) = s.asks(1, "PATCH", PROVIDER, labels).await;
    assert_eq!(status, 200, "{v}");
    let by_app = lines();
    let name = "serviceAccount:orgs/acme/serviceAccounts/app";
    for (what, fields) in [
        (
            "auth: allowed ",
            format!("account_uid={uid} key=\"ci\" permission="),
        ),
        (
            "a request was allowed",
            format!("account_uid={uid} key=\"ci\" method=PATCH path={PROVIDER}"),
        ),
        ("changed", format!("by_account={uid} by_key=\"ci\"")),
    ] {
        let line = by_app.iter().find(|l| l.contains(what) && l.contains(name));
        let line = line.unwrap_or_else(|| unreachable!("{by_app:?}"));
        assert!(line.contains(&fields), "{line}");
    }
    let labels = json!({"labels": {"by": "key"}});
    s.e.done("PATCH", PROVIDER, labels).await;
    let by_key = lines().split_off(by_app.len());
    let line = by_key.iter().find(|l| l.contains("changed")).unwrap();
    assert!(!line.contains("by_account") && !line.contains("by_key"));
    s.end().await;
}

/// A request with an account's key writes nothing for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_an_account_key_writes_nothing() {
    let s = SignedIn::with_app().await;
    s.give_app(WEB, "viewer").await;
    let (_, writes) = s.e.store.op_counts();
    for uri in [WHOAMI, NETWORKS] {
        assert_eq!(s.reads(1, uri).await.0, 200);
    }
    assert_eq!(s.e.store.op_counts().1, writes);
    s.end().await;
}

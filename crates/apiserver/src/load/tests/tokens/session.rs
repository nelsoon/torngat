//! A session as the credential of a request (`crate::auth::session`).

use torngat_api::session::SESSION_ENDED;
use torngat_pki::SessionToken;

use super::*;
use crate::auth::session::READS;

fn ended(status: StatusCode, v: &Value) -> bool {
    (status.as_u16(), reason(v)) == (401, &json!(SESSION_ENDED))
}

/// The key of the session `text`.
pub(super) fn key_of(text: &str) -> String {
    let token = SessionToken::parse(text).unwrap();
    let org = acme();
    let (keyspace, path) = torngat_iam::session_path(&org, token.id());
    format!("{keyspace}/{}", path.join("/"))
}

/// The answer to a request without a credential.
pub(super) async fn nothing(s: &SignedIn) -> Value {
    let mut without = request("GET", WHOAMI, "", json!(null));
    without.headers_mut().remove(header::AUTHORIZATION);
    s.send(without).await.2
}

/// N1: walks the table. A provider's token is a credential on the exchange alone; on every other route it
/// is told what a request without one is, whatever its person may do. A session is one on the routes of
/// its organization alone: outside `/v1/orgs/` it is told the same, an administrator's too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_provider_token_is_a_credential_on_the_exchange_alone() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ann").await;
    let (ann, session) = (s.token("ann"), s.signed("ann").await);
    let mut outside = 0;
    let nothing = nothing(&s).await;
    let table = crate::routes::table();
    let (mut refused, mut taken) = (0, Vec::new());
    for route in table.routes() {
        let named = route.path.replace("{org}", "acme");
        let named = named.replace("{project}", "web").replace("{part}", "1");
        let uri = named.replace(['{', '}'], "");
        let method = format!("{:?}", route.verb).to_uppercase();
        let asked = json!({"grant": "provider_token", "client": "cli", "secret": SECRET});
        if !uri.starts_with("/v1/orgs/") {
            let sent = request(&method, &uri, &session, asked.clone());
            let (status, _, v) = s.send(sent).await;
            assert_eq!(
                (status.as_u16(), v),
                (401, nothing.clone()),
                "{method} {uri}"
            );
            outside += 1;
        }
        let (status, _, v) = s.send(request(&method, &uri, &ann, asked)).await;
        if status == 201 {
            taken.push(route.path);
            continue;
        }
        assert_eq!(
            (status.as_u16(), v),
            (401, nothing.clone()),
            "{method} {uri}"
        );
        refused += 1;
    }
    assert_eq!(taken, ["/v1/orgs/{org}/sessions"]);
    assert!(refused > 60 && outside > 20, "{refused} {outside}");
    assert_eq!(s.get(WHOAMI, &session).await.0, 200);
    s.end().await;
}

/// N3: a session is looked up under the organization of the path: on another's it is nobody's, also
/// where the same provider vouches for the same person.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_401_on_another_organization() {
    let s = SignedIn::new().await;
    testing::write_project(&s.e.store, "beta", "web").await;
    let beta = Scope::Organization {
        org: Name::new("beta").unwrap(),
    };
    s.e.put("iam/orgs/beta/providers/idp", s.record(&beta, IDP))
        .await;
    let ann = s.signed("ann").await;
    // Copied there, as whoever could write the store might.
    let there = s.e.store.get(&at(&key_of(&ann))).await.unwrap().unwrap();
    let nothing = nothing(&s).await;
    let uri = "/v1/orgs/beta/whoami";
    let (status, _, v) = s.get(uri, &ann).await;
    assert_eq!((status.as_u16(), &v), (401, &nothing));
    let copied = key_of(&ann).replace("orgs/acme", "orgs/beta");
    s.e.put_raw(&copied, there.value).await;
    let (status, _, v) = s.get(uri, &ann).await;
    assert_eq!((status.as_u16(), &v), (401, &nothing));
    assert_eq!(s.get(WHOAMI, &ann).await.0, 200);
    s.end().await;
}

/// N4: a session ends when the token it was made from does, without that token's minute, and nothing it
/// is used for moves that. The routes about sessions are pinned: none of them could.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_ends_at_its_token_s_bound() {
    let s = SignedIn::new().await;
    // Long enough for a busy machine to ask what it asks before.
    let ends = now().unix_timestamp() + 10;
    let ann = s.exchanged(&s.token_with(json!({"exp": ends}))).await;
    let kept = async || s.e.store.get(&at(&key_of(&ann))).await.unwrap().unwrap();
    let was = kept().await;
    let (status, _, v) = s.get(CURRENT, &ann).await;
    assert_eq!(status, 200, "{v}");
    assert!(v["expires_in"].as_u64().unwrap() <= 10, "{v}");
    let (_, _, who) = s.get(WHOAMI, &ann).await;
    assert_eq!(v["expire_time"], who["until"]);
    while now().unix_timestamp() < ends {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    for uri in [WHOAMI, CURRENT, NETWORKS] {
        let (status, _, v) = s.get(uri, &ann).await;
        assert!(ended(status, &v), "{uri}: {v}");
    }
    assert_eq!(kept().await, was);
    let table = crate::routes::table();
    let about: Vec<_> = (table.routes().iter())
        .filter(|r| r.path.contains("session"))
        .map(|r| format!("{:?} {}", r.verb, r.path))
        .collect();
    let want = [
        "Post /v1/orgs/{org}/sessions",
        "Get /v1/orgs/{org}/sessions/current",
        "Delete /v1/orgs/{org}/sessions/current",
        // They change what the session is bound to, and nothing else of it.
        "Post /v1/orgs/{org}/sessions/current:register",
        "Post /v1/orgs/{org}/sessions/current:refresh",
        // Each makes another session.
        "Post /v1/orgs/{org}/sessions:switch",
        "Post /v1/orgs/{org}/sessions:impersonate",
    ];
    assert_eq!(about, want);
    s.end().await;
}

/// N5: a session ends with any change of its provider's settings, a stop or "everybody signs in again"
/// among them, and with the provider, from the commit on; and it does not come back when the change is
/// undone. What no person changes, the generation of its keys, ends none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_ends_with_its_provider_s_settings() {
    let s = SignedIn::new().await;
    s.e.grant(&web(), "viewer", "ann").await;
    let later = json!("2100-01-01T00:00:00Z");
    for (field, value) in [
        ("disabled", json!(true)),
        ("tokens_not_before", later),
        ("max_token_age_seconds", json!(7200)),
    ] {
        let ann = s.signed("ann").await;
        for uri in [WHOAMI, NETWORKS, CURRENT] {
            assert_eq!(s.get(uri, &ann).await.0, 200, "{field} {uri}");
        }
        let was = s.e.store.get(&at(IDP_KEY)).await.unwrap().unwrap().value;
        let was: Value = serde_json::from_slice(&was).unwrap();
        s.change(|r| r["spec"][field] = value).await;
        for undone in [false, true] {
            for uri in [WHOAMI, NETWORKS, CURRENT] {
                let (status, _, v) = s.get(uri, &ann).await;
                assert!(ended(status, &v), "{field} {uri} {undone}: {v}");
            }
            s.change(|r| r["spec"] = was["spec"].clone()).await;
        }
        tokio::time::sleep(crate::tokens::KEPT).await;
    }
    let ann = s.signed("ann").await;
    s.change(|r| r["status"]["keys_generation"] = json!(1))
        .await;
    assert_eq!(s.get(NETWORKS, &ann).await.0, 200);
    let gone = Operation::Delete { key: at(IDP_KEY) };
    s.e.moves(&org(), vec![gone]).await;
    for uri in [WHOAMI, NETWORKS, CURRENT] {
        let (status, _, v) = s.get(uri, &ann).await;
        assert!(ended(status, &v), "{uri}: {v}");
    }
    s.end().await;
}

/// N5: its holder ends a session: nothing is let in with it from then on, a write that was let in before
/// is not made, and the count goes with it, made again when it is damaged. Another session of theirs
/// goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_its_holder_ended_is_nobody_s() {
    let s = SignedIn::new().await;
    s.e.grant(&web(), "editor", "ann").await;
    let (ann, other) = (s.signed("ann").await, s.signed("ann").await);
    let new = request("POST", NEW_NETWORK, &ann, network());
    assert_eq!(s.send(new).await.0, 200);
    let stored = async || s.e.store.get(&at(NETWORK_KEY)).await.unwrap().unwrap();
    let was = stored().await;
    let count = async || {
        let v = s.e.store.get(&at("iam/orgs/acme/sessioncount")).await;
        torngat_iam::SessionCount::decode(&v.unwrap().unwrap().value).map(|c| c.0)
    };
    assert_eq!(count().await.unwrap(), 2);

    let out = async |text: &str| s.send(request("DELETE", CURRENT, text, json!(null))).await;
    let meanwhile = async || {
        let (status, _, v) = out(&ann).await;
        assert_eq!((status.as_u16(), v), (200, json!({})));
    };
    let (status, v) = s.patch(&ann, meanwhile).await;
    let nothing = nothing(&s).await;
    assert_eq!((status, &v), (401, &nothing));
    assert_eq!(stored().await, was);
    assert_eq!(count().await.unwrap(), 1);
    for uri in [WHOAMI, NETWORKS, CURRENT] {
        let (status, _, v) = s.get(uri, &ann).await;
        assert_eq!((status.as_u16(), &v), (401, &nothing), "{uri}");
    }
    assert_eq!(out(&ann).await.0, 401);
    assert_eq!(s.get(NETWORKS, &other).await.0, 200);

    s.e.put_raw("iam/orgs/acme/sessioncount", b"{}".to_vec())
        .await;
    assert_eq!(out(&other).await.0, 200);
    assert_eq!(count().await.unwrap(), 0);
    s.end().await;
}

/// N5: a session ends with its organization, from the commit of that end on, though its record and its
/// provider's are still there. It is refused as it is looked up: no read for a decision begins.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_ends_with_its_organization() {
    let mut s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let nothing = nothing(&s).await;
    for uri in [WHOAMI, CURRENT] {
        assert_eq!(s.get(uri, &ann).await.0, 200, "{uri}");
    }
    s.gone(Vec::new()).await;
    let held = s.held();
    held.go.add_permits(10);
    for uri in [WHOAMI, CURRENT] {
        let (status, _, v) = s.get(uri, &ann).await;
        assert_eq!((status.as_u16(), &v), (401, &nothing), "{uri}");
    }
    assert_eq!(held.entered.load(Ordering::SeqCst), 2);
    for kept in [&key_of(&ann), IDP_KEY] {
        assert!(s.e.store.get(&at(kept)).await.unwrap().is_some(), "{kept}");
    }
    s.end().await;
}

/// A sign-out that meets the end of its organization is done, and leaves no count: that end has removed
/// it, or will, and nothing would remove another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_out_writes_no_count_of_an_organization_that_is_gone() {
    let mut s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let held = s.held_after_reading();
    let end = async {
        held.until_entered(1).await;
        s.gone(vec![Operation::Delete {
            key: at(exchange::COUNT_KEY),
        }])
        .await;
        held.go.add_permits(20);
    };
    let out = s.send(request("DELETE", CURRENT, &ann, json!(null)));
    let ((status, _, v), ()) = tokio::join!(out, end);
    assert_eq!((status.as_u16(), v), (200, json!({})));
    assert!(
        s.e.store
            .get(&at(exchange::COUNT_KEY))
            .await
            .unwrap()
            .is_none()
    );
    s.end().await;
}

/// N2: nor do the paths of a session as a credential: a request let in, one refused at the gate, a
/// stored session that is damaged, and a sign-out. The log says which session it was.
#[tokio::test]
async fn a_session_s_secret_is_not_in_the_log_of_its_use() {
    let s = SignedIn::new().await;
    s.e.grant(&web(), "viewer", "ann").await;
    let (ann, other) = (s.signed("ann").await, s.signed("ann").await);
    let (_set, lines) = crate::places::tests::logged_from(tracing::Level::DEBUG, "");
    let guess = format!("{}.{}", ann.rsplit_once('.').unwrap().0, "5a".repeat(32));
    let mut told = Vec::new();
    let mut ask = async |method: &str, uri: &str, text: &str, want: u16| {
        let (status, _, v) = s.send(request(method, uri, text, json!(null))).await;
        assert_eq!(status, want, "{method} {uri}: {v}");
        told.push(v.to_string());
    };
    ask("GET", NETWORKS, &ann, 200).await;
    ask("GET", WHOAMI, &guess, 401).await;
    let record = s.e.store.get(&at(&key_of(&other))).await.unwrap().unwrap();
    let mut record: Value = serde_json::from_slice(&record.value).unwrap();
    record["more"] = json!(true);
    s.e.put(&key_of(&other), record).await;
    ask("GET", WHOAMI, &other, 401).await;
    ask("DELETE", CURRENT, &ann, 200).await;
    ask("GET", WHOAMI, &ann, 401).await;

    let lines = lines();
    let token = SessionToken::parse(&ann).unwrap();
    for what in ["allowed", "ended by its holder"] {
        let line = lines.iter().find(|l| l.contains(what)).unwrap();
        assert!(line.contains(token.id().id()), "{line}");
    }
    let all = lines.join("\n") + &told.concat();
    for text in [&ann, &other, &guess] {
        let secret = text.rsplit('.').next().unwrap();
        let hash = SessionToken::parse(text).unwrap().secret_sha256();
        assert!(!all.contains(secret) && !all.contains(&hash), "{all}");
    }
    s.end().await;
}

/// The log, at its normal level, has one line for a request that may change something and was let through,
/// however often it was decided: who, by which session or key, and what was asked. One that reads has
/// none, nor one that was refused. What is not written as a name in the path is not repeated.
#[tokio::test]
async fn the_log_says_once_who_made_a_request_that_may_change_something() {
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ann").await;
    let (ann, bob) = (s.signed("ann").await, s.signed("bob").await);
    let id = SessionToken::parse(&ann).unwrap().id().id().to_owned();
    let give = super::super::grants::give("viewer", "user", "bob");
    let by_ann = "caller=user:orgs/acme/idp/\"ann\"";
    let by_session =
        |method: &str, path: &str| format!("{by_ann} session=\"{id}\" method={method} path={path}");
    let n1 = format!("{NETWORKS}/n1");
    let odd = format!("{NETWORKS}/n1%0Aa%20request");
    let (long, secret) = (
        format!("{NETWORKS}/{}", "a".repeat(97)),
        format!("{NETWORKS}/{bob}"),
    );
    let (twice, slash) = (format!("{NETWORKS}/n%2531"), format!("{NETWORKS}/n%2F1"));
    let dots = secret.replace('.', "%2E");
    let hidden = by_session("DELETE", &format!("{NETWORKS}/?"));
    let given = by_session("POST", super::super::grants::WEB);
    for (method, uri, text, body, status, want) in [
        ("GET", NETWORKS, &ann, json!(null), 200, None),
        ("GET", CURRENT, &ann, json!(null), 200, None),
        ("DELETE", &n1, &bob, json!({}), 403, None),
        (
            "POST",
            super::super::grants::WEB,
            &ann,
            give,
            200,
            Some(given),
        ),
        (
            "DELETE",
            &n1,
            &ann,
            json!({}),
            404,
            Some(by_session("DELETE", &n1)),
        ),
        // The names are those that the handler reads, decoded once.
        (
            "DELETE",
            "/v1/orgs/acme/projects/w%65b/networks/n%31",
            &ann,
            json!({}),
            404,
            Some(by_session("DELETE", &n1)),
        ),
        ("DELETE", &twice, &ann, json!({}), 400, Some(hidden.clone())),
        ("DELETE", &slash, &ann, json!({}), 400, Some(hidden.clone())),
        ("DELETE", &odd, &ann, json!({}), 400, Some(hidden.clone())),
        ("DELETE", &long, &ann, json!({}), 400, Some(hidden.clone())),
        (
            "DELETE",
            &secret,
            &ann,
            json!({}),
            400,
            Some(hidden.clone()),
        ),
        ("DELETE", &dots, &ann, json!({}), 400, Some(hidden)),
        (
            "DELETE",
            CURRENT,
            &ann,
            json!(null),
            200,
            Some(by_session("DELETE", CURRENT)),
        ),
    ] {
        let (_set, lines) = crate::places::tests::logged("a request was allowed");
        let (got, _, v) = s.send(request(method, uri, text, body)).await;
        assert_eq!(got, status, "{method} {uri}: {v}");
        let lines = lines();
        assert_eq!(lines.len(), usize::from(want.is_some()), "{lines:?}");
        assert!(want.is_none_or(|w| lines[0].ends_with(&w)), "{lines:?}");
    }
    let (_set, lines) = crate::places::tests::logged("a request was allowed");
    let labels = json!({"labels": {"by": "key"}});
    // Nor is the organization hidden so; a session is nobody's under a name that is not plain.
    let odd = "/v1/orgs/ac%6De/identityProviders/idp";
    s.e.done("PATCH", odd, labels).await;
    let by_key = format!("caller=test method=PATCH path={PROVIDER}");
    assert!(lines()[0].ends_with(&by_key), "{:?}", lines());
    s.end().await;
}

/// The line of a create has the name of what it makes, as the handler reads it from the query, and
/// nothing else of the query; one that is not written as a name is not repeated.
#[tokio::test]
async fn the_log_says_what_a_create_makes() {
    const VOLUMES: &str = "/v1/orgs/acme/projects/web/volumes";
    let s = SignedIn::new().await;
    s.e.grant(&org(), "admin", "ann").await;
    let ann = s.signed("ann").await;
    let retry = Uuid::nil();
    for (path, query, new) in [
        (NETWORKS, "?network_id=n%31".to_owned(), Some("n1")),
        (NETWORKS, format!("?network_id={ann}"), Some("?")),
        (NETWORKS, "?network_id=".to_owned(), Some("?")),
        (NETWORKS, String::new(), None),
        (
            VOLUMES,
            format!("?request_id={retry}&volume_id=v1"),
            Some("v1"),
        ),
    ] {
        let (_set, lines) = crate::places::tests::logged("a request was allowed");
        let uri = format!("{path}{query}");
        // The body is wrong: that it is allowed is all that the line says.
        let (status, _, v) = s.send(request("POST", &uri, &ann, json!({"x": 1}))).await;
        assert_eq!(status, 400, "{uri}: {v}");
        let new = new.map_or_else(String::new, |name| format!(" new={path}/{name}"));
        let want = format!("method=POST path={path}{new}");
        assert!(lines()[0].ends_with(&want), "{:?}", lines());
    }
    // Sent twice, it is refused before the line.
    let (_set, lines) = crate::places::tests::logged("a request was allowed");
    let uri = format!("{NETWORKS}?network_id=n1&network_id=n2");
    let (status, ..) = s.send(request("POST", &uri, &ann, json!({}))).await;
    assert_eq!(status, 400);
    assert!(lines().is_empty(), "{:?}", lines());
    s.end().await;
}

/// Each create that takes the name of what it makes in the query has one such parameter, by which the
/// log finds it (`auth::log_let_through`).
#[test]
fn a_create_names_what_it_makes_in_one_parameter() {
    let table = crate::routes::table();
    let ids = |query: &[&str]| {
        let ids = query.iter().filter(|p| p.ends_with("_id"));
        ids.filter(|p| **p != "request_id").count()
    };
    let logged = |r: &&crate::routes::Route| r.verb != crate::routes::Verb::Get;
    let (mut with, routes) = (0, table.routes().iter().filter(logged));
    for route in routes {
        let n = ids(route.query);
        with += n;
        assert!(
            n == 0 || (n == 1 && route.verb == crate::routes::Verb::Post),
            "{route:?}"
        );
    }
    assert!(with >= 15, "{with}");
}

/// The caller's own session as it is shown, without anything secret; an administrator's key is
/// refused there as anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_shown_to_its_holder_alone() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let (status, _, v) = s.get(CURRENT, &ann).await;
    assert_eq!(status, 200, "{v}");
    let token = SessionToken::parse(&ann).unwrap();
    assert_eq!(v["id"], token.id().id());
    let mut fields: Vec<_> = v.as_object().unwrap().keys().collect();
    fields.sort();
    let want = [
        "client",
        "create_time",
        "expire_time",
        "expires_in",
        "id",
        "renewable_for",
        "renewable_until",
    ];
    assert_eq!(fields, want);
    for method in ["GET", "DELETE"] {
        let by_key = s.send_by_key(request(method, CURRENT, "", json!(null)));
        let (status, _, v) = by_key.await;
        let refused = json!("ADMIN_KEY_REFUSED");
        assert_eq!((status.as_u16(), reason(&v)), (403, &refused));
    }
    s.end().await;
}

/// N2, N8: an unknown session, a wrong secret, and a stored one that is damaged, of another version or
/// has a field that nothing enforces yet are told the same, and nothing of why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_does_not_hold_is_told_nothing() {
    let s = SignedIn::new().await;
    let nothing = nothing(&s).await;
    let ann = s.signed("ann").await;
    let (id, secret) = ann.rsplit_once('.').unwrap();
    let (holder, own) = id.rsplit_once('.').unwrap();
    let zeros = |n: usize| "0".repeat(n);
    let refused = async |text: &str, what: &str| {
        let (status, _, v) = s.get(WHOAMI, text).await;
        assert_eq!((status.as_u16(), &v), (401, &nothing), "{what}");
    };
    refused(&format!("{id}.{}", zeros(64)), "a wrong secret").await;
    refused(&format!("{holder}.{}.{secret}", zeros(32)), "unknown").await;
    refused(
        &format!("torngatu1.{}.{own}.{secret}", zeros(64)),
        "another's",
    )
    .await;
    refused("torngatu1.x", "no session").await;
    refused(&ann.replace("torngatu1", "torngatu2"), "another form").await;

    let key = key_of(&ann);
    let was = s.e.store.get(&at(&key)).await.unwrap().unwrap().value;
    for (field, value) in [
        ("ceiling", json!("read")),
        ("bound_key", json!("k")),
        ("acting_for", json!("bob")),
        ("v", json!(2)),
        ("more", json!(true)),
        ("owner_uid", json!(Uuid::from_u128(9))),
    ] {
        let mut record: Value = serde_json::from_slice(&was).unwrap();
        record[field] = value;
        s.e.put(&key, record).await;
        refused(&ann, field).await;
    }
    s.e.put_raw(&key, was).await;
    assert_eq!(s.get(WHOAMI, &ann).await.0, 200);
    s.end().await;
}

impl SignedIn {
    /// The same API, every read of a set counted and held until it is let go.
    pub(super) fn held(&mut self) -> Arc<Held> {
        let held = Held::new(&self.e.store);
        self.e.st.seam = self.e.st.seam.clone().with_read_index(held.clone());
        self.app = customers(&self.e.st, &self.keys);
        held
    }
}

/// N6: a guess costs one small read, and begins none for a decision, which only a session whose secret held
/// does. At most 64 of the first are made at once: one more is told to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guessed_session_takes_no_place() {
    let mut s = SignedIn::new().await;
    s.e.grant(&web(), "viewer", "ann").await;
    let ann = s.signed("ann").await;
    let (id, _) = ann.rsplit_once('.').unwrap();
    let guess = format!("{id}.{}", "0".repeat(64));
    let held = s.held();
    assert_eq!(READS, 64);
    let guesses: Vec<_> = (0..READS)
        .map(|_| {
            let sent = s.app.clone();
            tokio::spawn(sent.oneshot(request("GET", NETWORKS, &guess, json!(null))))
        })
        .collect();
    held.until_entered(READS).await;
    let (status, head, _) = s.get(NETWORKS, &ann).await;
    assert_eq!(status, 503);
    assert_eq!(head["retry-after"], "1");
    held.go.add_permits(READS);
    for told in guesses {
        assert_eq!(told.await.unwrap().unwrap().status(), 401);
    }
    assert_eq!(held.entered.load(Ordering::SeqCst), READS);
    held.go.add_permits(2);
    assert_eq!(s.get(NETWORKS, &ann).await.0, 200);
    assert_eq!(held.entered.load(Ordering::SeqCst), READS + 2);
    s.end().await;
}

/// The answer to `whoami` with the session `text`, sent from `from`.
async fn whoami_from(s: &SignedIn, from: &Limited, text: &str) -> (StatusCode, Value) {
    let mut req = request("GET", WHOAMI, text, json!(null));
    req.extensions_mut().insert(from.clone());
    let (status, _, v) = s.send(req).await;
    (status, v)
}

/// N6: a session that ended is no guess, so its holder is told so each time and their address is not
/// held back. Its name with another secret is one, and so is the session once its record is gone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_ended_costs_its_source_nothing() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let (hour, lasted) = (Duration::from_secs(3600), Duration::from_secs(600));
    let (old, stored) = s.made_with_token("ann", hour, lasted);
    let old = old.encode();
    s.e.put_raw(&key_of(&old), stored).await;
    let from = an_address();
    for _ in 0..2 * crate::auth::MAX_REFUSALS {
        let (status, v) = whoami_from(&s, &from, &old).await;
        assert!(ended(status, &v), "{v}");
    }
    assert_eq!(whoami_from(&s, &from, &ann).await.0, 200);

    let nothing = nothing(&s).await;
    let guess = format!("{}.{}", old.rsplit_once('.').unwrap().0, "0".repeat(64));
    for _ in 0..crate::auth::MAX_REFUSALS - 1 {
        let (status, v) = whoami_from(&s, &from, &guess).await;
        assert_eq!((status.as_u16(), &v), (401, &nothing));
    }
    let gone = Operation::Delete {
        key: at(&key_of(&old)),
    };
    s.e.moves(&org(), vec![gone]).await;
    let (status, v) = whoami_from(&s, &from, &old).await;
    assert_eq!((status.as_u16(), &v), (401, &nothing));
    assert_eq!(whoami_from(&s, &from, &ann).await.0, 429);
    s.end().await;
}

/// N6: a guess counts against its address, as a refused key does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_guessed_session_costs_its_source_a_refusal() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let guess = format!("{}.{}", ann.rsplit_once('.').unwrap().0, "0".repeat(64));
    let from = an_address();
    let send = async |text: &str| whoami_from(&s, &from, text).await.0.as_u16();
    for _ in 0..2 * crate::auth::MAX_REFUSALS {
        assert_eq!(send(&ann).await, 200);
    }
    for _ in 0..crate::auth::MAX_REFUSALS {
        assert_eq!(send(&guess).await, 401);
    }
    assert_eq!(send(&ann).await, 429);
    s.end().await;
}

/// A session that cannot be read is nobody's refusal: `503` to come again, on the routes about it too, and
/// never `401`, which a client takes for "over".
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_that_cannot_be_read_is_told_to_come_again() {
    let mut s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let whole = s.app.clone();
    let fails = Arc::new(Fails(AtomicUsize::new(0)));
    let seam = s.e.st.seam.clone();
    s.e.st.seam = seam.clone().with_read_index(fails);
    s.app = customers(&s.e.st, &s.keys);
    let again = async |s: &SignedIn, method: &str, uri: &str| {
        let (status, head, v) = s.send(request(method, uri, &ann, json!(null))).await;
        assert_eq!(status, 503, "{method} {uri}: {v}");
        assert_eq!(head["retry-after"], "1");
    };
    for (method, uri) in [
        ("GET", WHOAMI),
        ("GET", NETWORKS),
        ("GET", CURRENT),
        ("DELETE", CURRENT),
    ] {
        again(&s, method, uri).await;
    }
    s.app = whole;
    let state = state_key(&org()).unwrap();
    let was = s.e.store.get(&state).await.unwrap().unwrap().value;
    s.e.put_raw(state.as_str(), b"{}".to_vec()).await;
    again(&s, "GET", CURRENT).await;
    s.e.put_raw(state.as_str(), was).await;
    assert_eq!(s.get(CURRENT, &ann).await.0, 200);
    s.end().await;
}

/// N7: a request with a session writes nothing for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_with_a_session_writes_nothing() {
    let s = SignedIn::new().await;
    s.e.grant(&web(), "viewer", "ann").await;
    let ann = s.signed("ann").await;
    let (_, writes) = s.e.store.op_counts();
    for uri in [WHOAMI, NETWORKS, CURRENT] {
        assert_eq!(s.get(uri, &ann).await.0, 200);
    }
    assert_eq!(s.e.store.op_counts().1, writes);
    s.end().await;
}

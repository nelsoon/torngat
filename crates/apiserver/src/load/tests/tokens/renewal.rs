//! A program's session for longer, and what a token needs besides itself to make one (Q781;
//! `crate::auth::exchange`).

use time::format_description::well_known::Rfc3339;
use torngat_api::session::SESSION_ENDED;
use torngat_pki::SessionToken;

use super::exchange::COUNT_KEY;
use super::session::{key_of, nothing};
use super::switch::SWITCHES;
use super::web::{APP, from};
use super::*;

/// The secret that a program's sign-in had, and another of the same form.
const ANOTHER: &str = "MDAwMC1hbm90aGVyLXNlY3JldC1vZi10aGUtdGVzdHM";

/// The request that has `session` renewed with the provider's `token`.
fn renewal(token: &str, session: &str) -> Request<Body> {
    let asked = json!({"grant": "renewal", "session": session});
    request("POST", SESSIONS, token, asked)
}

pub(super) fn time_of(seconds: i64) -> Value {
    let at = time::OffsetDateTime::from_unix_timestamp(seconds).unwrap();
    json!(at.format(&Rfc3339).unwrap())
}

fn unix(time: &Value) -> i64 {
    let time = time::OffsetDateTime::parse(time.as_str().unwrap(), &Rfc3339);
    time.unwrap().unix_timestamp()
}

impl SignedIn {
    /// A token of `subject` as a refresh gives it: without a `nonce`, with `claims` in the others' place.
    fn refreshed(&self, subject: &str, claims: Value) -> String {
        let mut all = Self::claims(subject);
        all.as_object_mut().unwrap().remove("nonce");
        for (name, value) in claims.as_object().unwrap() {
            all[name] = value.clone();
        }
        self.idp.token(&all)
    }

    async fn renews(&self, token: &str, session: &str) -> Answered {
        self.send(renewal(token, session)).await
    }

    pub(super) async fn stored(&self, session: &str) -> Vec<u8> {
        self.e.raw(&key_of(session)).await.value
    }

    /// Writes the record of `session` as it would be `later` seconds from now: its provider's token was
    /// issued that much before, and all its times are.
    async fn passes_for(&self, session: &str, later: i64) {
        let mut record: Value = serde_json::from_slice(&self.stored(session).await).unwrap();
        for name in ["create_time", "expire_time", "vouched_until"] {
            record[name] = time_of(unix(&record[name]) - later);
        }
        let issued = &mut record["principal"]["token_iat"];
        *issued = time_of(unix(issued) - later);
        self.e.put(&key_of(session), record).await;
    }
}

/// A session is renewed with the next token of its person, which has no `nonce`: it keeps its id, its
/// secret and its end, and has the end and the groups of the new token. Its text is not told again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_session_is_renewed_with_a_new_token() {
    let s = SignedIn::new().await;
    let (binding, on) = (Uuid::now_v7(), web());
    let node = uid(&s.e.store, &on).await;
    let mut role = grant(binding, &on, Some(node), "viewer", "ops");
    role["principal"]["kind"] = json!("group");
    let key = format!("iam/{}/bindings/{binding}", on.segments().join("/"));
    s.e.put(&key, role).await;
    let (_, _, made) = s.exchange(&s.token("ann")).await;
    let ann = made["token"].as_str().unwrap().to_owned();
    assert_eq!(s.get(NETWORKS, &ann).await.0, 403);
    let count = s.e.raw(COUNT_KEY).await;

    let ends = now().unix_timestamp() + 1800;
    let next = s.refreshed("ann", json!({"exp": ends, "groups": ["ops"]}));
    for time in ["first", "again, as its answer was lost"] {
        let (status, head, told) = s.renews(&next, &ann).await;
        assert_eq!(status, 201, "{time}: {told}");
        assert_eq!(head["cache-control"], "no-store");
        assert!(told.get("token").is_none() && !head.contains_key(header::SET_COOKIE));
        let (session, was) = (&told["session"], &made["session"]);
        for same in ["id", "client", "create_time", "renewable_until"] {
            assert_eq!(session[same], was[same], "{same}");
        }
        assert_eq!(session["expire_time"], time_of(ends));
        assert_eq!(told["who"]["until"], session["expire_time"]);
        assert_eq!(told["who"]["groups"], json!(["ops"]));
        let left = session["expires_in"].as_u64().unwrap();
        assert!((1790..=1800).contains(&left), "{left}");
    }
    let (_, _, shown) = s.get(CURRENT, &ann).await;
    assert_eq!(shown["expire_time"], time_of(ends));
    assert_eq!(s.get(NETWORKS, &ann).await.0, 200, "by the new groups");
    assert_eq!(s.e.raw(COUNT_KEY).await, count, "there are as many");
    s.end().await;
}

/// After its token's end a session lets nobody in until it is renewed, and after its own nothing renews
/// it. Between the two it is not removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lapsed_session_waits_for_its_renewal() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    s.passes_for(&ann, 7 * 3600).await;
    let (status, _, v) = s.get(WHOAMI, &ann).await;
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    let other = s.signed("ann").await;
    let (status, _, v) = s.renews(&s.refreshed("ann", json!({})), &ann).await;
    assert_eq!(status, 201, "{v}");
    let left = v["session"]["renewable_for"].as_u64().unwrap();
    assert!((3590..=3600).contains(&left), "{left}");
    assert_eq!(s.get(WHOAMI, &ann).await.0, 200);

    s.passes_for(&ann, 3600).await;
    let was = s.stored(&ann).await;
    let (status, _, v) = s.renews(&s.refreshed("ann", json!({})), &ann).await;
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    assert_eq!(s.stored(&ann).await, was);
    s.signed("ann").await;
    let there = s.e.store.get(&at(&key_of(&ann))).await.unwrap();
    assert!(there.is_none(), "the next sign-in removes it");
    assert_eq!(s.get(WHOAMI, &other).await.0, 200);
    s.end().await;
}

/// Who signs out after their token's end is signed out: the session, which could still be renewed, is
/// gone. It is taken for nothing else, and only of who has its secret.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lapsed_session_can_be_signed_out() {
    let s = SignedIn::agreed().await;
    let nothing = nothing(&s).await;
    let ann = s.signed("ann").await;
    s.signed("bob").await;
    s.passes_for(&ann, 3600).await;
    let ended = |(status, _, v): Answered| {
        assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    };
    ended(s.get(CURRENT, &ann).await);
    ended(s.get(WHOAMI, &ann).await);
    let to = json!({"organization": "partner"});
    ended(s.send(request("POST", SWITCHES, &ann, to)).await);
    let sign_out = async |session: &str| {
        s.send(request("DELETE", CURRENT, session, json!(null)))
            .await
    };
    let guess = format!("{}.{}", ann.rsplit_once('.').unwrap().0, "5a".repeat(32));
    let (status, _, v) = sign_out(&guess).await;
    assert_eq!((status.as_u16(), &v), (401, &nothing));
    assert_eq!(s.exact().await, 2);

    let (status, _, v) = sign_out(&ann).await;
    assert_eq!(status, 200, "{v}");
    let there = s.e.store.get(&at(&key_of(&ann))).await.unwrap();
    assert!(there.is_none());
    assert_eq!(s.exact().await, 1);
    let (status, _, v) = s.renews(&s.refreshed("ann", json!({})), &ann).await;
    assert_eq!((status.as_u16(), &v), (401, &nothing));

    // One that nothing renews any more has nothing to end.
    let ann = s.signed("ann").await;
    s.passes_for(&ann, 8 * 3600).await;
    ended(sign_out(&ann).await);
    s.end().await;
}

/// A session's length counts from the sign-in as its token dates it, so the same token and secret sent
/// again give none that ends later, and none once that length has passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_token_again_makes_no_longer_session() {
    let s = SignedIn::new().await;
    let change = json!({"spec": {"cli_session_seconds": 900}});
    assert_eq!(s.e.by_key("PATCH", "/v1/orgs/acme", change).await.0, 200);
    let at = now().unix_timestamp();
    let token = s.token_with(json!({"iat": at - 600, "exp": at + 1200}));
    for time in ["first", "again"] {
        let (status, _, v) = s.exchange(&token).await;
        assert_eq!(status, 201, "{time}: {v}");
        assert_eq!(v["session"]["renewable_until"], time_of(at + 300), "{time}");
        assert_eq!(v["session"]["expire_time"], time_of(at + 300), "{time}");
        tokio::time::sleep(Duration::from_millis(1100)).await;
    }
    let old = s.token_with(json!({"iat": at - 900, "exp": at + 1200}));
    let (status, _, v) = s.exchange(&old).await;
    assert_eq!(
        (status.as_u16(), reason(&v)),
        (401, &json!("TOKEN_EXPIRED"))
    );
    assert_eq!(s.exact().await, 2);
    s.end().await;
}

/// A ninth sign-in ends a session that lapsed before one that is in use, also when that one is older; and
/// with none that lapsed, the oldest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_ninth_session_ends_a_lapsed_one_first() {
    let s = SignedIn::new().await;
    let in_use = s.signed("ann").await;
    s.passes_for(&in_use, 7200).await;
    let next = s.refreshed("ann", json!({}));
    assert_eq!(s.renews(&next, &in_use).await.0, 201);
    let lapsed = s.signed("ann").await;
    s.passes_for(&lapsed, 3600).await;
    for _ in 0..6 {
        s.signed("ann").await;
    }
    assert_eq!(s.exact().await, 8);
    for (goes, stays) in [(&lapsed, Some(&in_use)), (&in_use, None)] {
        s.signed("ann").await;
        assert_eq!(s.exact().await, 8);
        let there = s.e.store.get(&at(&key_of(goes))).await.unwrap();
        assert!(there.is_none());
        if let Some(stays) = stays {
            assert_eq!(s.get(WHOAMI, stays).await.0, 200);
        }
    }
    s.end().await;
}

/// After "everybody signs in again" a person's sessions of before, which nothing renews, keep none of
/// their places: the next sign-in removes them, and those of nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sessions_of_the_provider_s_former_settings_keep_no_place() {
    let s = SignedIn::new().await;
    for _ in 0..8 {
        s.signed("ann").await;
    }
    let bob = s.signed("bob").await;
    s.change(|r| r["spec"]["max_token_age_seconds"] = json!(3000))
        .await;
    tokio::time::sleep(crate::tokens::KEPT).await;
    let ann = s.signed("ann").await;
    assert_eq!(s.exact().await, 2);
    s.stored(&bob).await;
    assert_eq!(s.get(WHOAMI, &ann).await.0, 200);
    s.end().await;
}

/// A session is of its organization's length, as it says at the sign-in: neither a renewal nor a later
/// change of that moves its end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_program_s_session_ends_after_its_organization_s_length() {
    let s = SignedIn::new().await;
    let says = async |seconds: Value| {
        let change = json!({"spec": {"cli_session_seconds": seconds}});
        s.e.by_key("PATCH", "/v1/orgs/acme", change).await
    };
    for (seconds, lasts) in [
        (json!(900), 900),
        (json!(86_400), 86_400),
        (json!(null), 28_800),
    ] {
        let (status, v) = says(seconds.clone()).await;
        assert_eq!(status, 200, "{v}");
        let (_, _, v) = s.exchange(&s.token("ann")).await;
        let left = v["session"]["renewable_for"].as_u64().unwrap();
        assert!((lasts - 10..=lasts).contains(&left), "{seconds}: {left}");
    }
    for bad in [899, 86_401] {
        assert_eq!(says(json!(bad)).await.0, 400, "{bad}");
    }
    assert_eq!(says(json!(900)).await.0, 200);
    let hour = now().unix_timestamp() + 3600;
    let (_, _, made) = s.exchange(&s.token_with(json!({"exp": hour}))).await;
    let ann = made["token"].as_str().unwrap();
    let end = &made["session"]["renewable_until"];
    assert_eq!(&made["session"]["expire_time"], end, "before its token");
    assert_eq!(says(json!(86_400)).await.0, 200);
    let next = s.refreshed("ann", json!({"exp": hour}));
    let (_, _, v) = s.renews(&next, ann).await;
    let session = &v["session"];
    assert_eq!(
        (&session["renewable_until"], &session["expire_time"]),
        (end, end)
    );
    s.end().await;
}

/// A token makes a session only with the secret of its sign-in: one that a refresh gave has no `nonce`, or
/// that of the sign-in before. So a session's end is the end, and whoever has a token alone has
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_token_without_its_sign_in_s_secret_makes_no_session() {
    let s = SignedIn::new().await;
    let sent = async |token: &str, client: &str, secret: Value| {
        let mut asked = json!({"grant": "provider_token", "client": client});
        if !secret.is_null() {
            asked["secret"] = secret;
        }
        s.send(request("POST", SESSIONS, token, asked)).await
    };
    let ann = s.token("ann");
    for nonce in [
        json!(null),
        json!("abc"),
        json!("torngatc1."),
        json!(NONCE.replace("c1.", "c2.")),
        json!(format!("{NONCE}=")),
        json!(format!("{NONCE}AA")),
        json!([NONCE]),
        // The secret itself in its hash's place.
        json!(format!("torngatc1.{SECRET}")),
    ] {
        let token = s.token_with(json!({"nonce": nonce}));
        let (status, _, v) = sent(&token, "cli", json!(SECRET)).await;
        assert_eq!(status, 400, "{nonce}: {v}");
        assert_eq!(v["error"]["status"], "FAILED_PRECONDITION", "{nonce}");
    }
    let (status, _, v) = sent(&ann, "cli", json!(ANOTHER)).await;
    assert_eq!(status, 400, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    for secret in [
        json!(null),
        json!(""),
        json!(&SECRET[1..]),
        json!(format!("{SECRET}=")),
        json!(format!(" {SECRET}")),
        json!(SECRET.replace('D', "+")),
        json!(NONCE),
    ] {
        for client in ["cli", "another"] {
            let (status, _, v) = sent(&ann, client, secret.clone()).await;
            assert_eq!(status, 400, "{secret}: {v}");
            assert_eq!(v["error"]["status"], "INVALID_ARGUMENT", "{secret}");
            assert!(!v.to_string().contains(&SECRET[1..]), "{v}");
        }
    }
    let count = s.e.store.get(&at(COUNT_KEY)).await.unwrap();
    assert!(count.is_none(), "nothing was written");
    assert_eq!(sent(&ann, "another", json!(SECRET)).await.0, 201);
    s.end().await;
}

/// Only its own person renews a session, and only who has its secret: whoever else asks is told what a
/// request without a credential is, and nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_is_of_one_person_s_own_session() {
    let mut s = SignedIn::agreed().await;
    s.opens_to_browsers().await;
    let nothing = nothing(&s).await;
    let (ann, bob) = (s.signed("ann").await, s.signed("bob").await);
    let gone = s.signed("ann").await;
    let out = request("DELETE", CURRENT, &gone, json!(null));
    assert_eq!(s.send(out).await.0, 200);
    let guess = format!("{}.{}", ann.rsplit_once('.').unwrap().0, "5a".repeat(32));
    let switch = s.switches(&ann).await;
    let of_browser = s.cookie("ann").await;
    let of_browser = of_browser.split_once('=').unwrap().1;
    let next = s.refreshed("ann", json!({}));
    let all = async || {
        let all = torngat_store::Prefix::new("iam", ["orgs", "acme"]).unwrap();
        s.e.store.read_prefixes(&[all]).await.unwrap().0
    };
    let was = all().await;
    for session in [&*bob, &gone, &guess, &switch, of_browser, "", "x", &next] {
        let (status, _, v) = s.renews(&next, session).await;
        assert_eq!((status.as_u16(), &v), (401, &nothing), "{session}");
    }
    // A session renews none: only a provider's token does.
    for bearer in [&ann, &switch] {
        assert_eq!(s.renews(bearer, &ann).await.0, 401);
    }
    // Nor does a page of a browser, or a token of a sign-in there.
    let of_web = s.web_token("ann", json!({}));
    for asked in [
        from(Some(APP), renewal(&next, &ann)),
        from(Some("https://login.example"), renewal(&next, &ann)),
        renewal(&of_web, &ann),
    ] {
        let (status, _, v) = s.send(asked).await;
        assert!([400, 401, 403].contains(&status.as_u16()), "{status} {v}");
    }
    assert_eq!(all().await, was);
    assert_eq!(s.renews(&next, &ann).await.0, 201);
    s.end().await;
}

/// The new token is no older than the last, and has not ended; and the provider has the settings that it
/// had at the sign-in: "everybody signs in again" is not answered by a refresh.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_brings_nothing_old_back() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let was = s.stored(&ann).await;
    let at = now().unix_timestamp();
    let older = s.refreshed("ann", json!({"iat": at - 60, "groups": ["admins"]}));
    let (status, _, v) = s.renews(&older, &ann).await;
    assert_eq!(status, 400, "{v}");
    assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
    // In the minute that the gate still takes it for.
    s.passes_for(&ann, 3600).await;
    let lapsed = s.stored(&ann).await;
    let late = s.refreshed("ann", json!({"iat": at - 600, "exp": at - 5}));
    let (status, _, v) = s.renews(&late, &ann).await;
    assert_eq!(
        (status.as_u16(), reason(&v)),
        (401, &json!("TOKEN_EXPIRED"))
    );
    assert!(lapsed != was && s.stored(&ann).await == lapsed);

    s.change(|r| r["spec"]["max_token_age_seconds"] = json!(3000))
        .await;
    tokio::time::sleep(crate::tokens::KEPT).await;
    let next = s.refreshed("ann", json!({}));
    let (status, _, v) = s.renews(&next, &ann).await;
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    assert_eq!(s.stored(&ann).await, lapsed);
    s.end().await;
}

/// Two renewals of one session at once, with a token each: whichever is written first, the end and groups of
/// the newer one stay. The older one is refused where it comes second, while the session goes on; where it
/// comes first, the newer one is written over it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn of_two_renewals_at_once_the_newer_token_stays() {
    for newer_first in [true, false] {
        let mut s = SignedIn::new().await;
        let at = now().unix_timestamp();
        let ann = s.exchanged(&s.token_with(json!({"iat": at - 60}))).await;
        let held = s.held_after_reading();
        let of = |ago, group| {
            let claims = json!({"iat": at - ago, "exp": at + 900 - ago, "groups": [group]});
            s.refreshed("ann", claims)
        };
        let (older, newer) = (of(30, "before"), of(0, "after"));
        let (first, second) = if newer_first {
            (&newer, &older)
        } else {
            (&older, &newer)
        };
        // Both have read the session before either writes; the first that waits goes on first.
        let by_first = async {
            let answer = s.renews(first, &ann).await;
            held.go.add_permits(20);
            answer
        };
        let by_second = async {
            held.until_entered(1).await;
            s.renews(second, &ann).await
        };
        let both_read = async {
            held.until_entered(2).await;
            held.go.add_permits(1);
        };
        let (by_first, by_second, ()) = tokio::join!(by_first, by_second, both_read);
        assert_eq!(by_first.0, 201, "{}", by_first.2);
        let (status, _, v) = by_second;
        if newer_first {
            assert_eq!(
                (status.as_u16(), &v["error"]["status"]),
                (400, &json!("FAILED_PRECONDITION")),
                "{v}"
            );
        } else {
            assert_eq!(status, 201, "{v}");
        }
        let (_, _, shown) = s.get(CURRENT, &ann).await;
        assert_eq!(shown["expire_time"], time_of(at + 900));
        let (status, _, who) = s.get(WHOAMI, &ann).await;
        assert_eq!((status.as_u16(), &who["groups"]), (200, &json!(["after"])));
        s.end().await;
    }
}

/// `a_stop_during_an_exchange_wins`, of a renewal: also the organization's end by its state alone, another
/// setting of the provider, after which the session is over, and a sign-out between its read and its
/// write, after which the session is not there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_ends_a_session_during_its_renewal_wins() {
    for what in ["disabled", "settings", "gone"] {
        let mut s = SignedIn::new().await;
        let ann = s.signed("ann").await;
        let was = s.stored(&ann).await;
        let held = s.held_after_reading();
        let next = s.refreshed("ann", json!({}));
        let stop = async {
            held.until_entered(1).await;
            match what {
                "disabled" => s.change(|r| r["spec"]["disabled"] = json!(true)).await,
                "settings" => {
                    // By its record alone, whose keys are known, so that nothing but this refuses the token.
                    let mut record = s.record(&org(), IDP);
                    record["metadata"]["generation"] = json!(2);
                    s.e.put(IDP_KEY, record).await;
                }
                _ => s.gone(Vec::new()).await,
            }
            // Another setting is found by the try after the one that looks who they are now.
            held.go.add_permits(3);
        };
        let ((status, _, v), ()) = tokio::join!(s.renews(&next, &ann), stop);
        assert_eq!(status, 401, "{what}: {v}");
        if what == "settings" {
            assert_eq!(reason(&v), &json!(SESSION_ENDED));
        }
        assert_eq!(s.stored(&ann).await, was, "{what}");
        s.end().await;
    }

    let mut s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let held = s.held_after_reading();
    let next = s.refreshed("ann", json!({}));
    let sign_out = async {
        held.until_entered(1).await;
        let delete = Operation::Delete {
            key: at(&key_of(&ann)),
        };
        s.at_once(vec![delete]).await;
        held.go.add_permits(2);
    };
    let ((status, _, v), ()) = tokio::join!(s.renews(&next, &ann), sign_out);
    assert_eq!(status, 401, "{v}");
    let there = s.e.store.get(&at(&key_of(&ann))).await.unwrap();
    assert!(there.is_none());
    s.end().await;
}

/// Somebody signs out while a renewal of the same session is written: the session is gone, and is not
/// taken for one that was removed before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_sign_out_ends_a_session_that_was_renewed_meanwhile() {
    let mut s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let held = s.held_after_reading();
    let sign_out = s.send(request("DELETE", CURRENT, &ann, json!(null)));
    let renewed = async {
        held.until_entered(1).await;
        let mut record: Value = serde_json::from_slice(&s.stored(&ann).await).unwrap();
        let until = &mut record["vouched_until"];
        *until = time_of(unix(until) + 60);
        s.e.put(&key_of(&ann), record).await;
        held.go.add_permits(2);
    };
    let ((status, _, v), ()) = tokio::join!(sign_out, renewed);
    assert_eq!(status, 200, "{v}");
    let there = s.e.store.get(&at(&key_of(&ann))).await.unwrap();
    assert!(there.is_none());
    let count = s.e.raw(COUNT_KEY).await.value;
    assert_eq!(torngat_iam::SessionCount::decode(&count).unwrap().0, 0);
    s.end().await;
}

/// There are as many sessions after a renewal as before: a count that is damaged or not there keeps nobody
/// from one, and stays as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_renewal_needs_no_count() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    s.e.put_raw(COUNT_KEY, b"{}".to_vec()).await;
    let next = s.refreshed("ann", json!({}));
    assert_eq!(s.renews(&next, &ann).await.0, 201);
    assert_eq!(s.e.raw(COUNT_KEY).await.value, b"{}");
    let gone = Operation::Delete { key: at(COUNT_KEY) };
    s.at_once(vec![gone]).await;
    assert_eq!(s.renews(&next, &ann).await.0, 201);
    let count = s.e.store.get(&at(COUNT_KEY)).await.unwrap();
    assert!(count.is_none());
    s.end().await;
}

/// A switch is not renewed, and has the end that it was made with: a renewal at home moves it neither way
/// and ends none, and while the session at home lets nobody in, nor does the switch. A guest's write
/// during a renewal is decided again, and made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_keeps_its_end_when_the_session_at_home_is_renewed() {
    const HERE: &str = "/v1/orgs/partner/sessions/current";
    const SITE_KEY: &str = "network/orgs/partner/projects/web/networks/n1";
    let s = SignedIn::agreed().await;
    let site = Scope::Project {
        org: Name::new("partner").unwrap(),
        project: Name::new("web").unwrap(),
    };
    s.grant_guest(&site, "editor", "ann").await;
    let ann = s.signed("ann").await;
    let switch = s.switches(&ann).await;
    let (_, _, was) = s.get(HERE, &switch).await;
    assert!(was.get("renewable_until").is_none(), "{was}");
    let ends = now().unix_timestamp() + 3000;
    let next = s.refreshed("ann", json!({"exp": ends}));
    let meanwhile = async || {
        let (status, _, v) = s.renews(&next, &ann).await;
        assert_eq!(status, 201, "{v}");
    };
    let change = json!({"labels": {"at": "now"}});
    let uri = "/v1/orgs/partner/projects/web/networks/n1";
    let change = request("PATCH", uri, &switch, change);
    let (status, v) = s.write(change, SITE_KEY, meanwhile).await;
    assert_eq!(status, 200, "{v}");
    let (status, _, v) = s.get(HERE, &switch).await;
    assert_eq!(
        (status.as_u16(), &v["expire_time"]),
        (200, &was["expire_time"])
    );
    let later = s.switches(&ann).await;
    let (_, _, v) = s.get(HERE, &later).await;
    assert_eq!(v["expire_time"], time_of(ends), "the next has the new end");

    s.passes_for(&ann, 3600).await;
    let (status, _, v) = s.get(HERE, &later).await;
    assert_eq!((status.as_u16(), reason(&v)), (401, &json!(SESSION_ENDED)));
    assert_eq!(s.renews(&next, &ann).await.0, 201);
    assert_eq!(s.get(HERE, &later).await.0, 200);
    s.end().await;
}

/// The log says which session was renewed, and has neither its secret, nor the token, nor the secret of a
/// sign-in; nor has a refusal, or what an answer shows.
#[tokio::test]
async fn a_renewal_s_secrets_never_reach_the_log() {
    let s = SignedIn::new().await;
    let (_set, lines) = crate::places::tests::logged_from(tracing::Level::DEBUG, "");
    let ann = s.signed("ann").await;
    let next = s.refreshed("ann", json!({}));
    let (status, _, told) = s.renews(&next, &ann).await;
    assert_eq!(status, 201);
    let refused = s.renews(&s.refreshed("bob", json!({})), &ann).await.2;
    let token = SessionToken::parse(&ann).unwrap();
    let lines = lines();
    let line = lines.iter().find(|l| l.contains("a session was renewed"));
    let line = line.unwrap();
    assert!(line.contains(token.id().id()) && line.contains("ann"));
    let all = format!("{} {told} {refused}", lines.join("\n"));
    let secret = ann.rsplit('.').next().unwrap();
    let signature = next.rsplit('.').next().unwrap();
    for never in [
        secret,
        &token.secret_sha256(),
        signature,
        SECRET,
        &NONCE[10..],
    ] {
        assert!(!all.contains(never), "{all}");
    }
    s.end().await;
}

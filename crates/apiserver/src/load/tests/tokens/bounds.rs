//! What the credentials that come from one address can make the API read (`crate::auth::bounds`).

use torngat_api::session::SESSION_ENDED;
use torngat_members::leader::{Current, Leader};

use super::super::accounts::{ALL, is_disabled};
use super::account::by;
use super::exchange::{Applied, Sees};
use super::session::key_of;
use super::*;
use crate::auth::bounds::{MAX_ASKS, PROVIDER_READS_EACH, READS_EACH};
use crate::auth::{MAX_REFUSALS, account, session};

/// Another address than [`an_address`], with counts of its own.
fn another_address() -> Limited {
    Limited {
        source: Source::of([192, 0, 2, 2].into()),
        ..an_address()
    }
}

pub(super) fn sent_from(from: &Limited, mut req: Request<Body>) -> Request<Body> {
    req.extensions_mut().insert(from.clone());
    req
}

impl SignedIn {
    /// The status that `req` is answered with, sent from `from`, and whether to come again.
    async fn told(&self, from: &Limited, req: Request<Body>) -> (u16, bool) {
        let (status, head, _) = self.send(sent_from(from, req)).await;
        (status.as_u16(), head.contains_key("retry-after"))
    }
}

/// An address holds 8 of the 64 places at most, with credentials good or not: one more is told to come
/// again, uncounted, and reads nothing. Another address goes on, and so does the first with a credential of
/// the other kind, and with any once its reads end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_has_a_share_of_the_reads_of_credentials() {
    let mut s = SignedIn::with_app().await;
    let ann = s.signed("ann").await;
    let guess = format!("{}.{}", ann.rsplit_once('.').unwrap().0, "0".repeat(64));
    let of_ann = || request("GET", WHOAMI, &ann, json!(null));
    let of_app = || by(1, "GET", WHOAMI, json!(null));
    assert_eq!((session::READS, account::READS), (64, 64));
    for by_session in [true, false] {
        let good = || if by_session { of_ann() } else { of_app() };
        let bad = || match by_session {
            true => request("GET", WHOAMI, &guess, json!(null)),
            false => by(2, "GET", WHOAMI, json!(null)),
        };
        let other_kind = || if by_session { of_app() } else { of_ann() };
        let held = s.held();
        let (from, another) = (an_address(), another_address());
        let send = |from, req| tokio::spawn(s.app.clone().oneshot(sent_from(from, req)));
        let mut sent: Vec<_> = (0..READS_EACH)
            .map(|n| (n % 2 == 0, if n % 2 == 0 { good() } else { bad() }))
            .map(|(is_good, req)| (is_good, send(&from, req)))
            .collect();
        held.until_entered(READS_EACH).await;
        for _ in 0..2 * MAX_REFUSALS {
            assert_eq!(s.told(&from, good()).await, (503, true));
            assert_eq!(s.told(&from, bad()).await, (503, true));
        }
        assert_eq!(held.entered.load(Ordering::SeqCst), READS_EACH);
        sent.push((true, send(&another, good())));
        sent.push((true, send(&from, other_kind())));
        held.until_entered(READS_EACH + 2).await;
        held.go.add_permits(1000);
        for (is_good, told) in sent {
            let told = told.await.unwrap().unwrap().status();
            assert_eq!(told, if is_good { 200 } else { 401 });
        }
        assert_eq!(s.told(&from, good()).await.0, 200);
    }
    s.end().await;
}

/// The check that a write makes again is one of its address's reads too: without a place, nothing is
/// written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_check_again_is_in_the_address_s_share() {
    let mut s = SignedIn::new().await;
    s.e.grant(&web(), "editor", "ann").await;
    let ann = s.signed("ann").await;
    let tokens = SignIn::new(s.keys.clone());
    let side = crate::routes::Side::Tenant;
    let st = testing::given_to(side, s.e.st.clone());
    let roles = Arc::new(Roles::default());
    s.app = crate::gated(Some(side), st, roles, Some(tokens.clone()));
    let new = request("POST", NEW_NETWORK, &ann, network());
    assert_eq!(s.send(new).await.0, 200);
    let from = an_address();
    let by_from = tokens.asked_from(Some(from.source));
    for (taken, answer) in [(READS_EACH, 503), (READS_EACH - 1, 200)] {
        let was = s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
        let body = json!({"labels": {"taken": taken.to_string()}});
        let req = sent_from(&from, request("PATCH", NETWORK, &ann, body));
        let mut places = Vec::new();
        let meanwhile = async || {
            places.extend((0..taken).map(|_| by_from.session_read().unwrap()));
            s.e.moves(&org(), Vec::new()).await;
        };
        let (status, v) = s.write(req, NETWORK_KEY, meanwhile).await;
        assert_eq!(status, answer, "{v}");
        let is = s.e.store.get(&at(NETWORK_KEY)).await.unwrap();
        assert_eq!(is == was, answer == 503);
    }
    s.end().await;
}

/// An address holds 4 of the 16 reads of provider lists at most: one more made-up organization is told to
/// come again, and another address goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_has_a_share_of_the_reads_of_providers() {
    let s = SignedIn::without_keys().await;
    let held = Held::new(&s.e.store);
    let seam = s.e.st.seam.clone().with_read_index(held.clone());
    let tokens = SignIn::new(s.keys.clone());
    let ask = |from: &Limited, org: String| {
        let (seam, by) = (seam.clone(), tokens.asked_from(Some(from.source)));
        let org = Name::new(org).unwrap();
        tokio::spawn(async move { by.providers_of(&seam, &org).await.map(|known| known.old) })
    };
    let (from, another) = (an_address(), another_address());
    let mut reading: Vec<_> = (0..PROVIDER_READS_EACH)
        .map(|n| ask(&from, format!("made-up-{n}")))
        .collect();
    held.until_entered(PROVIDER_READS_EACH).await;
    let refused = ask(&from, "acme".into()).await.unwrap();
    assert!(matches!(refused, Err(ApiError::SignInUnchecked)));
    reading.push(ask(&another, "acme".into()));
    held.until_entered(PROVIDER_READS_EACH + 1).await;
    held.go.add_permits(READS);
    for read in reading {
        assert!(matches!(read.await.unwrap(), Ok(false)));
    }
    s.end().await;
}

/// A program that goes on with a removed key is refused 120 times in a minute and then not looked at, with
/// nothing read: it alone, and at that address alone. The others there go on, with good credentials and
/// with ones that ended or are of a disabled account, as often as they like.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_key_that_comes_back_is_held_back_alone() {
    let mut s = SignedIn::with_app().await;
    let ann = s.signed("ann").await;
    let hour = Duration::from_secs(3600);
    let (ended, stored) = s.made_with_token("bob", hour, Duration::from_secs(600));
    let ended = ended.encode();
    s.e.put_raw(&key_of(&ended), stored).await;
    for (name, n) in [("over", 3), ("stopped", 4)] {
        s.e.new_account(name).await;
        s.e.new_key(name, "ci", n).await;
    }
    s.key_ends(3, now()).await;
    let stopped = format!("{ALL}/stopped");
    s.e.done("PATCH", &stopped, is_disabled(true)).await;
    let held = s.held();
    held.go.add_permits(10_000);
    let whoami = |text: &str| request("GET", WHOAMI, text, json!(null));
    let with = |n: u8| by(n, "GET", WHOAMI, json!(null));
    let from = an_address();
    for n in 0..MAX_ASKS {
        assert_eq!(s.told(&from, with(2)).await, (401, false), "{n}");
    }
    let reads = held.entered.load(Ordering::SeqCst);
    assert_eq!(reads, MAX_ASKS as usize);
    for _ in 0..2 * MAX_REFUSALS {
        assert_eq!(s.told(&from, with(2)).await, (429, false));
    }
    assert_eq!(held.entered.load(Ordering::SeqCst), reads);
    assert_eq!(s.told(&another_address(), with(2)).await.0, 401);
    for n in 0..=MAX_ASKS {
        for ended in [with(3), with(4), whoami(&ended)] {
            assert_eq!(s.told(&from, ended).await, (401, false), "{n}");
        }
        for good in [with(1), whoami(&ann)] {
            assert_eq!(s.told(&from, good).await.0, 200, "{n}");
        }
    }
    s.end().await;
}

/// The sessions of an office end in one minute: whoever sends one is told that it
/// ended, each time, and the good ones behind that address go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn many_sessions_that_ended_hold_nobody_back() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let from = an_address();
    let (hour, lasted) = (Duration::from_secs(3600), Duration::from_secs(600));
    for n in 0..40 {
        let (ended, stored) = s.made_with_token(&format!("person-{n}"), hour, lasted);
        let ended = ended.encode();
        s.e.put_raw(&key_of(&ended), stored).await;
        for _ in 0..2 {
            let sent = sent_from(&from, request("GET", WHOAMI, &ended, json!(null)));
            let (status, _, v) = s.send(sent).await;
            assert_eq!(status, 401, "{n}: {v}");
            assert_eq!(reason(&v), &json!(SESSION_ENDED), "{n}");
        }
    }
    let good = request("GET", WHOAMI, &ann, json!(null));
    assert_eq!(s.told(&from, good).await.0, 200);
    s.end().await;
}

/// One key cannot try organizations without end: in each it is another guess.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_key_counts_once_for_each_organization() {
    let s = SignedIn::with_app().await;
    let from = an_address();
    let ask = async |n: u8, org: &str| {
        let uri = format!("/v1/orgs/{org}/whoami");
        s.told(&from, by(n, "GET", &uri, json!(null))).await.0
    };
    for n in 0..MAX_REFUSALS {
        assert_eq!(ask(1, "acme").await, 200);
        for _ in 0..3 {
            let org = format!("made-up-{n}");
            let last = n + 1 == MAX_REFUSALS;
            let told = ask(1, &org).await;
            assert!(told == 401 || (last && told == 429), "{n}: {told}");
        }
    }
    assert_eq!(ask(1, "acme").await, 429);
    s.end().await;
}

/// On a controller that does not lead a session cannot be judged: whoever holds one is told to come again
/// on every route, uncounted, is sent nowhere, and nothing of the store is read for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_the_leader_a_session_is_told_to_come_again() {
    let s = SignedIn::new().await;
    let ann = s.signed("ann").await;
    let peer = Name::new("other").unwrap();
    let peer = (peer, "192.0.2.7:7000".parse().unwrap());
    let held = Held::new(&s.e.store);
    let mut st = s.e.st.clone();
    st.seam = st.seam.with_read_index(held.clone());
    st.leader = Leader::new(Sees(Some(2)), Arc::new(move |_| Some(peer.clone())));
    st.current = Current::new(Sees(Some(2)));
    assert!(st.current.read_from(Arc::new(Applied)));
    let app = customers(&st, &s.keys);
    let from = an_address();
    for _ in 0..=MAX_REFUSALS {
        for uri in [WHOAMI, NETWORKS] {
            let req = sent_from(&from, request("GET", uri, &ann, json!(null)));
            let told = app.clone().oneshot(req).await.unwrap();
            assert_eq!(told.status(), 503, "{uri}");
            assert_eq!(told.headers()["retry-after"], "1");
            assert!(told.headers().get("location").is_none());
        }
    }
    assert_eq!(held.entered.load(Ordering::SeqCst), 0);
    s.end().await;
}

/// So is a service account of another organization with its session and its key, and anybody with such a
/// session beside a key that is no administrator's: never `401`, for which it would throw the session away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_switch_of_a_service_waits_for_the_leader() {
    use super::switch::WHO;
    use super::switch::services::{CI, beside};
    let (s, reference) = SignedIn::with_services().await;
    let token = s.acts(&reference).await;
    let peer = Name::new("other").unwrap();
    let peer = (peer, "192.0.2.7:7000".parse().unwrap());
    let mut st = s.e.st.clone();
    st.leader = Leader::new(Sees(Some(2)), Arc::new(move |_| Some(peer.clone())));
    st.current = Current::new(Sees(Some(2)));
    assert!(st.current.read_from(Arc::new(Applied)));
    let app = customers(&st, &s.keys);
    let from = an_address();
    for _ in 0..=MAX_REFUSALS {
        for n in [CI, 9] {
            let req = sent_from(&from, beside(n, &token, "GET", WHO, json!(null)));
            let told = app.clone().oneshot(req).await.unwrap();
            assert_eq!(told.status(), 503, "{n}");
            assert_eq!(told.headers()["retry-after"], "1");
            assert!(told.headers().get("location").is_none());
        }
    }
    s.end().await;
}

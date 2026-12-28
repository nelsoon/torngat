//! Which providers an organization's people sign in with in a browser
//! (`crate::auth::emergency::providers`), and the client that they do it with.

use super::web::{APP, from, sent_from};
use super::*;
use crate::auth::emergency::AT_ONCE_EACH;
use crate::auth::emergency::providers::MAX_EMPTY;
use crate::tokens::StrangerAsks;

const WAYS: &str = "/v1/orgs/acme/signIn";
const PAGES: &str = "https://login.example";

/// A request of the sign-in's pages, with no credential.
fn ask(org: &str) -> Request<Body> {
    let uri = WAYS.replace("acme", org);
    let mut req = from(Some(PAGES), request("GET", &uri, "", json!(null)));
    req.headers_mut().remove(header::AUTHORIZATION);
    req
}

/// Long enough for the providers to be read again.
async fn later() {
    tokio::time::sleep(crate::tokens::KEPT).await;
}

/// The whole of what is told of a provider: nothing of its other settings.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn anybody_learns_where_an_organization_signs_in() {
    let s = SignedIn::with_web().await;
    s.change(|r| {
        r["spec"]["audiences"] = json!(["torngat", "torngat-web"]);
        r["spec"]["web_client_id"] = json!("torngat-web");
        r["spec"]["scopes"] = json!(["profile"]);
    })
    .await;
    later().await;
    let (status, head, v) = s.send(ask("acme")).await;
    assert_eq!(status, 200, "{v}");
    let issuer = torngat_oidc::testing::ISSUER;
    let corp = json!({"name": "idp", "issuer": issuer, "client_id": "torngat-web",
        "scopes": ["profile"]});
    assert_eq!(v, json!({"providers": [corp]}));
    assert_eq!(head[header::ACCESS_CONTROL_ALLOW_ORIGIN], PAGES);
    assert!(!head.contains_key(header::SET_COOKIE));

    // A frozen customer's people still sign in.
    s.e.freeze_to(&org(), LEVELS[0]).await;
    later().await;
    assert_eq!(s.send(ask("acme")).await.2, v);
    s.end().await;
}

/// No such organization, none for browsers, a disabled one: one answer, in one form.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn where_nobody_signs_in_the_answer_is_one() {
    let s = SignedIn::with_web().await;
    let told = async |org: &str| {
        later().await;
        let (status, head, v) = s.send(ask(org)).await;
        assert_eq!(status, 200, "{org}: {v}");
        (head, v)
    };
    let nothing = told("nobody").await;
    assert_eq!(nothing.1, json!({"providers": []}));
    assert_ne!(told("acme").await, nothing);
    let set = async |field: &str, value: Value| s.change(|r| r["spec"][field] = value).await;
    set("web_client_id", json!(null)).await;
    assert_eq!(told("acme").await, nothing, "none for browsers");
    set("web_client_id", json!("torngat")).await;
    assert_ne!(told("acme").await, nothing);
    set("disabled", json!(true)).await;
    assert_eq!(told("acme").await, nothing, "disabled");
    s.e.delete(IDP_KEY).await;
    assert_eq!(told("acme").await, nothing, "none at all");
    // What cannot be read is not said to be nothing.
    s.e.put_raw(IDP_KEY, b"{}".to_vec()).await;
    later().await;
    assert_eq!(s.send(ask("acme")).await.0, 503);
    s.end().await;
}

/// An address gets so many answers that there is nothing, and any other counts nothing. Past them it is
/// kept from this question alone: who has a passkey still signs in from there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn names_are_not_tried_one_after_another() {
    let s = SignedIn::with_web().await;
    let one = an_address();
    let mut two = one.clone();
    two.source = Source::of([192, 0, 2, 2].into());
    let told = async |by: &Limited, org: &str| s.send(sent_from(by, ask(org))).await.0.as_u16();
    for _ in 0..2 * MAX_EMPTY {
        assert_eq!(told(&one, "acme").await, 200);
    }
    for n in 0..MAX_EMPTY {
        assert_eq!(told(&one, &format!("made-up-{n}")).await, 200);
    }
    assert_eq!(told(&one, "made-up").await, 429);
    assert_eq!(told(&one, "acme").await, 429);
    assert_eq!(told(&two, "acme").await, 200);
    let mut challenge = ask("acme");
    *challenge.method_mut() = axum::http::Method::POST;
    *challenge.uri_mut() = "/v1/orgs/acme/emergency:challenge".parse().unwrap();
    assert_eq!(s.send(sent_from(&one, challenge)).await.0, 200);
    s.end().await;
}

/// While no read can begin, the last list is told, but not that there is nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_old_list_says_of_nobody_that_there_is_nothing() {
    let s = SignedIn::with_web().await;
    let by = SignIn::new(s.keys.clone());
    let known = async |org: &str| {
        let org = Name::new(org).unwrap();
        by.providers_of(&s.e.st.seam, &org).await?.of_the_web()
    };
    assert_eq!(known("acme").await.unwrap().len(), 1);
    assert!(known("nobody").await.unwrap().is_empty());
    let _full = by.reads().try_acquire_many(READS as u32).unwrap();
    later().await;
    assert_eq!(known("acme").await.unwrap().len(), 1);
    let told = known("nobody").await;
    assert!(matches!(told, Err(ApiError::SignInUnchecked)), "{told:?}");
    s.end().await;
}

/// Who asks for the providers takes none of the places of those who sign in, nor the other way round, and
/// one address has a share of each.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_address_has_a_share_of_the_lookups_places() {
    let s = SignedIn::without_keys().await;
    let all = SignIn::new(s.keys.clone());
    let from = |last| all.asked_from(Some(Source::of([192, 0, 2, last].into())));
    let (one, two) = (from(1), from(2));
    let mut held = Vec::new();
    held.extend((0..AT_ONCE_EACH).filter_map(|_| one.stranger(StrangerAsks::ForProviders)));
    assert_eq!(held.len(), AT_ONCE_EACH);
    assert!(one.stranger(StrangerAsks::ForProviders).is_none());
    assert!(two.stranger(StrangerAsks::ForProviders).is_some());
    for other in [
        StrangerAsks::ToSignIn,
        StrangerAsks::WithACode,
        StrangerAsks::WithAProgramsCode,
    ] {
        assert!(one.stranger(other).is_some(), "{other:?}");
    }
    s.end().await;
}

/// The sign-in's pages alone ask, on the listener for browsers, for an organization of this side.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_sign_in_s_pages_alone_ask_for_the_providers() {
    let s = SignedIn::with_web().await;
    for origin in [None, Some(APP), Some("https://blog.example")] {
        let (status, _, v) = s.send(from(origin, ask("acme"))).await;
        assert_eq!(status, 403, "{origin:?}: {v}");
    }
    for other in ["system", "%61cme"] {
        assert_eq!(s.send(ask(other)).await.0, 401, "{other}");
    }
    for elsewhere in [None, Some(Listener::Loopback), Some(Listener::Network)] {
        let mut req = ask("acme");
        req.extensions_mut().remove::<Listener>();
        elsewhere.map(|l| req.extensions_mut().insert(l));
        assert_eq!(s.send(req).await.0, 401, "{elsewhere:?}");
    }
    let bare = customers(&s.e.st, &s.keys);
    let told = bare.oneshot(ask("acme")).await.unwrap();
    assert_eq!(told.status(), 401, "no web interface");
    s.end().await;
}

/// A token of the web interface's sign-in makes a session only for the client that the provider's record
/// has for it: not for the command line's, which a page of somebody else could have asked with, and for
/// none where the record names none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_web_session_is_for_the_web_client_alone() {
    let s = SignedIn::with_web().await;
    s.change(|r| {
        r["spec"]["audiences"] = json!(["torngat", "torngat-web"]);
        r["spec"]["web_client_id"] = json!("torngat-web");
    })
    .await;
    later().await;
    let told = async |claims: Value| {
        let token = s.web_token("ann", claims);
        s.send(super::web::web_exchange(&token, Some(PAGES))).await
    };
    let both = json!(["torngat", "torngat-web"]);
    for claims in [
        json!({"aud": "torngat"}),
        json!({"aud": "torngat-web", "azp": "torngat"}),
        json!({"aud": both, "azp": "torngat"}),
    ] {
        let (status, head, v) = told(claims.clone()).await;
        assert!(!head.contains_key(header::SET_COOKIE));
        // Nor does it do for the command line.
        let (of_cli, _, by_cli) = s.exchange(&s.web_token("ann", claims.clone())).await;
        for (status, v) in [(status, v), (of_cli, by_cli)] {
            assert_eq!(status, 400, "{claims}: {v}");
            assert_eq!(v["error"]["status"], "FAILED_PRECONDITION");
            let said = v["error"]["message"].as_str().unwrap();
            assert!(said.contains("another kind of client"), "{said}");
        }
    }
    for claims in [
        json!({"aud": "torngat-web"}),
        json!({"aud": both, "azp": "torngat-web"}),
    ] {
        assert_eq!(told(claims.clone()).await.0, 201, "{claims}");
    }
    // The command line goes on with its own.
    assert_eq!(s.exchange(&s.token("ann")).await.0, 201);
    s.change(|r| r["spec"]["web_client_id"] = json!(null)).await;
    later().await;
    assert_eq!(told(json!({"aud": "torngat-web"})).await.0, 400);
    s.end().await;
}

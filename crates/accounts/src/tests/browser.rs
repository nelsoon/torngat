//! The offer, the token of a browser, and the challenges and passes of a session.

use serde_json::{Value, json};

use super::*;
use crate::testing::{Browser, now};

/// Made by another program (Node's `crypto`), with the key of RFC 7515, appendix A.3, for an offer of 32
/// bytes `07` and a session's secret of 32 bytes `09`.
const OFFER: &str = "BwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwcHBwc";
const OFFER_SHA256: &str = "dc4bf80c77473d130fa0de86ba4018fe98bb214005e6a5891d12ba91446f9e81";
const KEY: &str = concat!(
    "7fcdce2770f6c45d4183cbee6fdb4b7b580733357be9ef13bacf6e3c7bd15445",
    "c7f144cd1bbd9b7e872cdfedb9eeb9f4b3695d6ea90b24ad8a4623288588e5ad"
);
const REGISTRATION: &str = concat!(
    "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRic2Mrand0IiwiandrIjp7Imt0eSI6IkVDIiwiY3J2IjoiUC0yNTYiLCJ4Ijoi",
    "ZjgzT0ozRDJ4RjFCZzh2dWI5dExlMWdITXpWNzZlOFR1czl1UEh2UlZFVSIsInkiOiJ4X0ZFelJ1OW0zNkhMTl90dWU2",
    "NTlMTnBYVzZwQ3lTdGlrWWpLSVdJNWEwIn19.eyJqdGkiOiJkYzRiZjgwYzc3NDczZDEzMGZhMGRlODZiYTQwMThmZTk",
    "4YmIyMTQwMDVlNmE1ODkxZDEyYmE5MTQ0NmY5ZTgxIiwiYXV0aG9yaXphdGlvbiI6IkJ3Y0hCd2NIQndjSEJ3Y0hCd2N",
    "IQndjSEJ3Y0hCd2NIQndjSEJ3Y0hCd2MifQ.DQMlaXYed5HmnzV2nulI9cRhxaOBDPoj9bK9avu-CiW0qFPrkLjy7UXs",
    "geFOpAqfhAO9ByEfHdeVdZb61i_c_Q"
);
const CHALLENGE: &str = "1800000900.D5MHGffegbfTM1cU9WaluJ5RRREmdSeyZ1XuZWI1QL4";
const PASS: &str = "1800000600.3j0238D3Aq507G2uw9CjGaKt0wE_pkoWH5wxcY2kUYs";
const REFRESH: &str = concat!(
    "eyJhbGciOiJFUzI1NiIsInR5cCI6ImRic2Mrand0In0.eyJqdGkiOiIxODAwMDAwOTAwLkQ1TUhHZmZlZ2JmVE0xY1U5",
    "V2FsdUo1UlJSRW1kU2V5WjFYdVpXSTFRTDQifQ.I0rvQMW4JsLd4cjBfHZ8u8g9IIJxouqB95Zolaf0mXgmXnbW7t0nA",
    "rv5_JobsiDec4ZWMHxEP7y0g33Hxh2g5A"
);

fn secret() -> PassSecret {
    PassSecret::new(&[9; 32])
}

#[test]
fn a_token_of_another_program_is_read() {
    let key: BrowserKey = torngat_pki::unhex(KEY).unwrap();
    let registration = Shown::read(REGISTRATION).unwrap();
    assert!(registration.answers_offer(OFFER_SHA256));
    assert_eq!(registration.new_key(), Some(key));
    assert_eq!(torngat_pki::hex_sha256(OFFER.as_bytes()), OFFER_SHA256);

    assert_eq!(secret().challenge(now()), CHALLENGE);
    assert_eq!(*secret().pass(now()), PASS);
    let refresh = Shown::read(REFRESH).unwrap();
    assert!(refresh.is_signed_by(&key) && refresh.new_key().is_none());
    assert!(secret().is_challenge(refresh.challenge(), now()));
}

#[test]
fn an_offer_is_answered_with_its_own_text_and_hash() {
    let (offer, other) = (Offer::make().unwrap(), Offer::make().unwrap());
    assert_ne!(offer.text(), other.text());
    assert_eq!(base64url::decode(offer.text()).unwrap().len(), 32);
    let browser = Browser::new();
    let answers = |challenge: &str, text: &str| {
        let shown = Shown::read(&browser.registers(challenge, text)).unwrap();
        shown.answers_offer(&offer.sha256())
    };
    assert!(answers(&offer.challenge(), offer.text()));
    assert!(!answers(&other.challenge(), offer.text()));
    assert!(!answers(&offer.challenge(), other.text()));
    assert!(!answers(&offer.challenge(), &offer.sha256()));
    let without = browser.answers(&offer.challenge());
    assert!(
        !Shown::read(&without)
            .unwrap()
            .answers_offer(&offer.sha256())
    );
}

#[test]
fn a_key_is_shown_by_its_own_signature_alone() {
    let (browser, other) = (Browser::new(), Browser::new());
    let token = browser.registers("c", "o");
    let shown = Shown::read(&token).unwrap();
    assert_eq!(shown.new_key(), Some(browser.key()));
    assert!(!shown.is_signed_by(&other.key()));

    // Of one, signed by the other.
    let (header, _) = token.split_once('.').unwrap();
    let header: Value = serde_json::from_slice(&base64url::decode(header).unwrap()).unwrap();
    let forged = other.signs(&header, &json!({"jti": "c"}));
    assert_eq!(Shown::read(&forged).unwrap().new_key(), None);

    // Each part of it is signed.
    let parts: Vec<&str> = token.split('.').collect();
    let claims = base64url::encode(json!({"jti": "d", "authorization": "o"}).to_string());
    let changed = format!("{}.{claims}.{}", parts[0], parts[2]);
    assert_eq!(Shown::read(&changed).unwrap().new_key(), None);

    // Not a point of the curve.
    assert!(!shown.is_signed_by(&[1; 64]));
}

#[test]
fn only_the_one_form_of_a_token_is_read() {
    let browser = Browser::new();
    let good = json!({"alg": "ES256", "typ": "dbsc+jwt"});
    let claims = json!({"jti": "c"});
    assert!(Shown::read(&browser.signs(&good, &claims)).is_some());
    let key = json!({"kty": "EC", "crv": "P-256", "x": "AA", "y": "AA"});
    for header in [
        json!({"alg": "none", "typ": "dbsc+jwt"}),
        json!({"alg": "HS256", "typ": "dbsc+jwt"}),
        json!({"alg": "RS256", "typ": "dbsc+jwt"}),
        json!({"alg": "ES256", "typ": "JWT"}),
        json!({"alg": "ES256"}),
        json!(["ES256", "dbsc+jwt", null]),
        json!({"alg": "ES256", "typ": "dbsc+jwt", "jwk": key}),
        json!({"alg": "ES256", "typ": "dbsc+jwt", "crit": ["exp"], "exp": 1}),
        json!({"alg": "ES256", "typ": "dbsc+jwt", "crit": null}),
        json!({"alg": "ES256", "typ": "dbsc+jwt", "jwk": {"kty": "RSA"}}),
    ] {
        assert!(
            Shown::read(&browser.signs(&header, &claims)).is_none(),
            "{header}"
        );
    }
    for claims in [json!({}), json!({"jti": 1}), json!(["c", null])] {
        assert!(
            Shown::read(&browser.signs(&good, &claims)).is_none(),
            "{claims}"
        );
    }
    let long = json!({"jti": "c".repeat(MAX_TOKEN)});
    assert!(Shown::read(&browser.signs(&good, &long)).is_none());
    for text in ["", ".", "..", "a.b.c", "e30.e30.", "e30.e30"] {
        assert!(Shown::read(text).is_none(), "{text}");
    }
}

#[test]
fn a_pass_and_a_challenge_are_each_of_one_kind_one_session_and_one_time() {
    let (its, other) = (secret(), PassSecret::new(&[8; 32]));
    let (pass, challenge) = (its.pass(now()), its.challenge(now()));
    let after = |lasts: Duration| now() + lasts;
    let second = Duration::seconds(1);

    assert!(its.is_pass(&pass, now()));
    assert!(its.is_pass(&pass, after(PASS_LIFETIME - second)));
    assert!(!its.is_pass(&pass, after(PASS_LIFETIME)));
    assert!(its.is_challenge(&challenge, after(CHALLENGE_LIFETIME - second)));
    assert!(!its.is_challenge(&challenge, after(CHALLENGE_LIFETIME)));

    assert!(!its.is_challenge(&pass, now()) && !its.is_pass(&challenge, now()));
    assert!(!other.is_pass(&pass, now()) && !other.is_challenge(&challenge, now()));

    let (until, tag) = pass.split_once('.').unwrap();
    let later = format!("{}.{tag}", until.parse::<i64>().unwrap() + 1);
    let bad = ["", ".", until, tag, &later, &format!("{until}.")];
    assert!(bad.iter().all(|text| !its.is_pass(text, now())));
}

/// A clock that was far ahead made it: it would be good for as long.
#[test]
fn a_pass_claiming_more_than_15_minutes_is_refused() {
    let its = secret();
    let made = |ahead: Duration| its.pass(now() + ahead);
    let most = CHALLENGE_LIFETIME - PASS_LIFETIME;
    assert!(its.is_pass(&made(most), now()));
    assert!(!its.is_pass(&made(most + Duration::seconds(1)), now()));
    assert!(!its.is_pass(&made(Duration::days(300)), now()));
}

#[test]
fn a_binding_shows_nothing_of_itself() {
    let offer = Offer::make().unwrap();
    let token = Browser::new().registers(&offer.challenge(), offer.text());
    let shown = Shown::read(&token).unwrap();
    let all = format!("{offer:?} {shown:?} {:?}", secret());
    assert_eq!(all, "Offer { .. } Shown { .. } PassSecret { .. }");
}

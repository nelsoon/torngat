//! Each rule by the refusal it makes, at its limits.

#![allow(clippy::unwrap_used)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use serde_json::{Value, json};
use time::Duration;
use torngat_api::identity::Groups;
use torngat_oidc::{
    Algorithm, KeySet, KeySetError, KeySource, MAX_HEADER_BYTES, MAX_KEY_SET_BYTES,
    MAX_TOKEN_BYTES, Provider, Refusal, SubjectClaim, Unverified,
};
use uuid::Uuid;

/// A provider with one P-256 key, `k1`.
struct Double {
    signer: Signer,
    keys: KeySet,
    record: Provider,
}

impl Double {
    fn new() -> Self {
        let signer = Signer::ec();
        let keys = key_set(&[signer.jwk("k1")]);
        Self {
            signer,
            keys,
            record: provider(),
        }
    }

    fn judge(&self, token: &str) -> Result<torngat_oidc::Identity, Refusal> {
        judge(token, &self.record, &self.keys, at(NOW))
    }

    /// What the good token gives with these claims changed.
    #[track_caller]
    fn refuses(&self, changes: Value, refusal: Refusal) {
        let given = self.judge(&self.signer.with(changes.clone()));
        assert_eq!(
            given.map(|user| user.subject().to_owned()),
            Err(refusal),
            "{changes}"
        );
    }

    #[track_caller]
    fn takes(&self, changes: Value) -> torngat_oidc::Identity {
        self.judge(&self.signer.with(changes.clone()))
            .map_err(|refusal| format!("{changes}: {refusal:?}"))
            .unwrap()
    }

    /// What the good token gives with these header members changed, before any key is looked at.
    #[track_caller]
    fn refuses_header(&self, changes: Value, refusal: Refusal) {
        let token = self.signer.with_header(changes.clone());
        let given = Unverified::parse(token.as_bytes()).map(drop);
        assert_eq!(given, Err(refusal), "{changes}");
    }
}

fn stated<const N: usize>(groups: [&str; N]) -> Groups {
    Groups::Stated(groups.map(str::to_owned).into())
}

#[test]
fn a_token_passes_only_with_every_check() {
    for signer in [Signer::ec(), Signer::rsa()] {
        let keys = key_set(&[signer.jwk("k1")]);
        let user = judge(signer.with(json!({})), &provider(), &keys, at(NOW)).unwrap();
        assert_eq!(user.subject(), "alice-1");
        assert_eq!(*user.groups(), stated(["dev", "ops"]));
        assert_eq!(user.until(), at(NOW + 600));
    }
    let d = Double::new();
    d.refuses(json!({"iss": format!("{ISSUER}/")}), Refusal::Issuer);
    d.refuses(json!({"aud": "wiki"}), Refusal::Audience);
    d.refuses(json!({"azp": "wiki"}), Refusal::AuthorizedParty);
    d.refuses(json!({"exp": NOW - 90}), Refusal::TokenExpired);
    d.refuses(json!({"iat": NOW + 90}), Refusal::TokenFromTheFuture);
    d.refuses(json!({"iat": NOW - 3601}), Refusal::TokenTooOld);
    d.refuses(json!({"sub": null}), Refusal::NoSubject);
    // Another key under the same key id, and a key id not held.
    let other = Signer::ec();
    let forged = other.with(json!({}));
    assert_eq!(d.judge(&forged).unwrap_err(), Refusal::Signature);
    let unknown = d.signer.with_header(json!({"kid": "k2"}));
    assert_eq!(d.judge(&unknown).unwrap_err(), Refusal::UnknownKey);
    // The record: disabled, or not accepting the algorithm.
    let good = d.signer.with(json!({}));
    let refused = |record: Provider| judge(&good, &record, &d.keys, at(NOW)).unwrap_err();
    let disabled = Provider {
        disabled: true,
        ..provider()
    };
    assert_eq!(refused(disabled), Refusal::ProviderDisabled);
    let rsa_only = Provider {
        algorithms: vec![Algorithm::Rs256],
        ..provider()
    };
    assert_eq!(refused(rsa_only), Refusal::AlgorithmNotAccepted);
}

/// The same key under the same key id: only where the set came from differs.
#[test]
fn keys_of_another_provider_or_generation_verify_nothing() {
    let d = Double::new();
    let token = d.signer.with(json!({}));
    let document = json!({"keys": [d.signer.jwk("k1")]}).to_string();
    let given = |held: KeySource, record: KeySource| {
        let keys = KeySet::parse(held, document.as_bytes()).unwrap();
        let record = Provider {
            key_source: record,
            ..provider()
        };
        judge(&token, &record, &keys, at(NOW)).map(|user| user.provider())
    };
    let other = Uuid::from_u128(2);
    let refused = Err(Refusal::KeysOfAnotherSource);
    assert_eq!(given(SOURCE, SOURCE), Ok(PROVIDER));
    assert_eq!(given(KeySource::new(other, 1), SOURCE), refused);
    // Keys held from before the generation was raised, and a record read before it.
    assert_eq!(given(SOURCE, KeySource::new(PROVIDER, 2)), refused);
    assert_eq!(given(KeySource::new(PROVIDER, 2), SOURCE), refused);
}

#[test]
fn the_issuer_is_compared_byte_for_byte() {
    let d = Double::new();
    for iss in [
        json!("https://login.example.com/Acme"),
        json!("http://login.example.com/acme"),
        json!("login.example.com/acme"),
        json!([ISSUER]),
        json!(""),
        json!(null),
    ] {
        d.refuses(json!({ "iss": iss }), Refusal::Issuer);
    }
}

#[test]
fn the_audience_and_the_authorized_party_are_ours() {
    let d = Double::new();
    d.takes(json!({"aud": ["torngat"]}));
    d.takes(json!({"aud": "torngat", "azp": "torngat-web"}));
    d.takes(json!({"aud": ["wiki", "torngat"], "azp": "torngat"}));
    let list = |n: usize| -> Vec<String> {
        let others = (1..n).map(|n| format!("other-{n}"));
        others.chain(["torngat".to_owned()]).collect()
    };
    d.takes(json!({"aud": list(8), "azp": "torngat"}));
    d.refuses(json!({"aud": list(9), "azp": "torngat"}), Refusal::Audience);
    for aud in [
        json!(null),
        json!([]),
        json!(["wiki"]),
        json!("Torngat"),
        json!("torngat wiki"),
        json!(["torngat", 1]),
        json!([["torngat"]]),
        json!({"torngat": 1}),
    ] {
        d.refuses(json!({"aud": aud, "azp": "torngat"}), Refusal::Audience);
    }
    // Several audiences and nobody named, another client's token, a party that is no name.
    d.refuses(
        json!({"aud": ["torngat", "torngat-web"]}),
        Refusal::AuthorizedParty,
    );
    d.refuses(json!({"azp": "wiki"}), Refusal::AuthorizedParty);
    d.refuses(json!({"azp": ["torngat"]}), Refusal::AuthorizedParty);
    let nobody = Provider {
        audiences: Vec::new(),
        ..provider()
    };
    let token = d.signer.with(json!({}));
    let given = judge(token, &nobody, &d.keys, at(NOW));
    assert_eq!(given.unwrap_err(), Refusal::Audience);
}

#[test]
fn alg_none_and_symmetric_algorithms_are_refused() {
    let d = Double::new();
    for alg in [
        "none", "None", "NONE", "", "HS256", "HS384", "HS512", "es256", "ES256 ", "ES384", "ES512",
        "ES256K", "RS384", "RS512", "PS256", "EdDSA", "dir",
    ] {
        assert_eq!(Algorithm::from_name(alg), None, "{alg}");
        d.refuses_header(json!({ "alg": alg }), Refusal::Algorithm);
    }
    d.refuses_header(json!({"alg": null}), Refusal::Algorithm);
    d.refuses_header(json!({"alg": ["ES256"]}), Refusal::Algorithm);
    for algorithm in Algorithm::ALL {
        let name = algorithm.name();
        assert_eq!(Algorithm::from_name(name), Some(algorithm));
        assert!(name != "none" && !name.starts_with("HS"), "{name}");
    }
    // A symmetric key in a set is no key.
    let oct = json!({"kty": "oct", "kid": "k1", "k": b64([7; 32])});
    assert!(key_set(&[oct]).is_empty());
}

#[test]
fn a_key_is_never_used_for_another_algorithm() {
    let (ec, rsa) = (Signer::ec(), Signer::rsa());
    let keys = key_set(&[ec.jwk("ec"), rsa.jwk("rsa")]);
    let given = |token: String| {
        judge(token, &provider(), &keys, at(NOW)).map(|user| user.subject().to_owned())
    };
    let named = |signer: &Signer, alg: &str, kid: &str| {
        given(signer.with_header(json!({"alg": alg, "kid": kid})))
    };
    assert!(named(&ec, "ES256", "ec").is_ok() && named(&rsa, "RS256", "rsa").is_ok());
    assert_eq!(named(&ec, "RS256", "ec"), Err(Refusal::KeyAlgorithm));
    assert_eq!(named(&ec, "ES256", "rsa"), Err(Refusal::KeyAlgorithm));
    assert_eq!(named(&rsa, "ES256", "rsa"), Err(Refusal::KeyAlgorithm));
    assert_eq!(named(&rsa, "RS256", "ec"), Err(Refusal::KeyAlgorithm));
    // A key that says another algorithm than its type's is not used at all.
    for alg in [
        json!("RS512"),
        json!("PS256"),
        json!("RS256"),
        json!("HS256"),
        json!(1),
    ] {
        let mut jwk = ec.jwk("ec");
        jwk["alg"] = alg;
        assert!(key_set(&[jwk]).is_empty());
    }
}

#[test]
fn a_malformed_token_is_refused_before_any_signature_check() {
    // `Unverified::parse` is given no key: what it refuses, no signature check has seen.
    let refusal = |token: &str| Unverified::parse(token.as_bytes()).unwrap_err();
    let d = Double::new();
    let good = d.signer.with(json!({}));
    let parts: Vec<&str> = good.split('.').collect();
    let (h, c, s) = (parts[0], parts[1], parts[2]);
    for token in [
        String::new(),
        ".".into(),
        "..".into(),
        format!("{h}.{c}"),
        format!("{h}.{c}."),
        format!(".{c}.{s}"),
        format!("{h}..{s}"),
        format!("{good}."),
        format!("{good}.{s}"),
        format!("{h}.{c}.{s}=="),
        format!("{h}.{c}.{s}\n"),
        format!(" {good}"),
        format!("Bearer {good}"),
        format!("{h}.{c}.+{}", &s[1..]),
        format!("{h}.{c}./{}", &s[1..]),
        // One byte is two digits, the last with four bits that must be zero.
        format!("{h}.{c}.AB"),
        format!("{h}.{c}.A"),
    ] {
        assert_eq!(refusal(&token), Refusal::NotAToken, "{token}");
    }
    let header = d.signer.header().to_string();
    let claims = claims().to_string();
    let token = |header: &str, claims: &str| refusal(&d.signer.token(header, claims));
    for bad in [
        "[]",
        "1",
        "null",
        "\"x\"",
        "{",
        "{} {}",
        "{}x",
        "\u{feff}{}",
        "{\"a\":\"\\ud800\"}",
    ] {
        assert_eq!(token(bad, &claims), Refusal::NotJson, "{bad}");
        assert_eq!(token(&header, bad), Refusal::NotJson, "{bad}");
    }
    let latin1 = format!("{h}.{}.{s}", b64(b"{\"sub\":\"\xe9\"}"));
    assert_eq!(refusal(&latin1), Refusal::NotJson);
    // A name twice: also spelled with an escape, also below the top, also with the same value.
    for bad in [
        r#"{"sub":"a","sub":"b"}"#,
        r#"{"sub":"a","x":1,"\u0073ub":"a"}"#,
        r#"{"x":[{"y":{"z":1,"z":1}}]}"#,
    ] {
        assert_eq!(token(&header, bad), Refusal::NameTwice, "{bad}");
        assert_eq!(token(bad, &claims), Refusal::NameTwice, "{bad}");
    }
    d.refuses_header(
        json!({"crit": ["b64"], "b64": false}),
        Refusal::CriticalHeader,
    );
    d.refuses_header(json!({"crit": []}), Refusal::CriticalHeader);
    for kid in [
        json!(null),
        json!(""),
        json!(1),
        json!(["k1"]),
        json!("k".repeat(256)),
    ] {
        d.refuses_header(json!({ "kid": kid }), Refusal::NoKeyId);
    }
    // The two sizes, at the limit and one over.
    let long = |n: usize| {
        let claims = format!("{{\"x\":\"{}\"}}", "x".repeat(n));
        format!("{h}.{}.{s}", b64(claims))
    };
    let filler = (1..MAX_TOKEN_BYTES).find(|n| long(*n).len() >= MAX_TOKEN_BYTES - 1);
    let fits = long(filler.unwrap());
    assert!((MAX_TOKEN_BYTES - 1..=MAX_TOKEN_BYTES).contains(&fits.len()));
    assert!(Unverified::parse(fits.as_bytes()).is_ok());
    assert_eq!(refusal(&"A".repeat(MAX_TOKEN_BYTES + 1)), Refusal::TooLong);
    assert_eq!(refusal(&"A".repeat(MAX_TOKEN_BYTES)), Refusal::NotAToken);
    let header_of = |n: usize| format!("{}.{c}.{s}", "A".repeat(n));
    assert_eq!(refusal(&header_of(MAX_HEADER_BYTES)), Refusal::NotJson);
    assert_eq!(refusal(&header_of(MAX_HEADER_BYTES + 1)), Refusal::TooLong);
}

#[test]
fn an_access_token_and_a_logout_token_are_refused() {
    let d = Double::new();
    for typ in [
        json!("at+jwt"),
        json!("application/at+jwt"),
        json!("logout+jwt"),
        json!("jwt"),
        json!(1),
    ] {
        d.refuses_header(json!({ "typ": typ }), Refusal::TokenType);
    }
    // Keycloak's kinds, which its header does not tell.
    for typ in ["Bearer", "Refresh", "Offline", "Logout"] {
        d.refuses(json!({ "typ": typ }), Refusal::TokenType);
    }
    d.takes(json!({"typ": "ID"}));
    let logout = json!({"http://schemas.openid.net/event/backchannel-logout": {}});
    d.refuses(json!({ "events": logout }), Refusal::LogoutToken);
    d.refuses(json!({"events": false}), Refusal::LogoutToken);
    let untyped = d.signer.with_header(json!({"typ": null}));
    assert!(d.judge(&untyped).is_ok());
}

#[test]
fn a_key_offered_by_the_token_is_not_looked_at() {
    let d = Double::new();
    let thief = Signer::ec();
    let token = |kid: &str| {
        thief.with_header(json!({
            "kid": kid, "jwk": thief.jwk(kid), "jku": "https://thief.example.com/keys",
            "x5u": "https://thief.example.com/cert", "x5c": ["AAAA"],
        }))
    };
    assert_eq!(d.judge(&token("k1")).unwrap_err(), Refusal::Signature);
    assert_eq!(d.judge(&token("mine")).unwrap_err(), Refusal::UnknownKey);
}

#[test]
fn a_weak_or_unnamed_key_is_skipped() {
    let (ec, rsa) = (Signer::ec().jwk("k"), Signer::rsa().jwk("k"));
    let used = |base: &Value, changes: Value| {
        let mut jwk = base.clone();
        for (name, value) in changes.as_object().unwrap() {
            jwk[name] = value.clone();
        }
        let set = key_set(&[jwk]);
        (set.len(), set.unnamed())
    };
    for base in [&ec, &rsa] {
        assert_eq!(
            used(base, json!({"use": "sig", "key_ops": ["verify"]})),
            (1, 0)
        );
        for kid in [json!(null), json!(""), json!(7), json!("k".repeat(256))] {
            assert_eq!(used(base, json!({ "kid": kid })), (0, 1));
        }
        for unfit in [
            json!({"use": "enc"}),
            json!({"use": null}),
            json!({"key_ops": ["encrypt"]}),
            json!({"key_ops": "verify"}),
            json!({"d": "AQAB"}),
            json!({"priv": "AQAB"}),
            json!({"kty": "AKP"}),
            json!({"kty": "OKP"}),
            json!({"kty": null}),
        ] {
            assert_eq!(used(base, unfit.clone()), (0, 0), "{unfit}");
        }
    }
    // RSA: the modulus's size, odd numbers, exponents, encodings.
    let modulus = |bits: usize| {
        let mut n = vec![0xff; bits.div_ceil(8)];
        n[0] = 0xff >> (8 * n.len() - bits);
        json!({ "n": b64(n) })
    };
    assert_eq!(used(&rsa, modulus(2048)), (1, 0));
    assert_eq!(used(&rsa, modulus(8192)), (1, 0));
    for bits in [8, 1024, 2047, 8193, 16384] {
        assert_eq!(used(&rsa, modulus(bits)), (0, 0), "{bits}");
    }
    assert_eq!(used(&rsa, json!({"e": b64([3])})), (1, 0));
    assert_eq!(
        used(&rsa, json!({"e": b64([1, 0xff, 0xff, 0xff, 0xff])})),
        (1, 0)
    );
    let mut even = vec![0xff; 256];
    even[255] = 0xfe;
    let mut zero_first = vec![0xff; 257];
    zero_first[0] = 0;
    for unfit in [
        json!({"e": b64([1])}),
        json!({"e": b64([2])}),
        json!({"e": b64([1, 0, 0])}),
        json!({"e": b64([0])}),
        json!({"e": ""}),
        json!({"e": b64([0, 1, 0, 1])}),
        json!({"e": b64([2, 0, 0, 0, 1])}),
        json!({"e": b64([0xff; 256])}),
        // 65537 in the eight bytes that a 64-bit number holds of it.
        json!({"e": b64([1, 0, 0, 0, 0, 0, 1, 0, 1])}),
        json!({"e": "AQAB="}),
        json!({"e": 65537}),
        json!({"n": ""}),
        json!({ "n": b64(even) }),
        json!({ "n": b64(zero_first) }),
        json!({"n": null}),
    ] {
        assert_eq!(used(&rsa, unfit.clone()), (0, 0), "{unfit}");
    }
    // One valid point, cut at the wrong place.
    let bytes = |name: &str| {
        let text = ec[name].as_str().unwrap();
        URL_SAFE_NO_PAD.decode(text).unwrap()
    };
    let point = [bytes("x"), bytes("y")].concat();
    let cut = |at: usize| json!({"x": b64(&point[..at]), "y": b64(&point[at..])});
    assert_eq!(used(&ec, cut(32)), (1, 0));
    assert_eq!(used(&ec, cut(31)), (0, 0));
    assert_eq!(used(&ec, cut(33)), (0, 0));
    // P-256: the curve, both coordinates whole, a point that is on it.
    for unfit in [
        json!({"crv": "P-384"}),
        json!({"crv": "secp256k1"}),
        json!({"crv": null}),
        json!({"x": b64([1; 31])}),
        json!({"x": b64([1; 33])}),
        json!({"x": b64([1; 32])}),
        json!({"y": ec["x"]}),
        json!({"x": b64([0; 32]), "y": b64([0; 32])}),
        json!({"y": null}),
    ] {
        assert_eq!(used(&ec, unfit.clone()), (0, 0), "{unfit}");
    }
}

#[test]
fn a_key_set_is_refused_whole_when_it_is_ambiguous_or_too_large() {
    let refusal = |document: &str| KeySet::parse(SOURCE, document.as_bytes()).map(|set| set.len());
    let set = |keys: &[Value]| refusal(&json!({ "keys": keys }).to_string());
    let (a, b, rsa) = (Signer::ec(), Signer::ec(), Signer::rsa());
    assert_eq!(set(&[a.jwk("1"), b.jwk("2")]), Ok(2));
    assert_eq!(set(&[a.jwk("1"), b.jwk("1")]), Err(KeySetError::KeyIdTwice));
    assert_eq!(
        set(&[a.jwk("1"), rsa.jwk("1")]),
        Err(KeySetError::KeyIdTwice)
    );
    let oct = |byte| json!({"kty": "oct", "kid": "1", "k": b64([byte; 32])});
    assert_eq!(set(&[oct(1), oct(2)]), Err(KeySetError::KeyIdTwice));
    // The same key listed twice is one key; one listed for another use too stays usable.
    let mut encrypts = a.jwk("1");
    encrypts["use"] = "enc".into();
    assert_eq!(set(&[a.jwk("1"), a.jwk("1")]), Ok(1));
    assert_eq!(set(&[encrypts, a.jwk("1")]), Ok(1));
    // With its private half in one entry, no entry of it is used, whatever its key id.
    let mut private = a.jwk("1");
    private["d"] = "AQAB".into();
    assert_eq!(set(&[private.clone(), a.jwk("1")]), Ok(0));
    assert_eq!(set(&[a.jwk("2"), b.jwk("3"), private]), Ok(1));
    // A key that is not used is still a different key; so are two of the type to come (RFC 9964).
    let akp =
        |byte| json!({"kty": "AKP", "kid": "1", "alg": "ML-DSA-44", "pub": b64([byte; 1312])});
    assert_eq!(set(&[a.jwk("1"), akp(1)]), Err(KeySetError::KeyIdTwice));
    assert_eq!(set(&[akp(1), akp(2)]), Err(KeySetError::KeyIdTwice));
    assert!(set(&[akp(1), akp(1)]).is_ok());
    let many = |n: usize| (0..n).map(|n| a.jwk(&n.to_string())).collect::<Vec<_>>();
    assert_eq!(set(&many(32)), Ok(32));
    assert_eq!(set(&many(33)), Err(KeySetError::TooManyKeys));
    for bad in [
        "",
        "[]",
        "{}",
        "{\"keys\":{}}",
        "{\"keys\":[1]}",
        "{\"keys\":[]} x",
        "<html>",
    ] {
        assert_eq!(refusal(bad), Err(KeySetError::Malformed), "{bad}");
    }
    assert_eq!(
        refusal("{\"keys\":[],\"keys\":[]}"),
        Err(KeySetError::NameTwice)
    );
    assert_eq!(
        refusal("{\"keys\":[{\"kid\":\"1\",\"kid\":\"2\"}]}"),
        Err(KeySetError::NameTwice)
    );
    let empty = "{\"keys\":[]}";
    let padded = |n: usize| format!("{empty}{}", " ".repeat(n - empty.len()));
    assert_eq!(refusal(&padded(MAX_KEY_SET_BYTES)), Ok(0));
    assert_eq!(
        refusal(&padded(MAX_KEY_SET_BYTES + 1)),
        Err(KeySetError::TooLarge)
    );
}

#[test]
fn the_times_hold_to_the_second() {
    let mut d = Double::new();
    // One minute for the clocks, on `exp`, `iat` and `nbf`.
    d.takes(json!({"exp": NOW - 30}));
    d.takes(json!({"exp": NOW - 59}));
    d.refuses(json!({"exp": NOW - 60}), Refusal::TokenExpired);
    d.takes(json!({"iat": NOW + 60}));
    d.refuses(json!({"iat": NOW + 61}), Refusal::TokenFromTheFuture);
    d.takes(json!({"nbf": NOW + 60}));
    d.refuses(json!({"nbf": NOW + 61}), Refusal::TokenFromTheFuture);
    // None on the greatest age, which also bounds `until`.
    let hours = json!({"iat": NOW - 3600, "exp": NOW + 40_000});
    assert_eq!(d.takes(hours).until(), at(NOW));
    let old = json!({"iat": NOW - 3601, "exp": NOW + 40_000});
    d.refuses(old, Refusal::TokenTooOld);
    assert_eq!(d.takes(json!({"iat": NOW - 3000})).until(), at(NOW + 600));
    // None on the end of all sessions, to the fraction of a second.
    d.record.tokens_not_before = Some(at(NOW - 60));
    d.takes(json!({}));
    d.record.tokens_not_before = Some(at(NOW - 60) + Duration::nanoseconds(1));
    d.refuses(json!({}), Refusal::SignedOut);
    // Times that are none, and the ends of what a number holds.
    d.record.tokens_not_before = None;
    for name in ["exp", "iat", "nbf"] {
        for bad in [
            json!(NOW.to_string()),
            json!(1.8e9),
            json!([NOW]),
            json!(true),
            json!(false),
            json!(i64::MAX),
            json!(i64::MIN),
            json!(u64::MAX),
        ] {
            d.refuses(json!({ name: bad }), Refusal::BadTimes);
        }
    }
    d.refuses(json!({"exp": null}), Refusal::BadTimes);
    d.refuses(json!({"iat": null}), Refusal::BadTimes);
    let nulled = d.signer.token(
        &d.signer.header().to_string(),
        &claims().to_string().replacen('{', "{\"nbf\":null,", 1),
    );
    assert_eq!(d.judge(&nulled).unwrap_err(), Refusal::BadTimes);
    d.takes(json!({"exp": 253_402_300_799_i64}));
    d.refuses(json!({"exp": 253_402_300_800_i64}), Refusal::BadTimes);
    d.refuses(json!({"exp": -1}), Refusal::TokenExpired);
    d.refuses(json!({"iat": -1}), Refusal::TokenTooOld);
    // A record or a clock at the ends of what a time holds.
    d.record.max_token_age = Duration::MAX;
    assert_eq!(d.takes(json!({})).until(), at(NOW + 600));
    d.record.max_token_age = Duration::MIN;
    d.refuses(json!({}), Refusal::TokenTooOld);
    let token = d.signer.with(json!({}));
    let last = judge(&token, &provider(), &d.keys, at(253_402_300_799));
    assert_eq!(last.unwrap_err(), Refusal::TokenExpired);
    let first = judge(&token, &provider(), &d.keys, at(-377_705_116_800));
    assert_eq!(first.unwrap_err(), Refusal::TokenFromTheFuture);
}

#[test]
fn a_person_is_the_records_subject_claim_and_nothing_else() {
    let mut d = Double::new();
    for sub in [
        json!(null),
        json!(""),
        json!(7),
        json!(["alice-1"]),
        json!("a".repeat(256)),
        json!("alice\n"),
        json!("alice\u{202e}"),
        json!("ali\u{200b}ce"),
    ] {
        d.refuses(
            json!({"sub": sub, "email": "alice@example.com"}),
            Refusal::NoSubject,
        );
    }
    let longest = "a".repeat(255);
    assert_eq!(d.takes(json!({ "sub": longest })).subject(), longest);
    d.record.subject_claim = SubjectClaim::Oid;
    assert_eq!(d.takes(json!({"sub": null})).subject(), "alice-oid");
    // Never the other claim in its place.
    d.refuses(json!({"oid": null}), Refusal::NoSubject);
    assert_eq!(SubjectClaim::default(), SubjectClaim::Sub);
    // Failures are counted by the subject, whatever the times; without one, all together.
    let counted = |token: String| {
        let token = Unverified::parse(token.as_bytes()).unwrap();
        let signed = token.verify(&d.record, &d.keys).unwrap();
        signed.subject_to_count()
    };
    let alice = counted(d.signer.with(json!({})));
    assert_eq!(counted(d.signer.with(json!({"exp": 1}))), alice);
    assert_ne!(counted(d.signer.with(json!({"oid": "bob-oid"}))), alice);
    let nobody = counted(d.signer.with(json!({"oid": null})));
    assert_ne!(nobody, alice);
    assert_eq!(counted(d.signer.with(json!({"oid": 7}))), nobody);
    assert_eq!(
        format!("{alice:?}{nobody:?}"),
        "SubjectKey(..)SubjectKey(..)"
    );
}

#[test]
fn a_nonce_is_that_of_the_sign_in_or_not_there() {
    let d = Double::new();
    for (claim, ours) in [
        (json!("n-1"), true),
        (json!("n-2"), false),
        (json!(null), false),
        (json!(["n-1"]), false),
    ] {
        let token = d.signer.with(json!({ "nonce": claim }));
        let token = Unverified::parse(token.as_bytes()).unwrap();
        let signed = token.verify(&d.record, &d.keys).unwrap();
        assert_eq!(signed.has_nonce("n-1"), ours, "{claim}");
    }
    for (claim, of_ours) in [
        (json!("web.1"), true),
        (json!("web."), true),
        (json!("web"), false),
        (json!("Web.1"), false),
        (json!(" web.1"), false),
        (json!("1web."), false),
        (json!(null), false),
        (json!(["web.1"]), false),
    ] {
        let token = d.signer.with(json!({ "nonce": claim }));
        let token = Unverified::parse(token.as_bytes()).unwrap();
        let signed = token.verify(&d.record, &d.keys).unwrap();
        assert_eq!(signed.has_nonce_of("web."), of_ours, "{claim}");
    }
}

/// Of several audiences the one that asked is `azp`: that another is among them says nothing.
#[test]
fn a_token_is_for_the_client_that_asked() {
    let mut d = Double::new();
    d.record.audiences = vec!["cli".into(), "web".into()];
    for (claims, web, cli) in [
        (json!({"aud": "web"}), true, false),
        (json!({"aud": ["web"]}), true, false),
        (json!({"aud": "cli"}), false, true),
        (json!({"aud": "web", "azp": "cli"}), false, true),
        (json!({"aud": ["web", "cli"], "azp": "cli"}), false, true),
        (json!({"aud": ["web", "cli"], "azp": "web"}), true, false),
        (json!({"aud": ["web", "api"], "azp": "web"}), true, false),
    ] {
        let token = d.signer.with(claims.clone());
        let token = Unverified::parse(token.as_bytes()).unwrap();
        let signed = token.verify(&d.record, &d.keys).unwrap();
        assert_eq!(
            (signed.is_for("web"), signed.is_for("cli")),
            (web, cli),
            "{claims}"
        );
        assert!(!signed.is_for("api") && !signed.is_for(""), "{claims}");
    }
}

#[test]
fn the_shown_name_is_the_first_that_can_be_shown() {
    let d = Double::new();
    for (claims, shown) in [
        (
            json!({"name": "Ada", "email": "ada@acme.test", "preferred_username": "ada"}),
            Some("ada"),
        ),
        (
            json!({"name": "Ada", "email": 7, "preferred_username": "a\nb"}),
            Some("Ada"),
        ),
        (json!({"email": null, "name": "\u{202e}adA"}), None),
        (json!({"email": null, "name": "a".repeat(5000)}), None),
        (json!({"email": null}), None),
    ] {
        let token = d.signer.with(claims);
        let token = Unverified::parse(token.as_bytes()).unwrap();
        let signed = token.verify(&d.record, &d.keys).unwrap();
        assert_eq!(signed.shown_name(), shown);
    }
}

#[test]
fn a_renewed_token_names_the_same_person() {
    let d = Double::new();
    let same = |claims: Value| {
        let token = d.signer.with(claims);
        Unverified::parse(token.as_bytes())
            .unwrap()
            .is_of("alice-1")
    };
    assert!(same(json!({"exp": 1, "oid": "bob-oid"})));
    for sub in [json!("bob"), json!(null), json!(["alice-1"])] {
        assert!(!same(json!({ "sub": sub })), "{sub}");
    }
}

#[test]
fn groups_are_a_bounded_list_of_names() {
    let mut d = Double::new();
    let groups = |n: usize| (0..n).map(|n| n.to_string()).collect::<Vec<_>>();
    let most = Groups::Stated(groups(256));
    assert_eq!(*d.takes(json!({"groups": groups(256)})).groups(), most);
    d.refuses(json!({"groups": groups(257)}), Refusal::TooManyGroups);
    d.takes(json!({"groups": ["g".repeat(255)]}));
    for bad in [
        json!("dev"),
        json!({"dev": true}),
        json!(1),
        json!(false),
        json!(["dev", 1]),
        json!(["dev", null]),
        json!([["dev"]]),
        json!([""]),
        json!(["g".repeat(256)]),
        json!(["dev", "o\u{200b}ps"]),
        json!(["dev\n"]),
    ] {
        d.refuses(json!({ "groups": bad }), Refusal::BadGroups);
    }
    // The record names the claim.
    d.record.groups_claim = Some("roles".into());
    let roles = d.takes(json!({"roles": ["admin"]}));
    assert_eq!(*roles.groups(), stated(["admin"]));
}

/// N8: a token that says nothing of its person's groups, or whose groups nobody asked for, does not
/// say that they have none.
#[test]
fn a_token_without_the_claim_states_no_groups() {
    let mut d = Double::new();
    // The claim is an empty list: none, and it says so.
    assert_eq!(*d.takes(json!({"groups": []})).groups(), stated([]));
    // It is absent.
    assert_eq!(
        *d.takes(json!({"groups": null})).groups(),
        Groups::NotStated
    );
    d.record.groups_claim = Some("roles".into());
    assert_eq!(*d.takes(json!({})).groups(), Groups::NotStated);
    // The record names no claim.
    d.record.groups_claim = None;
    let many: Vec<_> = (0..300).map(|n| n.to_string()).collect();
    assert_eq!(
        *d.takes(json!({"groups": many})).groups(),
        Groups::NotStated
    );
}

#[test]
fn a_token_whose_groups_are_elsewhere_is_refused() {
    let mut d = Double::new();
    let elsewhere = [
        json!({"_claim_names": {"groups": "src1"}, "_claim_sources": {"src1": {"endpoint": "https://graph.example.com/x"}}}),
        json!({"_claim_names": ["groups"]}),
        json!({"_claim_names": "groups"}),
        json!({"hasgroups": true}),
        json!({"hasgroups": "true"}),
    ];
    for marker in &elsewhere {
        // With the claim itself present too, and without it.
        d.refuses(marker.clone(), Refusal::GroupsNotInToken);
        let mut alone = marker.clone();
        alone["groups"] = Value::Null;
        d.refuses(alone, Refusal::GroupsNotInToken);
    }
    d.takes(json!({"_claim_names": {"address": "src1"}, "hasgroups": false}));
    // Under another name, that name counts, with the claim itself present or not.
    d.record.groups_claim = Some("roles".into());
    d.refuses(
        json!({"_claim_names": {"roles": "src1"}}),
        Refusal::GroupsNotInToken,
    );
    d.refuses(
        json!({"roles": ["admin"], "_claim_names": {"roles": "src1"}}),
        Refusal::GroupsNotInToken,
    );
    // The marks on `groups` count only when the record's own claim is absent.
    for marker in [&elsewhere[0], &elsewhere[3]] {
        d.refuses(marker.clone(), Refusal::GroupsNotInToken);
        let mut with_roles = marker.clone();
        with_roles["roles"] = json!(["admin"]);
        assert_eq!(*d.takes(with_roles).groups(), stated(["admin"]));
    }
    // A record that reads no groups loses nothing by them.
    d.record.groups_claim = None;
    d.takes(elsewhere[0].clone());
}

#[test]
fn a_token_never_reaches_the_log_or_an_error() {
    let d = Double::new();
    let token = d.signer.with(json!({}));
    let unverified = Unverified::parse(token.as_bytes()).unwrap();
    let signed = unverified.verify(&d.record, &d.keys).unwrap();
    let user = signed.check(at(NOW)).unwrap();
    assert_eq!(format!("{unverified:?}"), "Unverified(..)");
    assert_eq!(format!("{signed:?}"), "Signed(..)");
    assert_eq!(format!("{user:?}"), "Identity(..)");
    assert_eq!(
        format!("{:#?}", (&unverified, &signed, &user))
            .matches("(..)")
            .count(),
        3
    );
    assert_eq!(format!("{:?}", d.keys), "KeySet { usable: 1, unnamed: 0 }");
    // A refusal is one of a closed list and has no field to carry anything in: one byte.
    assert_eq!(std::mem::size_of::<Refusal>(), 1);
    assert_eq!(std::mem::size_of::<KeySetError>(), 1);
}

#[test]
fn only_a_refusal_after_the_signature_has_a_public_reason() {
    let public = [
        (Refusal::TokenExpired, "TOKEN_EXPIRED"),
        (Refusal::TokenFromTheFuture, "TOKEN_FROM_THE_FUTURE"),
        (Refusal::TokenTooOld, "TOKEN_TOO_OLD"),
        (Refusal::SignedOut, "SIGNED_OUT"),
        (Refusal::NoSubject, "NO_SUBJECT"),
        (Refusal::BadGroups, "BAD_GROUPS"),
        (Refusal::TooManyGroups, "TOO_MANY_GROUPS"),
        (Refusal::GroupsNotInToken, "GROUPS_NOT_IN_TOKEN"),
    ];
    for (refusal, reason) in public {
        assert_eq!(refusal.public_reason(), Some(reason));
    }
    for refusal in [
        Refusal::TooLong,
        Refusal::NotAToken,
        Refusal::NotJson,
        Refusal::NameTwice,
        Refusal::CriticalHeader,
        Refusal::TokenType,
        Refusal::LogoutToken,
        Refusal::Algorithm,
        Refusal::NoKeyId,
        Refusal::Issuer,
        Refusal::Audience,
        Refusal::AuthorizedParty,
        Refusal::ProviderDisabled,
        Refusal::AlgorithmNotAccepted,
        Refusal::KeysOfAnotherSource,
        Refusal::UnknownKey,
        Refusal::KeyAlgorithm,
        Refusal::Signature,
        Refusal::BadTimes,
    ] {
        assert_eq!(refusal.public_reason(), None, "{refusal:?}");
    }
}

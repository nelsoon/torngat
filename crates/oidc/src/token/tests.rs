//! Signatures of others' vectors, whose payloads are no ID tokens: what a whole token goes through
//! up to its claims (the parts, the header's algorithm, the key, the signature), without them.

#![allow(clippy::unwrap_used)]

use serde_json::{Value, json};

use super::*;
use crate::provider::KeySource;

/// Whether the signature of `token` holds under the one key `jwk`.
fn holds(jwk: &Value, token: &str) -> bool {
    let mut jwk = jwk.clone();
    jwk["kid"] = "key".into();
    let source = KeySource::new(Uuid::nil(), 0);
    let set = KeySet::parse(source, json!({ "keys": [jwk] }).to_string().as_bytes()).unwrap();
    let Ok(token) = Compact::parse(token.as_bytes()) else {
        return false;
    };
    let named = token.header.text("alg").and_then(Algorithm::from_name);
    set.get("key").is_some_and(|key| {
        named == Some(key.algorithm)
            && key
                .public
                .verify_sig(token.signed, &token.signature)
                .is_ok()
    })
}

const RFC_7515_CLAIMS: &str = "eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ";

/// RFC 7515, appendix A.2 (RS256) and A.3 (ES256): the key, the header and the signature.
#[test]
fn the_examples_of_rfc_7515_hold() {
    let rsa = json!({
        "kty": "RSA",
        "n": "ofgWCuLjybRlzo0tZWJjNiuSfb4p4fAkd_wWJcyQoTbji9k0l8W26mPddxHmfHQp-Vaw-4qPCJrcS2mJPMEzP1Pt0Bm4d4QlL-yRT-SFd2lZS-pCgNMsD1W_YpRPEwOWvG6b32690r2jZ47soMZo9wGzjb_7OMg0LOL-bSf63kpaSHSXndS5z5rexMdbBYUsLA9e-KXBdQOS-UTo7WTBEMa2R2CapHg665xsmtdVMTBQY4uDZlxvb3qCo5ZwKh9kG4LT6_I5IhlJH7aGhyxXFvUK-DWNmoudF8NAco9_h9iaGNj8q2ethFkMLs91kzk2PAcDTW9gb54h4FRWyuXpoQ",
        "e": "AQAB",
    });
    let ec = json!({
        "kty": "EC",
        "crv": "P-256",
        "x": "f83OJ3D2xF1Bg8vub9tLe1gHMzV76e8Tus9uPHvRVEU",
        "y": "x_FEzRu9m36HLN_tue659LNpXW6pCyStikYjKIWI5a0",
    });
    let rs256 = format!(
        "eyJhbGciOiJSUzI1NiJ9.{RFC_7515_CLAIMS}.cC4hiUPoj9Eetdgtv3hF80EGrhuB__dzERat0XF9g2VtQgr9PJbu3XOiZj5RZmh7AAuHIm4Bh-0Qc_lF5YKt_O8W2Fp5jujGbds9uJdbF9CUAr7t1dnZcAcQjbKBYNX4BAynRFdiuB--f_nZLgrnbyTyWzO75vRK5h6xBArLIARNPvkSjtQBMHlb1L07Qe7K0GarZRmB_eSN9383LcOLn6_dO--xi12jzDwusC-eOkHWEsqtFZESc6BfI7noOPqvhJ1phCnvWh6IeYI2w9QOYEUipUTI8np6LbgGY9Fs98rqVt5AXLIhWkWywlVmtVrBp0igcN_IoypGlUPQGe77Rw"
    );
    let es256 = format!(
        "eyJhbGciOiJFUzI1NiJ9.{RFC_7515_CLAIMS}.DtEhU3ljbEg8L38VWAfUAqOyKAM6-Xx-F4GawxaepmXFCgfTjDxw5djxLa8ISlSApmWQxfKTUJqPP3-Kg6NU1Q"
    );
    assert!(holds(&rsa, &rs256));
    assert!(holds(&ec, &es256));
    assert!(!holds(&ec, &rs256));
    assert!(!holds(&rsa, &es256));
    // The header is under the signature: another one with the same signature does not hold.
    let other = es256.replacen("eyJhbGciOiJFUzI1NiJ9", "eyJhbGciOiJFUzI1NiIgfQ", 1);
    assert!(!holds(&ec, &other));
}

/// The examples no code here verifies: RFC 7515 A.1 (HS256) and appendix E (`crit`), RFC 7519 6.1
/// (`none`).
#[test]
fn the_symmetric_unsigned_and_critical_examples_of_the_rfcs_are_refused() {
    let hs256 = format!(
        "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.{RFC_7515_CLAIMS}.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    );
    let none = format!("eyJhbGciOiJub25lIn0.{RFC_7515_CLAIMS}.");
    let critical = "eyJhbGciOiJub25lIiwNCiAiY3JpdCI6WyJodHRwOi8vZXhhbXBsZS5jb20vVU5ERUZJTkVEIl0sDQogImh0dHA6Ly9leGFtcGxlLmNvbS9VTkRFRklORUQiOnRydWUNCn0.RkFJTA.";
    let refusal = |token: &str| Unverified::parse(token.as_bytes()).unwrap_err();
    assert_eq!(refusal(&hs256), Refusal::Algorithm);
    assert_eq!(refusal(&none), Refusal::NotAToken);
    assert_eq!(refusal(critical), Refusal::NotAToken);
    // With a signature, so that the header is what refuses them.
    assert_eq!(refusal(&format!("{none}AAAA")), Refusal::Algorithm);
    let critical = critical.replace(".RkFJTA.", ".e30.AAAA");
    assert_eq!(refusal(&critical), Refusal::CriticalHeader);
}

/// Project Wycheproof's vectors for ES256 and RS256 (the source is named in the file; of its RS256
/// ones, one per kind of change). They hold RFC 7520's figure 13 too.
#[test]
fn wycheproof_s_signatures_hold_or_are_refused_as_it_says() {
    let file = include_str!("../../tests/vectors-add-only/wycheproof-jws.json");
    let file: Value = serde_json::from_str(file).unwrap();
    let (mut good, mut bad) = (0, 0);
    for group in file["groups"].as_array().unwrap() {
        for test in group["tests"].as_array().unwrap() {
            let valid = test[3] == "valid";
            let token = test[2].as_str().unwrap();
            assert_eq!(
                holds(&group["key"], token),
                valid,
                "{}: {}",
                test[0],
                test[1]
            );
            *if valid { &mut good } else { &mut bad } += 1;
        }
    }
    assert_eq!((good, bad), (5, 190));
}

/// The JOSE examples of RFC 9964, appendix A.1. Their payload is a sentence and no claims.
#[test]
fn the_examples_of_rfc_9964_hold_and_no_changed_one_does() {
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    let changed = |encoded: &str, at: usize| {
        let mut bytes = base64url(encoded).unwrap();
        bytes[at] ^= 1;
        URL_SAFE_NO_PAD.encode(bytes)
    };
    for example in [
        include_str!("../../tests/vectors-add-only/rfc9964-ml-dsa-44.json"),
        include_str!("../../tests/vectors-add-only/rfc9964-ml-dsa-65.json"),
        include_str!("../../tests/vectors-add-only/rfc9964-ml-dsa-87.json"),
    ] {
        let example: Value = serde_json::from_str(example).unwrap();
        let token = example["jws"].as_str().unwrap();
        // The example's JWK is a private key (a published one, of a seed of zeros), and a key set
        // that lists a private key has it used by nobody. A provider publishes it without `priv`.
        let private = &example["jwk"];
        let name = private["alg"].as_str().unwrap();
        assert!(!holds(private, token), "{name}");
        let mut public = private.clone();
        public.as_object_mut().unwrap().remove("priv").unwrap();
        assert!(holds(&public, token), "{name}");

        let mut unnamed = public.clone();
        unnamed.as_object_mut().unwrap().remove("alg").unwrap();
        assert!(!holds(&unnamed, token), "{name}");
        let mut other_key = public.clone();
        other_key["pub"] = changed(public["pub"].as_str().unwrap(), 0).into();
        assert!(!holds(&other_key, token), "{name}");

        let parts: Vec<_> = token.split('.').collect();
        let [header, _, signature] = [0, 1, 2].map(|part| base64url(parts[part]).unwrap().len());
        // One bit of the header (the last character of its `kid`, so that it stays a header of this
        // algorithm), of the payload, and of both ends of the signature.
        for (part, at) in [(0, header - 3), (1, 0), (2, 0), (2, signature - 1)] {
            let bad = changed(parts[part], at);
            let mut bad_parts = parts.clone();
            bad_parts[part] = &bad;
            let bad = bad_parts.join(".");
            assert!(Compact::parse(bad.as_bytes()).is_ok(), "{name}: {part}");
            assert!(!holds(&public, &bad), "{name}: {part}, {at}");
        }
    }
}

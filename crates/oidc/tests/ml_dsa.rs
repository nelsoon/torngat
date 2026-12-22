//! ML-DSA-44, 65 and 87 (FIPS 204; in tokens, RFC 9964).

#![allow(clippy::unwrap_used)]

mod common;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use common::*;
use serde_json::{Value, json};
use torngat_oidc::{Algorithm, MAX_TOKEN_BYTES, Provider, Refusal, Unverified};

fn verdict(token: impl AsRef<[u8]>, keys: &[Value]) -> Result<(), Refusal> {
    judge(token, &provider(), &key_set(keys), at(NOW)).map(drop)
}

fn bytes(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).unwrap()
}

/// `token` with another signature.
fn signed_with(token: &str, signature: impl AsRef<[u8]>) -> String {
    let (signed, _) = token.rsplit_once('.').unwrap();
    format!("{signed}.{}", b64(signature))
}

fn signature(token: &str) -> Vec<u8> {
    bytes(token.rsplit_once('.').unwrap().1)
}

#[test]
fn the_written_out_ml_dsa_tokens_give_what_they_must() {
    let file = include_str!("vectors-add-only/tokens-ml-dsa-1.json");
    let file: Value = serde_json::from_str(file).unwrap();
    let keys = file["jwks"]["keys"].as_array().unwrap();
    let vectors = file["vectors"].as_array().unwrap();
    assert_eq!(vectors.len(), 8);
    for vector in vectors {
        let given = match verdict(vector[1].as_str().unwrap(), keys) {
            Ok(()) => "ok".to_owned(),
            Err(refusal) => format!("{refusal:?}"),
        };
        assert_eq!(vector[2], given, "{}", vector[0]);
    }
}

#[test]
fn an_ml_dsa_token_passes_with_its_own_key_and_algorithm_only() {
    let signers = Signer::ml_dsa();
    for signer in &signers {
        let (name, token) = (signer.algorithm(), signer.with(json!({})));
        assert_eq!(verdict(&token, &[signer.jwk("k1")]), Ok(()), "{name}");
        for other in &signers {
            if other.algorithm() == name {
                continue;
            }
            let given = verdict(&token, &[other.jwk("k1")]);
            assert_eq!(given, Err(Refusal::KeyAlgorithm), "{name}");
            // The key named as if it were of this algorithm, and the token as if of the other.
            let mut renamed = other.jwk("k1");
            renamed["alg"] = name.into();
            assert_eq!(verdict(&token, &[renamed]), Err(Refusal::UnknownKey));
            let renamed = signer.with_header(json!({"alg": other.algorithm()}));
            let given = verdict(renamed, &[other.jwk("k1")]);
            assert_eq!(given, Err(Refusal::Signature), "{name}");
        }
        // A record that does not accept it.
        let record = Provider {
            algorithms: vec![Algorithm::Es256, Algorithm::Rs256],
            ..provider()
        };
        let given = judge(&token, &record, &key_set(&[signer.jwk("k1")]), at(NOW));
        assert_eq!(given.unwrap_err(), Refusal::AlgorithmNotAccepted);
    }
    // Another key of the same algorithm.
    for (another, signer) in Signer::ml_dsa().iter().zip(&signers) {
        let given = verdict(another.with(json!({})), &[signer.jwk("k1")]);
        assert_eq!(given, Err(Refusal::Signature));
    }
}

#[test]
fn an_ml_dsa_key_needs_its_alg_and_its_exact_length() {
    for (signer, (len, oid)) in Signer::ml_dsa()
        .iter()
        .zip([(1312, 17), (1952, 18), (2592, 19)])
    {
        let used = |name: &str, value: Value| {
            let mut jwk = signer.jwk("k1");
            jwk[name] = value;
            key_set(&[jwk]).len()
        };
        let good = signer.jwk("k1")["pub"].clone();
        let key = bytes(good.as_str().unwrap());
        assert_eq!(key.len(), len);
        assert_eq!(used("pub", good), 1);
        let mut unnamed = signer.jwk("k1");
        unnamed.as_object_mut().unwrap().remove("alg");
        assert_eq!(key_set(&[unnamed]).len(), 0);
        for alg in [json!(null), json!("ES256"), json!("ML-DSA"), json!(44)] {
            assert_eq!(used("alg", alg), 0);
        }
        assert_eq!(used("kty", json!("EC")), 0);
        assert_eq!(used("priv", json!("AAAA")), 0);
        // The same key in DER (SubjectPublicKeyInfo), which aws-lc-rs takes.
        let algorithm = [
            &[0x30, 11, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 3][..],
            &[oid],
        ]
        .concat();
        let head = |tag: u8, len: usize| {
            let [.., high, low] = len.to_be_bytes();
            vec![tag, 0x82, high, low]
        };
        let bits = [head(3, len + 1), vec![0], key.clone()].concat();
        let der = [head(0x30, algorithm.len() + bits.len()), algorithm, bits].concat();
        for wrong in [
            der,
            Vec::new(),
            key[1..].to_vec(),
            key[..len - 1].to_vec(),
            [&key[..], &[0]].concat(),
        ] {
            assert_eq!(used("pub", json!(b64(&wrong))), 0, "{}", wrong.len());
        }
    }
}

/// `Unverified::parse` is given no key: no signature check has seen what it refuses.
#[test]
fn an_ml_dsa_signature_of_another_length_is_refused_before_any_signature_check() {
    for (signer, len) in Signer::ml_dsa().iter().zip([2420, 3309, 4627]) {
        let token = signer.with(json!({}));
        let good = signature(&token);
        assert_eq!(good.len(), len);
        assert!(Unverified::parse(token.as_bytes()).is_ok());
        for wrong in [&good[..1], &good[..len - 1], &[&good[..], &[0]].concat()] {
            let token = signed_with(&token, wrong);
            let given = Unverified::parse(token.as_bytes()).map(drop);
            assert_eq!(given, Err(Refusal::Signature), "{}", wrong.len());
        }
    }
}

/// Every byte for ML-DSA-44, every seventh for the two others: one bit of it turned.
#[test]
fn one_changed_byte_of_an_ml_dsa_signature_or_key_refuses_a_token() {
    for (signer, step) in Signer::ml_dsa().iter().zip([1, 7, 7]) {
        let (token, jwk) = (signer.with(json!({})), signer.jwk("k1"));
        let keys = key_set(std::slice::from_ref(&jwk));
        let good = signature(&token);
        for at_byte in (0..good.len()).step_by(step) {
            let mut changed = good.clone();
            changed[at_byte] ^= 1 << (at_byte % 8);
            let given = judge(signed_with(&token, changed), &provider(), &keys, at(NOW));
            assert_eq!(given.unwrap_err(), Refusal::Signature, "{at_byte}");
        }
        let good = bytes(jwk["pub"].as_str().unwrap());
        for at_byte in (0..good.len()).step_by(step) {
            let mut changed = good.clone();
            changed[at_byte] ^= 1 << (at_byte % 8);
            let mut jwk = jwk.clone();
            jwk["pub"] = b64(changed).into();
            let given = verdict(&token, &[jwk]);
            assert_eq!(given, Err(Refusal::Signature), "key, {at_byte}");
        }
    }
}

/// The largest signature leaves room for more than 7,000 bytes of claims under the bound of 16 KiB.
#[test]
fn the_longest_token_holds_an_ml_dsa_87_signature() {
    let [.., signer] = Signer::ml_dsa();
    let keys = [signer.jwk("k1")];
    let with = |filler: usize| signer.with(json!({"x": "x".repeat(filler)}));
    // Three bytes of claims are four of the token.
    let room = (MAX_TOKEN_BYTES - with(0).len()) / 4 * 3;
    assert!(room > 7_000, "{room}");
    let longest = with(room);
    assert!(longest.len() > MAX_TOKEN_BYTES - 4);
    assert_eq!(verdict(longest, &keys), Ok(()));
    assert_eq!(verdict(with(room + 3), &keys), Err(Refusal::TooLong));
}

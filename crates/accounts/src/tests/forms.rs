//! The forms: what is stored, what is sealed, the code. Known answers are only ever added.

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::signature as sig;
use serde_json::{Value, json};

use super::device::*;
use crate::stored::Key;
use crate::{EnrolmentCode, Passkey, Refused, base64url};

/// The key of RFC 6979, A.2.5, as a passkey of the first form.
const ES256_1: &str = r#"{"version":1,"credential_id":"ZGVmZ2hpamtsbW5vcHFyc3R1dnd4eXp7fH1-f4CBgoM","key":{"algorithm":"ES256","x":"YP7UuiVanTHJYet0xjVtaMBJuJI7Yfps5mliLmDyn7Y","y":"eQP-EAi4vJmkGunpVii8ZPLxsgwtfp9Rd6PClNRGIpk"},"counter":4,"backup_eligible":true,"backed_up":false}"#;
const RFC_6979: [&str; 3] = [
    "c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721",
    "60fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6",
    "7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299",
];

fn rs256_1() -> String {
    let n = "q6ur".repeat(85) + "qw";
    format!(
        r#"{{"version":1,"credential_id":"AQI","key":{{"algorithm":"RS256","n":"{n}","e":"AQAB"}},"counter":0,"backup_eligible":false,"backed_up":false}}"#
    )
}

#[test]
fn a_stored_passkey_known_answer() {
    let stored: Passkey = serde_json::from_str(ES256_1).unwrap();
    assert_eq!(serde_json::to_string(&stored).unwrap(), ES256_1);
    // It signs in, with nothing but that text.
    let [private, x, y] = RFC_6979.map(|h| torngat_pki::unhex::<32>(h).unwrap());
    let pair = sig::EcdsaKeyPair::from_private_key_and_public_key(
        &sig::ECDSA_P256_SHA256_ASN1_SIGNING,
        &private,
        &[&[4], &x[..], &y].concat(),
    );
    let mut d = Device::ec(pair.unwrap());
    (d.flags, d.counter) = (d.flags | ELIGIBLE, 5);
    let after = sign_in(&site(), &d, &[stored], as_sent).unwrap();
    let after = serde_json::to_string(&after).unwrap();
    assert_eq!(after, ES256_1.replace("\"counter\":4", "\"counter\":5"));

    let stored: Passkey = serde_json::from_str(&rs256_1()).unwrap();
    assert_eq!(serde_json::to_string(&stored).unwrap(), rs256_1());
}

/// The stored form is enough for any check of a signature: another library could take over.
#[test]
fn a_stored_passkey_verifies_without_the_library() {
    let s = site();
    for d in [Device::es256(), Device::rs256()] {
        let answer = d.signed(&s.begin_sign_in(ORG, now()).unwrap());
        let hash = digest(&SHA256, &answer.client_data_json);
        let message = [&answer.authenticator_data, hash.as_ref()].concat();
        let verified = match &passkey(&s, &d).key {
            Key::Es256 { x, y } => {
                let point = [&[4], &x[..], y].concat();
                sig::UnparsedPublicKey::new(&sig::ECDSA_P256_SHA256_ASN1, point)
                    .verify(&message, &answer.signature)
            }
            Key::Rs256 { n, e } => {
                let key = sig::RsaPublicKeyComponents { n, e };
                key.verify(
                    &sig::RSA_PKCS1_2048_8192_SHA256,
                    &message,
                    &answer.signature,
                )
            }
        };
        assert!(verified.is_ok());
    }
}

#[test]
fn a_stored_passkey_of_another_form_is_refused() {
    let read = |v: &Value| serde_json::from_value::<Passkey>(v.clone()).is_ok();
    for (of, at, to) in [
        (ES256_1, "/version", json!(2)),
        (ES256_1, "/key/algorithm", json!("RS256")),
        (ES256_1, "/key/x", json!("AAAA")),
        (&rs256_1(), "/key/e", json!("AAAB")),
    ] {
        let mut v: Value = serde_json::from_str(of).unwrap();
        assert!(read(&v));
        *v.pointer_mut(at).unwrap() = to;
        assert!(!read(&v), "{at}: {v}");
    }
}

#[test]
fn a_challenge_in_another_form_means_ask_again() {
    let s = site();
    let d = Device::es256();
    let has = [passkey(&s, &d)];
    let asked = s.begin_sign_in(ORG, now()).unwrap();
    let body = asked.sealed.split_once('.').unwrap().0;
    let body: Value = serde_json::from_slice(&base64url::decode(body).unwrap()).unwrap();
    let answer = d.signed(&asked);
    let with = |body: &Value| {
        let sealed = s.seal.sealed(body.to_string().as_bytes());
        answered(&s, &sealed, &answer, &has).err()
    };
    for (at, to) in [
        ("/version", json!(2)),
        ("/state/form", json!(2)),
        ("/state/library", json!({"ast": {}})),
    ] {
        let mut changed = body.clone();
        *changed.pointer_mut(at).unwrap() = to;
        assert_eq!(with(&changed), Some(Refused::AskAgain), "{at}");
    }
    assert_eq!(with(&body), None);
}

#[test]
fn an_enrolment_code_known_answer() {
    let secret = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f";
    let text = format!("torngate1.0011223344556677.{secret}");
    let code = EnrolmentCode::parse(&format!(" {text}\n")).unwrap();
    assert_eq!((code.id(), &*code.encode()), ("0011223344556677", &text));
    let hash = "630dcd2966c4336691125448bbb25b4ff412a49c732db2c8abc1b8581bd710dd";
    assert_eq!(code.hash(), hash);
    assert!(code.matches(hash));
}

#[test]
fn only_a_whole_enrolment_code_is_one() {
    let (code, other) = (EnrolmentCode::generate(), EnrolmentCode::generate());
    let (code, other) = (code.unwrap(), other.unwrap());
    let text = code.encode();
    assert!(EnrolmentCode::parse(&text).unwrap().matches(&code.hash()));
    assert!(!other.matches(&code.hash()) && other.id() != code.id());
    for bad in [
        "",
        &text[1..],
        &text[..text.len() - 1],
        &format!("{}.x", *text),
    ] {
        assert!(EnrolmentCode::parse(bad).is_none(), "{}", bad.len());
    }
}

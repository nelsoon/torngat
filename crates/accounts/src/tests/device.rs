//! A passkey in software and the browser in front of it. Every part of an answer can be changed
//! before it is signed. And a browser that binds its session to a key ([`crate::browser`]).

use aws_lc_rs::digest::{SHA256, digest};
use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature as sig;
use aws_lc_rs::signature::KeyPair as _;
use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::base64url;
use crate::{
    Account, Asked, CodeRecord, Enrolling, EnrolmentAnswer, EnrolmentCode, Found, Passkey,
    Passkeys, Refused, SignInAnswer,
};

pub const NAME: &str = "signin.cloud.internal";
pub const ORIGIN: &str = "https://signin.cloud.internal";
pub const ORG: Uuid = Uuid::from_u128(0x0a);

pub const TOUCHED: u8 = 0x01;
pub const VERIFIED: u8 = 0x04;
pub const ELIGIBLE: u8 = 0x08;
pub const BACKED_UP: u8 = 0x10;
pub const HAS_KEY: u8 = 0x40;

pub fn now() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

pub fn site() -> Passkeys {
    Passkeys::new(NAME, ORIGIN).unwrap()
}

pub fn who() -> Enrolling {
    Enrolling {
        organization: ORG,
        account: Uuid::from_u128(0x0b),
        code: Some("00112233445566aa".into()),
        changes: None,
        generation: None,
    }
}

pub enum Private {
    Ec(sig::EcdsaKeyPair),
    Rsa(sig::RsaKeyPair),
}

pub struct Device {
    pub private: Private,
    pub id: Vec<u8>,
    pub account: Vec<u8>,
    /// The hash is of this name.
    pub name: &'static str,
    pub flags: u8,
    pub counter: u32,
    /// The public key as the device writes it.
    pub cose: Vec<u8>,
    /// Changes what the browser says of the page.
    pub client: fn(String) -> String,
    pub fmt: &'static str,
    /// The attestation statement, in CBOR.
    pub statement: Vec<u8>,
}

pub fn cbor_bytes(b: &[u8]) -> Vec<u8> {
    serde_cbor_2::to_vec(&serde_cbor_2::Value::Bytes(b.to_vec())).unwrap()
}

impl Device {
    fn new(private: Private, cose: Vec<u8>) -> Self {
        Self {
            private,
            id: (100..132).collect(),
            account: who().account.as_bytes().to_vec(),
            name: NAME,
            flags: TOUCHED | VERIFIED,
            counter: 0,
            cose,
            client: |text| text,
            fmt: "none",
            statement: vec![0xa0],
        }
    }

    pub fn es256() -> Self {
        Self::ec(sig::EcdsaKeyPair::generate(&sig::ECDSA_P256_SHA256_ASN1_SIGNING).unwrap())
    }

    pub fn ec(pair: sig::EcdsaKeyPair) -> Self {
        let point = pair.public_key().as_ref();
        let (x, y) = point[1..].split_at((point.len() - 1) / 2);
        // {1: 2, 3: -7, -1: 1, -2: x, -3: y}, or ES384 (-35) on its curve (2).
        let head: &[u8] = match x.len() {
            32 => &[0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21],
            _ => &[0xa5, 0x01, 0x02, 0x03, 0x38, 0x22, 0x20, 0x02, 0x21],
        };
        let cose = [head, &cbor_bytes(x), &[0x22], &cbor_bytes(y)].concat();
        Self::new(Private::Ec(pair), cose)
    }

    pub fn es384() -> Self {
        Self::ec(sig::EcdsaKeyPair::generate(&sig::ECDSA_P384_SHA384_ASN1_SIGNING).unwrap())
    }

    pub fn rs256() -> Self {
        let pair = sig::RsaKeyPair::generate(KeySize::Rsa2048).unwrap();
        // RSAPublicKey: a sequence of two integers, the first with a zero byte before it.
        let der = pair.public_key().as_ref();
        let (n, e) = (cbor_bytes(&der[9..265]), cbor_bytes(&der[267..270]));
        // {1: 3, 3: -257, -1: n, -2: e}
        let head = [0xa4, 0x01, 0x03, 0x03, 0x39, 0x01, 0x00, 0x20];
        let cose = [&head[..], &n, &[0x21], &e].concat();
        Self::new(Private::Rsa(pair), cose)
    }

    fn head(&self, flags: u8) -> Vec<u8> {
        let hash = digest(&SHA256, self.name.as_bytes());
        [hash.as_ref(), &[flags], &self.counter.to_be_bytes()].concat()
    }

    fn client(&self, kind: &str, asked: &Asked) -> Vec<u8> {
        let challenge = asked.options["publicKey"]["challenge"].as_str().unwrap();
        let text = format!(
            r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{ORIGIN}","crossOrigin":false}}"#
        );
        (self.client)(text).into_bytes()
    }

    pub fn enrolled(&self, asked: &Asked) -> EnrolmentAnswer {
        let data = [
            &self.head(self.flags | HAS_KEY)[..],
            &[0; 16],
            &(self.id.len() as u16).to_be_bytes(),
            &self.id,
            &self.cose,
        ]
        .concat();
        let fmt = [&[0x60 | self.fmt.len() as u8], self.fmt.as_bytes()].concat();
        let object = [
            &b"\xa3\x63fmt"[..],
            &fmt,
            b"\x67attStmt",
            &self.statement,
            b"\x68authData",
            &cbor_bytes(&data),
        ];
        EnrolmentAnswer {
            client_data_json: self.client("webauthn.create", asked),
            attestation_object: object.concat(),
        }
    }

    pub fn signed(&self, asked: &Asked) -> SignInAnswer {
        let client_data_json = self.client("webauthn.get", asked);
        let authenticator_data = self.head(self.flags);
        let signature = self.sign_data(&authenticator_data, &client_data_json);
        SignInAnswer {
            credential_id: self.id.clone(),
            client_data_json,
            authenticator_data,
            signature,
            user_handle: self.account.clone(),
        }
    }

    pub fn sign_data(&self, authenticator_data: &[u8], client_data_json: &[u8]) -> Vec<u8> {
        let hash = digest(&SHA256, client_data_json);
        let message = &[authenticator_data, hash.as_ref()].concat();
        let rng = SystemRandom::new();
        match &self.private {
            Private::Ec(pair) => pair.sign(&rng, message).unwrap().as_ref().to_vec(),
            Private::Rsa(pair) => {
                let mut out = vec![0; pair.public_modulus_len()];
                pair.sign(&sig::RSA_PKCS1_SHA256, &rng, message, &mut out)
                    .unwrap();
                out
            }
        }
    }
}

/// The first step of an enrolment, for an account that has `has`.
pub fn enrol(s: &Passkeys, d: &Device, has: &[Passkey]) -> Result<Asked, Refused> {
    let asked = s.begin_enrolment(&who(), "ann", has, now())?;
    s.enrol(&who(), &asked.sealed, &d.enrolled(&asked), now())
}

/// Both steps.
pub fn passkey(s: &Passkeys, d: &Device) -> Passkey {
    let asked = enrol(s, d, &[]).unwrap();
    s.confirm(&who(), &asked.sealed, &d.signed(&asked), now())
        .unwrap()
}

/// An account of `organization` that `d` has opened with its first code, and that code's record.
pub fn opened(
    s: &Passkeys,
    d: &mut Device,
    organization: Uuid,
    now: OffsetDateTime,
) -> (CodeRecord, Account) {
    let first = CodeRecord::first(organization, EnrolmentCode::DEFAULT_TTL, now);
    let (code, record) = first.unwrap();
    let who = record.takes(&code, &Found::Nothing, now).unwrap();
    d.account = who.account.as_bytes().to_vec();
    let asked = s.begin_enrolment(&who, "ann", &[], now).unwrap();
    let asked = s.enrol(&who, &asked.sealed, &d.enrolled(&asked), now);
    let asked = asked.unwrap();
    let passkey = s.confirm(&who, &asked.sealed, &d.signed(&asked), now);
    let passkey = passkey.unwrap();
    let account = record.enrolled(&code, &Found::Nothing, passkey, "blue key", now);
    (record, account.unwrap().0)
}

/// A sign-in whose answer is changed by `edit` after it was signed.
pub fn sign_in(
    s: &Passkeys,
    d: &Device,
    has: &[Passkey],
    edit: impl FnOnce(&mut SignInAnswer),
) -> Result<Passkey, Refused> {
    let asked = s.begin_sign_in(ORG, now())?;
    let mut answer = d.signed(&asked);
    edit(&mut answer);
    answered(s, &asked.sealed, &answer, has)
}

/// The check of an answer to a sign-in's challenge.
pub fn answered(
    s: &Passkeys,
    sealed: &str,
    answer: &SignInAnswer,
    has: &[Passkey],
) -> Result<Passkey, Refused> {
    s.finish_sign_in(ORG, sealed, answer, who().account, has, now())
}

pub fn as_sent(_: &mut SignInAnswer) {}

/// A browser with the key that it binds a session to.
pub struct Browser(sig::EcdsaKeyPair);

impl Browser {
    #[allow(clippy::new_without_default)]
    pub fn new() -> Self {
        let with = &sig::ECDSA_P256_SHA256_FIXED_SIGNING;
        Self(sig::EcdsaKeyPair::generate(with).unwrap())
    }

    /// Its public key: the two coordinates.
    pub fn key(&self) -> [u8; 64] {
        self.0.public_key().as_ref()[1..].try_into().unwrap()
    }

    fn header(&self, with_key: bool) -> Value {
        let mut header = serde_json::json!({"alg": "ES256", "typ": "dbsc+jwt"});
        if with_key {
            let [x, y] = [&self.key()[..32], &self.key()[32..]].map(base64url::encode);
            header["jwk"] = serde_json::json!({"kty": "EC", "crv": "P-256", "x": x, "y": y});
        }
        header
    }

    /// A token of `header` and `claims`, signed.
    pub fn signs(&self, header: &Value, claims: &Value) -> String {
        let [header, claims] = [header, claims].map(|part| base64url::encode(part.to_string()));
        let signed = format!("{header}.{claims}");
        let signature = self.0.sign(&SystemRandom::new(), signed.as_bytes());
        format!("{signed}.{}", base64url::encode(signature.unwrap()))
    }

    /// Its answer to an offer.
    pub fn registers(&self, challenge: &str, offer: &str) -> String {
        let claims = serde_json::json!({"jti": challenge, "authorization": offer});
        self.signs(&self.header(true), &claims)
    }

    /// Its answer to a challenge.
    pub fn answers(&self, challenge: &str) -> String {
        self.signs(&self.header(false), &serde_json::json!({"jti": challenge}))
    }
}

/// The bytes of the member `name` of `v`, which is base64url.
pub fn bytes(v: &Value, name: &str) -> Vec<u8> {
    base64url::decode(v[name].as_str().unwrap()).unwrap()
}

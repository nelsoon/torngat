//! A provider that signs what a test tells it to, with keys made for the test, and the whole way of
//! a token through the crate.

#![allow(dead_code, clippy::unwrap_used)]

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeySize;
use aws_lc_rs::signature::{
    ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING,
    ML_DSA_87_SIGNING, PqdsaKeyPair, RSA_PKCS1_SHA256, RsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};
use time::{Duration, OffsetDateTime};
use torngat_oidc::{
    Algorithm, Identity, KeySet, KeySource, Provider, Refusal, SubjectClaim, Unverified,
};
use uuid::Uuid;

pub const NOW: i64 = 1_800_000_000;
pub const PROVIDER: Uuid = Uuid::from_u128(1);
pub const SOURCE: KeySource = KeySource::new(PROVIDER, 1);
pub const ISSUER: &str = "https://login.example.com/acme";

pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn at(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(seconds).unwrap()
}

pub enum Signer {
    Ec(EcdsaKeyPair),
    Rsa(RsaKeyPair),
    /// With its name.
    MlDsa(PqdsaKeyPair, &'static str),
}

impl Signer {
    pub fn ec() -> Self {
        Self::Ec(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
    }

    pub fn rsa() -> Self {
        Self::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap())
    }

    /// One of each ML-DSA algorithm, in the order of their names.
    pub fn ml_dsa() -> [Self; 3] {
        [
            (&ML_DSA_44_SIGNING, "ML-DSA-44"),
            (&ML_DSA_65_SIGNING, "ML-DSA-65"),
            (&ML_DSA_87_SIGNING, "ML-DSA-87"),
        ]
        .map(|(algorithm, name)| Self::MlDsa(PqdsaKeyPair::generate(algorithm).unwrap(), name))
    }

    pub fn sign(&self, data: &[u8]) -> Vec<u8> {
        let rng = SystemRandom::new();
        match self {
            Self::Ec(key) => key.sign(&rng, data).unwrap().as_ref().to_vec(),
            Self::Rsa(key) => {
                let mut signature = vec![0; key.public_modulus_len()];
                key.sign(&RSA_PKCS1_SHA256, &rng, data, &mut signature)
                    .unwrap();
                signature
            }
            Self::MlDsa(key, _) => {
                let mut signature = vec![0; key.algorithm().signature_len()];
                key.sign(data, &mut signature).unwrap();
                signature
            }
        }
    }

    /// The public key as a key set lists it, with nothing optional (an `AKP` key needs its `alg`).
    pub fn jwk(&self, kid: &str) -> Value {
        match self {
            Self::Ec(key) => {
                let point = key.public_key().as_ref();
                json!({"kty": "EC", "crv": "P-256", "kid": kid, "x": b64(&point[1..33]), "y": b64(&point[33..])})
            }
            Self::Rsa(key) => {
                // RSAPublicKey in DER, of 2048 bits and exponent 65537: the modulus is after the
                // heads of the sequence and of the integer, and the zero that keeps it positive.
                let der = key.public_key().as_ref();
                assert_eq!((der.len(), &der[265..]), (270, &[2, 3, 1, 0, 1][..]));
                json!({"kty": "RSA", "kid": kid, "n": b64(&der[9..265]), "e": "AQAB"})
            }
            Self::MlDsa(key, name) => {
                json!({"kty": "AKP", "kid": kid, "alg": name, "pub": b64(key.public_key())})
            }
        }
    }

    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Ec(_) => "ES256",
            Self::Rsa(_) => "RS256",
            Self::MlDsa(_, name) => name,
        }
    }

    pub fn header(&self) -> Value {
        json!({"alg": self.algorithm(), "typ": "JWT", "kid": "k1"})
    }

    /// A token of exactly this header and these claims.
    pub fn token(&self, header: &str, claims: &str) -> String {
        let signed = format!("{}.{}", b64(header), b64(claims));
        let signature = b64(self.sign(signed.as_bytes()));
        format!("{signed}.{signature}")
    }

    /// The good token with `changes` made to its claims (`null` takes a claim out).
    pub fn with(&self, changes: Value) -> String {
        self.token(&self.header().to_string(), &merged(claims(), changes))
    }

    /// The good token with `changes` made to its header.
    pub fn with_header(&self, changes: Value) -> String {
        self.token(&merged(self.header(), changes), &claims().to_string())
    }
}

pub fn claims() -> Value {
    json!({
        "iss": ISSUER, "aud": "torngat", "sub": "alice-1", "oid": "alice-oid",
        "iat": NOW - 60, "exp": NOW + 600, "groups": ["dev", "ops"], "email": "alice@example.com",
    })
}

fn merged(mut base: Value, changes: Value) -> String {
    let all = base.as_object_mut().unwrap();
    for (name, value) in changes.as_object().unwrap() {
        match value {
            Value::Null => all.remove(name),
            value => all.insert(name.clone(), value.clone()),
        };
    }
    base.to_string()
}

pub fn provider() -> Provider {
    Provider {
        key_source: SOURCE,
        issuer: ISSUER.into(),
        audiences: vec!["torngat".into(), "torngat-web".into()],
        algorithms: Algorithm::ALL.to_vec(),
        subject_claim: SubjectClaim::Sub,
        groups_claim: Some("groups".into()),
        max_token_age: Duration::hours(1),
        tokens_not_before: None,
        disabled: false,
    }
}

pub fn key_set(keys: &[Value]) -> KeySet {
    KeySet::parse(SOURCE, json!({ "keys": keys }).to_string().as_bytes()).unwrap()
}

/// The whole way of a token, at `now`.
pub fn judge(
    token: impl AsRef<[u8]>,
    provider: &Provider,
    keys: &KeySet,
    now: OffsetDateTime,
) -> Result<Identity, Refusal> {
    Unverified::parse(token.as_ref())?
        .verify(provider, keys)?
        .check(now)
}

/// xorshift64: the same inputs at every run.
pub struct Rng(pub u64);

impl Rng {
    pub fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    pub fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

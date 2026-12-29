//! A browser session that is bound to a key of its browser ("Device Bound Session Credentials", a W3C
//! draft): the offer that begins it, the token by which the browser shows its key, and what the server
//! checks later without keeping anything of it, a challenge and a pass.
//!
//! - The key is one of P-256, and the token a JWS (RFC 7515) signed with ES256 (RFC 7518, 3.4). What a
//!   token must say is given by the draft; it has no time and names no session: its challenge has the one,
//!   the session's cookie beside it is the other.
//! - A challenge and a pass are a time and an HMAC-SHA-256 (RFC 2104) of it, whose key of 32 random bytes
//!   is the session's own. So each is of that session alone, and of one kind.

use aws_lc_rs::hmac;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED, ParsedPublicKey};
use serde::de::{DeserializeOwned, Error as _};
use serde::{Deserialize, Deserializer};
use time::{Duration, OffsetDateTime};
use zeroize::{Zeroize, Zeroizing};

use crate::{Refused, base64url};

/// How long an offer can be answered.
pub const OFFER_LIFETIME: Duration = Duration::seconds(60);
/// How long a pass is good.
pub const PASS_LIFETIME: Duration = Duration::minutes(10);
/// How long a challenge can be answered.
pub const CHALLENGE_LIFETIME: Duration = Duration::minutes(15);
/// Longest token of a browser that is read: some times one with a key in it. Chosen, not measured.
const MAX_TOKEN: usize = 4096;

/// What a sign-in offers to the browser that it answers: 32 random bytes, told this once.
pub struct Offer(Zeroizing<String>);

impl Offer {
    pub fn make() -> Result<Self, Refused> {
        let random = Zeroizing::new(torngat_pki::random::<32>().map_err(|_| Refused::Unusable)?);
        Ok(Self(Zeroizing::new(base64url::encode(random.as_slice()))))
    }

    pub fn text(&self) -> &str {
        &self.0
    }

    /// Its hash, in hex: what is stored of it.
    pub fn sha256(&self) -> String {
        torngat_pki::hex_sha256(self.0.as_bytes())
    }

    /// The challenge that goes with it: its hash too, so that one stored value checks both.
    pub fn challenge(&self) -> String {
        self.sha256()
    }
}

/// A public key of P-256: its two coordinates.
pub type BrowserKey = [u8; 64];

/// What a browser sent to show its key. Nothing of it is checked but its form.
pub struct Shown {
    /// What the signature is over.
    signed: String,
    signature: Vec<u8>,
    /// Of a registration, its new key.
    key: Option<BrowserKey>,
    claims: Claims,
}

#[derive(Deserialize)]
struct Header {
    alg: String,
    typ: String,
    jwk: Option<Jwk>,
    /// Whoever does not know what it names must refuse the token (RFC 7515, 4.1.11), and nothing here does.
    #[serde(default, rename = "crit", deserialize_with = "critical")]
    _crit: (),
}

fn critical<'de, D: Deserializer<'de>>(_: D) -> Result<(), D::Error> {
    Err(D::Error::custom("the token has a critical header"))
}

#[derive(Deserialize)]
struct Jwk {
    kty: String,
    crv: String,
    x: String,
    y: String,
}

#[derive(Deserialize)]
struct Claims {
    jti: String,
    authorization: Option<String>,
}

impl Drop for Claims {
    fn drop(&mut self) {
        self.authorization.zeroize();
    }
}

impl Jwk {
    fn key(&self) -> Option<BrowserKey> {
        let coordinate = |text| base64url::decode(text).filter(|c| c.len() == 32);
        let both = [coordinate(&self.x)?, coordinate(&self.y)?].concat();
        let is_one = self.kty == "EC" && self.crv == "P-256";
        both.try_into().ok().filter(|_| is_one)
    }
}

impl Shown {
    /// `None`: it is not of the one form that is taken.
    pub fn read(token: &str) -> Option<Self> {
        if token.len() > MAX_TOKEN {
            return None;
        }
        let (signed, signature) = token.rsplit_once('.')?;
        let (header, claims) = signed.split_once('.')?;
        let header: Header = part(header)?;
        if header.alg != "ES256" || header.typ != "dbsc+jwt" {
            return None;
        }
        // One that shows a key that is none is not taken for one that shows none.
        let key = match &header.jwk {
            Some(jwk) => Some(jwk.key()?),
            None => None,
        };
        Some(Self {
            signed: signed.to_owned(),
            signature: base64url::decode(signature)?,
            key,
            claims: part(claims)?,
        })
    }

    /// Whether it answers the offer with this hash, and the challenge of that offer.
    pub fn answers_offer(&self, sha256: &str) -> bool {
        let offer = self.claims.authorization.as_deref().unwrap_or_default();
        let offer = torngat_pki::hex_sha256(offer.as_bytes());
        torngat_pki::digest_eq(&offer, sha256) && torngat_pki::digest_eq(&self.claims.jti, sha256)
    }

    /// The new key that it shows, if it is signed with it.
    pub fn new_key(&self) -> Option<BrowserKey> {
        self.key.filter(|key| self.is_signed_by(key))
    }

    pub fn is_signed_by(&self, key: &BrowserKey) -> bool {
        // aws-lc-rs refuses a point that is not on the curve.
        let point = [&[0x04], &key[..]].concat();
        let key = ParsedPublicKey::new(&ECDSA_P256_SHA256_FIXED, &point);
        key.is_ok_and(|key| {
            key.verify_sig(self.signed.as_bytes(), &self.signature)
                .is_ok()
        })
    }

    /// The challenge that it answers.
    pub fn challenge(&self) -> &str {
        &self.claims.jti
    }
}

fn part<T: DeserializeOwned>(text: &str) -> Option<T> {
    let json = Zeroizing::new(base64url::decode(text)?);
    // serde would read an array too, as the fields in their order.
    let is_object = json.starts_with(b"{");
    serde_json::from_slice(&json).ok().filter(|_| is_object)
}

/// So that no other use of such a code could hold here, nor one of the two for the other.
#[derive(Clone, Copy)]
enum Kind {
    Challenge,
    Pass,
}

impl Kind {
    const fn domain(self) -> &'static [u8] {
        match self {
            Self::Challenge => b"torngat/dbsc/challenge/v1\0",
            Self::Pass => b"torngat/dbsc/pass/v1\0",
        }
    }
}

/// The secret of one session, by which its challenges and passes are made and known again.
pub struct PassSecret(hmac::Key);

impl PassSecret {
    pub fn new(secret: &[u8; 32]) -> Self {
        Self(hmac::Key::new(hmac::HMAC_SHA256, secret))
    }

    /// A new challenge, good for [`CHALLENGE_LIFETIME`].
    pub fn challenge(&self, now: OffsetDateTime) -> String {
        self.made(Kind::Challenge, now + CHALLENGE_LIFETIME)
    }

    /// A new pass, good for [`PASS_LIFETIME`].
    pub fn pass(&self, now: OffsetDateTime) -> Zeroizing<String> {
        Zeroizing::new(self.made(Kind::Pass, now + PASS_LIFETIME))
    }

    pub fn is_challenge(&self, text: &str, now: OffsetDateTime) -> bool {
        self.holds(Kind::Challenge, text, now)
    }

    pub fn is_pass(&self, text: &str, now: OffsetDateTime) -> bool {
        self.holds(Kind::Pass, text, now)
    }

    fn made(&self, kind: Kind, until: OffsetDateTime) -> String {
        let until = until.unix_timestamp().to_string();
        let tag = hmac::sign(&self.0, &[kind.domain(), until.as_bytes()].concat());
        format!("{until}.{}", base64url::encode(tag))
    }

    fn holds(&self, kind: Kind, text: &str, now: OffsetDateTime) -> bool {
        let Some((until, tag)) = text.split_once('.') else {
            return false;
        };
        let Some(tag) = base64url::decode(tag) else {
            return false;
        };
        let signed = [kind.domain(), until.as_bytes()].concat();
        if hmac::verify(&self.0, &signed, &tag).is_err() {
            return false;
        }
        // One that claims more was made by a clock that is far ahead: it would be good for as long.
        let latest = (now + CHALLENGE_LIFETIME).unix_timestamp();
        let until = until.parse::<i64>();
        until.is_ok_and(|until| now.unix_timestamp() < until && until <= latest)
    }
}

shows_nothing!(Offer, Shown, PassSecret);

#[cfg(test)]
#[path = "tests/browser.rs"]
#[allow(clippy::unwrap_used)]
mod tests;

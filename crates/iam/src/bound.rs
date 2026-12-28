//! What a browser's session is bound to: a key that the browser keeps ("Device Bound Session
//! Credentials"), in three steps. *Offered*: the sign-in's answer had an offer. *Registered*: the browser
//! answered it with its key. *Bound*: it showed a pass, which it gets with that key alone, and from then on
//! the session's cookie needs one beside it. No step is taken back, and no key is changed for another.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use zeroize::{Zeroize, Zeroizing};

use crate::Format;
use crate::session::{present, present_time};

/// Of a session, what it is bound to: at-rest format, where the object of a browser has a version of its
/// own.
#[derive(Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(crate) enum BoundKey {
    Nothing,
    Browser(Box<BoundBrowser>),
    /// Of a service's visit, its key. Else something that nothing enforces.
    Other(Value),
}

impl<'de> Deserialize<'de> for BoundKey {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match Value::deserialize(d)? {
            Value::Null => Self::Nothing,
            // Not of an array, which serde would read too, as the fields in their order.
            Value::Object(fields) => {
                let read = serde_json::from_value(Value::Object(fields.clone()));
                read.map_or(Self::Other(Value::Object(fields)), Self::Browser)
            }
            other => Self::Other(other),
        })
    }
}

impl BoundKey {
    pub(crate) fn text(&self) -> Option<&str> {
        match self {
            Self::Other(key) => key.as_str(),
            Self::Nothing | Self::Browser(_) => None,
        }
    }

    /// Whether it is a browser's in one of the three steps, whole.
    pub(crate) fn is_a_browser_s(&self) -> bool {
        matches!(self, Self::Browser(browser) if browser.is_whole())
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Kind {
    Browser,
}

/// The binding of one session, version 1.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BoundBrowser {
    v: Format,
    kind: Kind,
    /// Of the offer, which is in the sign-in's answer alone. In hex, as all here.
    offer_sha256: String,
    #[serde(with = "time::serde::rfc3339")]
    offer_until: OffsetDateTime,
    /// The browser's public key of P-256: its two coordinates.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    key: Option<String>,
    /// What the session's challenges and passes are checked with. In the clear: whoever has it makes passes
    /// of this session, which are worth nothing without the session's own secret.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pass_secret: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "present_time"
    )]
    bound_time: Option<OffsetDateTime>,
}

impl BoundBrowser {
    pub(crate) fn offered(offer_sha256: &str, offer_until: OffsetDateTime) -> Self {
        Self {
            v: Format,
            kind: Kind::Browser,
            offer_sha256: offer_sha256.to_owned(),
            offer_until,
            key: None,
            pass_secret: None,
            bound_time: None,
        }
    }

    /// The next step; `None`: it is not the one after this.
    pub(crate) fn registered(&self, key: &[u8; 64], pass_secret: &[u8; 32]) -> Option<Self> {
        self.key.is_none().then(|| {
            let mut registered = self.clone();
            registered.key = Some(torngat_pki::hex(key));
            registered.pass_secret = Some(torngat_pki::hex(pass_secret));
            registered
        })
    }

    /// The last step; `None`: it is not the one after this.
    pub(crate) fn bound(&self, now: OffsetDateTime) -> Option<Self> {
        (self.key.is_some() && self.bound_time.is_none()).then(|| {
            let mut bound = self.clone();
            bound.bound_time = Some(now);
            bound
        })
    }

    fn is_whole(&self) -> bool {
        let is_hex = |text: &Option<String>| match text {
            Some(text) => torngat_pki::unhex::<32>(text).is_some(),
            None => true,
        };
        torngat_pki::unhex::<32>(&self.offer_sha256).is_some()
            && self.key.is_some() == self.pass_secret.is_some()
            && self.key.is_some() == self.key().is_some()
            && is_hex(&self.pass_secret)
            && (self.bound_time.is_none() || self.key.is_some())
    }

    /// The hash of the offer, in hex.
    pub fn offer_sha256(&self) -> &str {
        &self.offer_sha256
    }

    /// Until when the offer can be answered.
    pub fn offer_until(&self) -> OffsetDateTime {
        self.offer_until
    }

    /// Once it is registered.
    pub fn key(&self) -> Option<[u8; 64]> {
        torngat_pki::unhex(self.key.as_deref()?)
    }

    /// Once it is registered.
    pub fn pass_secret(&self) -> Option<Zeroizing<[u8; 32]>> {
        torngat_pki::unhex(self.pass_secret.as_deref()?).map(Zeroizing::new)
    }

    /// Since when the session's cookie needs a pass beside it; `None`: it does not.
    pub fn bound_time(&self) -> Option<OffsetDateTime> {
        self.bound_time
    }
}

impl Drop for BoundBrowser {
    fn drop(&mut self) {
        self.pass_secret.zeroize();
    }
}

/// Nothing but the step.
impl fmt::Debug for BoundBrowser {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("BoundBrowser")
            .field("is_registered", &self.key.is_some())
            .field("is_bound", &self.bound_time.is_some())
            .finish_non_exhaustive()
    }
}

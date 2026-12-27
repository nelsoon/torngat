//! A provider's key set (a JWK set, RFC 7517), and which of its keys are used.

use std::collections::BTreeMap;
use std::fmt;

use aws_lc_rs::signature::ParsedPublicKey;
use hyper::Uri;

use crate::algorithm::Algorithm;
use crate::fits;
use crate::json::{Json, JsonFault, Object};
use crate::provider::KeySource;

/// Largest key set document.
pub const MAX_KEY_SET_BYTES: usize = 256 << 10;
/// Most keys in one set, the ones not used included.
pub const MAX_KEYS: usize = 32;

/// The members that make a key what it is, of every key type used or to come. Two entries of one
/// key id must agree on them.
const MATERIAL: [&str; 8] = ["kty", "crv", "x", "y", "n", "e", "pub", "k"];

/// The usable public keys of a provider, each with the one algorithm it is used for.
pub struct KeySet {
    pub(crate) source: KeySource,
    keys: Vec<Key>,
    unnamed: usize,
    /// Where the provider exchanges a code, from the discovery document that named this set, if it
    /// takes the client's secret in the form. A set that was only parsed has none.
    pub(crate) token_endpoint: Option<Uri>,
}

pub(crate) struct Key {
    kid: String,
    pub(crate) algorithm: Algorithm,
    pub(crate) public: ParsedPublicKey,
}

/// Why a whole key set is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum KeySetError {
    #[error("the key set is larger than {MAX_KEY_SET_BYTES} bytes")]
    TooLarge,
    #[error("the document is not a key set")]
    Malformed,
    #[error("the key set has a name twice in one object")]
    NameTwice,
    #[error("the key set has more than {MAX_KEYS} keys")]
    TooManyKeys,
    #[error("the key set has two different keys with one key id")]
    KeyIdTwice,
}

impl KeySet {
    /// Reads the key set that `source` gave. A key that cannot be used (another type, use or
    /// algorithm, too weak, its private half in any entry, no key id) is skipped, so the set may
    /// come out empty.
    pub fn parse(source: KeySource, document: &[u8]) -> Result<Self, KeySetError> {
        if document.len() > MAX_KEY_SET_BYTES {
            return Err(KeySetError::TooLarge);
        }
        let document = Object::parse(document).map_err(|fault| match fault {
            JsonFault::Malformed => KeySetError::Malformed,
            JsonFault::NameTwice => KeySetError::NameTwice,
        })?;
        let Some(Json::List(entries)) = document.get("keys") else {
            return Err(KeySetError::Malformed);
        };
        if entries.len() > MAX_KEYS {
            return Err(KeySetError::TooManyKeys);
        }
        let entries: Vec<_> = entries
            .iter()
            .map(|entry| match entry {
                Json::Object(entry) => Ok((entry, MATERIAL.map(|name| entry.get(name)))),
                _ => Err(KeySetError::Malformed),
            })
            .collect::<Result<_, _>>()?;
        // `d` (EC, RSA) and `priv` (AKP, RFC 9964) are the private half: whoever read the set can
        // sign, so no entry of that key is used.
        let published = |key| {
            entries.iter().any(|(entry, material)| {
                material == key && (entry.get("d").is_some() || entry.get("priv").is_some())
            })
        };
        let mut set = Self {
            source,
            keys: Vec::new(),
            unnamed: 0,
            token_endpoint: None,
        };
        let mut seen = BTreeMap::new();
        for (entry, material) in &entries {
            let kid = entry.text("kid").filter(|kid| fits(kid));
            if let Some(kid) = kid
                && *seen.entry(kid).or_insert(material) != material
            {
                return Err(KeySetError::KeyIdTwice);
            }
            if published(material) {
                continue;
            }
            let Some((algorithm, public)) = usable(entry) else {
                continue;
            };
            match kid {
                None => set.unnamed += 1,
                // The same key listed twice.
                Some(kid) if set.get(kid).is_some() => {}
                Some(kid) => set.keys.push(Key {
                    kid: kid.to_owned(),
                    algorithm,
                    public,
                }),
            }
        }
        Ok(set)
    }

    /// How many keys can be used.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// How many keys were skipped only because they have no key id of 1 to 255 bytes.
    pub fn unnamed(&self) -> usize {
        self.unnamed
    }

    /// Whether the provider exchanges a code of a client with a secret in a way that is spoken here:
    /// its document names a token endpoint that a request may go to, and `client_secret_post` among
    /// the ways in which that takes a secret.
    pub fn exchanges_codes(&self) -> bool {
        self.token_endpoint.is_some()
    }

    pub(crate) fn get(&self, kid: &str) -> Option<&Key> {
        self.keys.iter().find(|key| key.kid == kid)
    }
}

impl fmt::Debug for KeySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeySet")
            .field("usable", &self.keys.len())
            .field("unnamed", &self.unnamed)
            .finish()
    }
}

/// The key, if it is a public key for signatures that an accepted algorithm takes.
fn usable(entry: &Object) -> Option<(Algorithm, ParsedPublicKey)> {
    let for_signatures = entry
        .get("use")
        .is_none_or(|used| used.text() == Some("sig"));
    let verifies = entry.get("key_ops").is_none_or(
        |ops| matches!(ops, Json::List(ops) if ops.iter().any(|op| op.text() == Some("verify"))),
    );
    if !for_signatures || !verifies {
        return None;
    }
    Algorithm::of_key(entry)
}

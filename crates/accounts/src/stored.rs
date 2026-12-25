//! What is stored of a passkey: our own form, with its version. It holds all that a check needs, so
//! the library that checks can be replaced and nobody enrols again.

use serde::{Deserialize, Deserializer, Serialize, de::Error as _};

use crate::base64url;

pub(crate) const VERSION: u32 = 1;

/// A passkey of an account. No secret: the private key never leaves the device.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Passkey {
    #[serde(deserialize_with = "version")]
    pub(crate) version: u32,
    #[serde(with = "base64url")]
    pub(crate) credential_id: Vec<u8>,
    #[serde(deserialize_with = "whole")]
    pub(crate) key: Key,
    pub(crate) counter: u32,
    pub(crate) backup_eligible: bool,
    pub(crate) backed_up: bool,
}

shows_nothing!(Passkey);

impl Passkey {
    pub fn credential_id(&self) -> &[u8] {
        &self.credential_id
    }

    /// The device may copy the passkey to others (a synced passkey). It never changes.
    pub fn backup_eligible(&self) -> bool {
        self.backup_eligible
    }

    /// It was copied, as of the last sign-in.
    pub fn backed_up(&self) -> bool {
        self.backed_up
    }
}

fn version<'de, D: Deserializer<'de>>(d: D) -> Result<u32, D::Error> {
    match u32::deserialize(d)? {
        VERSION => Ok(VERSION),
        _ => Err(D::Error::custom("a passkey of an unknown version")),
    }
}

fn whole<'de, D: Deserializer<'de>>(d: D) -> Result<Key, D::Error> {
    let key = Key::deserialize(d)?;
    match key.is_whole() {
        true => Ok(key),
        false => Err(D::Error::custom("a passkey whose key is damaged")),
    }
}

/// A public key and the one algorithm it is used with.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "algorithm", deny_unknown_fields)]
pub(crate) enum Key {
    /// ECDSA on P-256 with SHA-256; the point's coordinates, 32 bytes each.
    #[serde(rename = "ES256")]
    Es256 {
        #[serde(with = "base64url")]
        x: Vec<u8>,
        #[serde(with = "base64url")]
        y: Vec<u8>,
    },
    /// RSASSA-PKCS1-v1_5 with SHA-256; a modulus of 2,048 bits, an exponent of 3 bytes (the
    /// library takes no other size).
    #[serde(rename = "RS256")]
    Rs256 {
        #[serde(with = "base64url")]
        n: Vec<u8>,
        #[serde(with = "base64url")]
        e: Vec<u8>,
    },
}

impl Key {
    /// Of its algorithm's shape. That a point is on the curve is the library's check, at each use.
    pub(crate) fn is_whole(&self) -> bool {
        let odd = |n: &[u8]| n.last().is_some_and(|b| b & 1 == 1);
        match self {
            Self::Es256 { x, y } => x.len() == 32 && y.len() == 32,
            Self::Rs256 { n, e } => {
                n.len() == 256 && n[0] >= 0x80 && odd(n) && e.len() == 3 && e[0] != 0 && odd(e)
            }
        }
    }
}

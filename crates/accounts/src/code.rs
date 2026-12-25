//! The one-time code with which somebody enrols a passkey.
//!
//! Text form: `torngate1.<id>.<secret>`
//! - `id`: 8 random bytes (16 hex), the lookup key; not secret.
//! - `secret`: 32 random bytes (64 hex). Only its SHA-256 is stored.

use torngat_pki::{PkiError, digest_eq, hex, hex_sha256, random, unhex};
use zeroize::Zeroizing;

const PREFIX: &str = "torngate1";

/// A code as it is handed out. The secret leaves this type through [`EnrolmentCode::encode`] alone.
pub struct EnrolmentCode {
    id: String,
    secret: Zeroizing<[u8; 32]>,
}

shows_nothing!(EnrolmentCode);

impl EnrolmentCode {
    /// Default and longest time a code can be used.
    pub const DEFAULT_TTL: time::Duration = time::Duration::hours(24);
    pub const MAX_TTL: time::Duration = time::Duration::days(7);

    pub fn generate() -> Result<Self, PkiError> {
        Ok(Self {
            id: hex(&random::<8>()?),
            secret: Zeroizing::new(random()?),
        })
    }

    pub fn id(&self) -> &str {
        &self.id
    }

    /// The text for the person who enrols.
    pub fn encode(&self) -> Zeroizing<String> {
        let secret = Zeroizing::new(hex(&*self.secret));
        Zeroizing::new([PREFIX, &self.id, &secret].join("."))
    }

    pub fn parse(text: &str) -> Option<Self> {
        let mut parts = text.trim().split('.');
        let (Some(PREFIX), Some(id), Some(secret), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return None;
        };
        unhex::<8>(id)?;
        Some(Self {
            id: id.to_owned(),
            secret: Zeroizing::new(unhex(secret)?),
        })
    }

    /// What is stored of the secret.
    pub fn hash(&self) -> String {
        hex_sha256(&*self.secret)
    }

    /// Whether this is the code whose hash was stored. In constant time.
    pub fn matches(&self, stored_hash: &str) -> bool {
        digest_eq(&self.hash(), stored_hash)
    }
}

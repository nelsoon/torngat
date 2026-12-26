//! The one-time code with which somebody enrols a passkey.
//!
//! Text form: `torngate1.<id>.<secret>`
//! - `id`: 8 random bytes (16 hex), the lookup key; not secret.
//! - `secret`: 32 random bytes (64 hex), stored nowhere.
//!
//! What is stored is a chain of two hashes (Lamport, CACM 24(11), 1981; as in RFC 2289): the *answer*
//! is the SHA-256 of the secret, the *lock* the SHA-256 of the answer. The lock is stored when the code
//! is made, the answer once it was used: it shows whoever has the lock that the code was there, and
//! gives the code to nobody.

use torngat_pki::{PkiError, digest_eq, hex, hex_sha256, random, unhex};
use zeroize::Zeroizing;

const PREFIX: &str = "torngate1";

/// A code as it is handed out. The secret leaves this type through [`EnrolmentCode::encode`] alone.
pub struct EnrolmentCode {
    id: String,
    secret: Zeroizing<[u8; 32]>,
}

shows_nothing!(EnrolmentCode);

/// The hash of an answer, of its text.
fn lock_of(answer: &str) -> String {
    hex_sha256(answer.as_bytes())
}

/// Whether `answer` is the one that `lock` waits for. In constant time.
pub(crate) fn answers(answer: &str, lock: &str) -> bool {
    digest_eq(&lock_of(answer), lock)
}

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

    /// What is stored once the code was used. Before that it is as good as the code.
    pub(crate) fn answer(&self) -> Zeroizing<String> {
        Zeroizing::new(hex_sha256(&*self.secret))
    }

    /// What is stored when the code is made.
    pub(crate) fn lock(&self) -> String {
        lock_of(&self.answer())
    }

    /// Whether this is the code whose lock was stored. In constant time.
    pub(crate) fn matches(&self, lock: &str) -> bool {
        answers(&self.answer(), lock)
    }
}

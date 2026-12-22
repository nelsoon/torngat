//! Sign-in with an OpenID Connect provider: the checks of its key set and of its ID tokens.
//!
//! A stranger's bytes reach this code before anything else of the API looks at them. So it does no
//! I/O, reads no clock (the time is an argument), bounds every input before it parses it, and names
//! nothing of a token in an error or a `Debug`. The signatures are verified by aws-lc-rs; the
//! parsing and the rules are our own (owner's decision, Q637 a).
//!
//! The steps are types, so that none can be skipped:
//!
//! 1. [`Unverified::parse`]: a token's form. What comes back shows nothing of its content.
//! 2. [`Unverified::vouched_by`]: whether a provider's record fits the token.
//! 3. [`Unverified::verify`]: the same check again, then the signature by one of its keys.
//! 4. [`Signed::check`]: the times, the subject and the groups. Only its [`Identity`] names anyone.
//!
//! There is no name, key form or code for `none` or for a symmetric algorithm ([`Algorithm`]).
//!
//! Stated limit: an access token that carries no mark of its kind (neither the header's `typ` nor
//! a claim `typ`) and names the same audience is not told apart from an ID token.

#![forbid(unsafe_code)]

mod algorithm;
mod json;
mod keys;
mod provider;
mod refusal;
mod token;

pub use algorithm::Algorithm;
pub use keys::{KeySet, KeySetError, MAX_KEY_SET_BYTES, MAX_KEYS};
pub use provider::{Provider, SubjectClaim};
pub use refusal::Refusal;
pub use token::{
    Identity, LEEWAY, MAX_AUDIENCES, MAX_GROUPS, MAX_HEADER_BYTES, MAX_TOKEN_BYTES, Signed,
    Unverified,
};

/// Longest key id, subject and group name, in bytes.
pub const MAX_NAME_BYTES: usize = 255;

fn fits(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
}

/// Base64url without padding, strictly: no padding, no blank, no bit set past the last byte.
fn base64url(text: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

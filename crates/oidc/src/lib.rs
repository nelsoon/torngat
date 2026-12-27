//! Sign-in with an OpenID Connect provider: the checks of its key set and of its ID tokens, and the
//! fetch of the key set ([`ProviderKeys`]), and the exchange of a code for an ID token at a provider
//! that asks our client for a secret ([`ProviderKeys::id_token`]).
//!
//! A stranger's bytes reach this code before anything else of the API looks at them. So the
//! checks do no I/O, read no clock (the time is an argument), bound every input before they parse it, and name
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
//! Stated limit: a token is known for a person's sign-in by its audience alone. An access token that
//! carries no mark of its kind (neither the header's `typ` nor a claim `typ`) passes when it has the
//! same issuer and names one of the record's audiences. So does the token of a CI job, and client
//! ids made for signing in alone do not stop it: the job's author chooses the audience and can name
//! that very client id. It passes as its own subject (at GitLab `project_path:...`), so only the
//! lack of a grant stops it; and where the record's `groups_claim` is one that CI tokens carry too
//! (`groups_direct`), it has those groups.

#![forbid(unsafe_code)]

mod algorithm;
mod code;
mod fetch;
mod held;
mod json;
mod keys;
mod provider;
mod refusal;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
mod token;

pub use algorithm::Algorithm;
pub use code::{Code, CodeError, IdToken};
pub use held::{ProviderKeys, Record};
pub use keys::{KeySet, KeySetError, MAX_KEY_SET_BYTES, MAX_KEYS};
pub use provider::{KeySource, Provider, SubjectClaim};
pub use refusal::Refusal;
pub use token::{
    Identity, LEEWAY, MAX_AUDIENCES, MAX_GROUPS, MAX_HEADER_BYTES, MAX_TOKEN_BYTES, Signed,
    SubjectKey, Unverified,
};

/// Longest key id, subject and group name, in bytes.
pub const MAX_NAME_BYTES: usize = 255;

fn fits(name: &str) -> bool {
    (1..=MAX_NAME_BYTES).contains(&name.len())
}

/// Whether `name` can stand for a person or a group: of a fit length, and with nothing hidden in it.
fn is_name(name: &str) -> bool {
    fits(name) && !name.contains(torngat_api::is_hidden)
}

/// Base64url without padding, strictly: no padding, no blank, no bit set past the last byte.
fn base64url(text: impl AsRef<[u8]>) -> Option<Vec<u8>> {
    use base64::Engine as _;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(text)
        .ok()
}

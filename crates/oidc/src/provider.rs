//! What the checks need of a provider's record.

use time::{Duration, OffsetDateTime};

use crate::algorithm::Algorithm;

/// A provider, as its record says. The record's own rules are its type's; here every value fails
/// closed: an empty list accepts nothing, a negative age makes every token too old.
#[derive(Clone, Debug)]
pub struct Provider {
    /// Compared with `iss` byte for byte.
    pub issuer: String,
    /// The client ids accepted in `aud`.
    pub audiences: Vec<String>,
    pub algorithms: Vec<Algorithm>,
    pub subject_claim: SubjectClaim,
    /// The top-level claim that lists the groups; `None`: no groups are read.
    pub groups_claim: Option<String>,
    /// How long after its `iat` a token is accepted, whatever its `exp`.
    pub max_token_age: Duration,
    /// Tokens issued before it are refused.
    pub tokens_not_before: Option<OffsetDateTime>,
    /// Every token is refused.
    pub disabled: bool,
}

/// The claim that names a person (Q636 b): these two, never one a person can edit.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SubjectClaim {
    #[default]
    Sub,
    /// Microsoft Entra ID's object id: the same person for every client, where its `sub` is not.
    /// It names a person within one directory, so the issuer must be that directory's own.
    Oid,
}

impl SubjectClaim {
    /// The claim's name in a token.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Sub => "sub",
            Self::Oid => "oid",
        }
    }
}

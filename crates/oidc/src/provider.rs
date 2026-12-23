//! What the checks need of a provider's record.

use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::algorithm::Algorithm;

/// A provider, as its record says. The record's own rules are its type's; here every value fails
/// closed: an empty list accepts nothing, a negative age makes every token too old.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Provider {
    /// The keys this record vouches for: a set read for another source verifies nothing.
    pub key_source: KeySource,
    /// Compared with `iss` byte for byte.
    pub issuer: String,
    /// The client ids accepted in `aud`: ones made for signing in here, and nothing else.
    pub audiences: Vec<String>,
    pub algorithms: Vec<Algorithm>,
    pub subject_claim: SubjectClaim,
    /// The top-level claim that lists the groups; `None`: no groups are read.
    pub groups_claim: Option<String>,
    /// How long after its `iat` a token is accepted, whatever its `exp`.
    pub max_token_age: Duration,
    /// Tokens issued before it, by the provider's clock, are refused.
    pub tokens_not_before: Option<OffsetDateTime>,
    /// Every token is refused.
    pub disabled: bool,
}

/// Where a key set comes from: a provider's record, by its uid, and the generation of its keys. A
/// change that must throw the held keys away is a new generation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KeySource {
    pub(crate) provider: Uuid,
    pub(crate) generation: u64,
}

impl KeySource {
    pub const fn new(provider: Uuid, generation: u64) -> Self {
        Self {
            provider,
            generation,
        }
    }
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

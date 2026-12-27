//! Why a token is refused.

/// Why a token is refused: for the log, and for the API to choose its answer by. It holds nothing
/// of the token.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, thiserror::Error)]
pub enum Refusal {
    // Of the token's form (`Unverified::parse`).
    #[error("the token, or its header, is too long")]
    TooLong,
    #[error("the token is not three parts of base64url without padding")]
    NotAToken,
    #[error("the token's header or claims are not a JSON object")]
    NotJson,
    #[error("the token has a name twice in one object")]
    NameTwice,
    #[error("the token has a critical header")]
    CriticalHeader,
    #[error("the token is not an ID token by its type")]
    TokenType,
    #[error("the token is a logout token")]
    LogoutToken,
    #[error("the token's algorithm is not one that can be verified")]
    Algorithm,
    #[error("the token names no key")]
    NoKeyId,

    // Of the provider it names (`Unverified::vouched_by`).
    #[error("the token is of another issuer")]
    Issuer,
    #[error("the token is for another audience")]
    Audience,
    #[error("the token was asked for by another client")]
    AuthorizedParty,
    #[error("the provider is disabled")]
    ProviderDisabled,
    #[error("the provider's record does not accept the token's algorithm")]
    AlgorithmNotAccepted,

    // Of its key and signature (`Unverified::verify`).
    /// No fault of the token: the caller holds other keys than the record's.
    #[error("the keys held are not those of the provider's record")]
    KeysOfAnotherSource,
    /// The issuer and the audience fit: the provider may have begun to sign with a new key.
    #[error("the token names a key that is not held")]
    UnknownKey,
    #[error("the token's algorithm is not its key's")]
    KeyAlgorithm,
    /// Also from `Unverified::parse`, before any provider is matched: a signature of another length
    /// than its algorithm's.
    #[error("the token's signature does not hold")]
    Signature,

    // Of a token its provider signed (`Signed::check`).
    #[error("the token's times are missing or not whole seconds")]
    BadTimes,
    #[error("the token has expired")]
    TokenExpired,
    #[error("the token is from the future")]
    TokenFromTheFuture,
    #[error("the token is older than the provider's record allows")]
    TokenTooOld,
    #[error("the token was issued before the provider's sessions were ended")]
    SignedOut,
    #[error(
        "the token does not name a person by the claim that the provider's record says: Microsoft \
         Entra ID puts `oid` in it only for the scope `profile`"
    )]
    NoSubject,
    #[error("the token's groups are not a list of names")]
    BadGroups,
    #[error("the token lists too many groups")]
    TooManyGroups,
    #[error(
        "the token does not hold the person's groups, only a mark that they are elsewhere: have the \
         identity provider send only the groups that are assigned to this application"
    )]
    GroupsNotInToken,
}

impl Refusal {
    /// The reason its sender may be told. `None`: the one answer without a reason, as for every
    /// refusal before the signature held.
    pub const fn public_reason(self) -> Option<&'static str> {
        match self {
            Self::TokenExpired => Some("TOKEN_EXPIRED"),
            Self::TokenFromTheFuture => Some("TOKEN_FROM_THE_FUTURE"),
            Self::TokenTooOld => Some("TOKEN_TOO_OLD"),
            Self::SignedOut => Some("SIGNED_OUT"),
            Self::NoSubject => Some("NO_SUBJECT"),
            Self::BadGroups => Some("BAD_GROUPS"),
            Self::TooManyGroups => Some("TOO_MANY_GROUPS"),
            Self::GroupsNotInToken => Some("GROUPS_NOT_IN_TOKEN"),
            _ => None,
        }
    }
}

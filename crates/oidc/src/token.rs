//! An ID token's checks, in their order.

use std::fmt;

use time::{Duration, OffsetDateTime};
use torngat_api::identity::Groups;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::algorithm::Algorithm;
use crate::json::{Json, JsonFault, Object};
use crate::keys::KeySet;
use crate::provider::Provider;
use crate::refusal::Refusal;
use crate::{base64url, fits, is_name};

/// Longest token. An ML-DSA-87 signature alone is 6.2 kB of it.
pub const MAX_TOKEN_BYTES: usize = 16 << 10;
/// Longest header, as sent (base64url).
pub const MAX_HEADER_BYTES: usize = 1 << 10;
/// Most entries of a token's `aud`.
pub const MAX_AUDIENCES: usize = 8;
/// Most groups of one token; one more refuses it.
pub const MAX_GROUPS: usize = 256;
/// How far the provider's clock and ours may differ.
pub const LEEWAY: Duration = Duration::seconds(60);

/// The parts of a JWS in its compact form (RFC 7515, 7.1).
struct Compact<'t> {
    /// The header and the claims as received: what the signature is over.
    signed: &'t [u8],
    header: Object,
    claims: Vec<u8>,
    /// Erased when dropped: without it the rest is no credential.
    signature: Zeroizing<Vec<u8>>,
}

impl<'t> Compact<'t> {
    fn parse(token: &'t [u8]) -> Result<Self, Refusal> {
        if token.len() > MAX_TOKEN_BYTES {
            return Err(Refusal::TooLong);
        }
        let mut parts = token.split(|byte| *byte == b'.');
        let (Some(header), Some(claims), Some(signature), None) =
            (parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(Refusal::NotAToken);
        };
        if header.len() > MAX_HEADER_BYTES {
            return Err(Refusal::TooLong);
        }
        let decode = |part: &[u8]| {
            base64url(part)
                .filter(|bytes| !bytes.is_empty())
                .ok_or(Refusal::NotAToken)
        };
        Ok(Self {
            signed: &token[..header.len() + 1 + claims.len()],
            header: object(&decode(header)?)?,
            claims: decode(claims)?,
            signature: Zeroizing::new(decode(signature)?),
        })
    }
}

fn object(bytes: &[u8]) -> Result<Object, Refusal> {
    Object::parse(bytes).map_err(|fault| match fault {
        JsonFault::Malformed => Refusal::NotJson,
        JsonFault::NameTwice => Refusal::NameTwice,
    })
}

/// A token whose form is right and whose content nobody vouches for: it can be checked and nothing
/// else, so that no unverified claim can be read by mistake.
pub struct Unverified<'t> {
    signed: &'t [u8],
    signature: Zeroizing<Vec<u8>>,
    claims: Object,
    algorithm: Algorithm,
    kid: String,
}

impl fmt::Debug for Unverified<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Unverified(..)")
    }
}

impl<'t> Unverified<'t> {
    /// Reads a token's form: its size, its parts, its JSON, and what kind of token it says it is.
    /// The header's `jwk`, `jku`, `x5c` and `x5u` are never read.
    pub fn parse(token: &'t [u8]) -> Result<Self, Refusal> {
        let token = Compact::parse(token)?;
        let claims = object(&token.claims)?;
        if token.header.get("crit").is_some() {
            return Err(Refusal::CriticalHeader);
        }
        // An access token says `at+jwt` in its header (RFC 9068) or, at Keycloak, whose headers all
        // say `JWT`, `Bearer` in a claim `typ`, where an ID token says `ID`.
        let says = |object: &Object, typ| {
            object
                .get("typ")
                .is_none_or(|value| value.text() == Some(typ))
        };
        if !says(&token.header, "JWT") || !says(&claims, "ID") {
            return Err(Refusal::TokenType);
        }
        if claims.get("events").is_some() {
            return Err(Refusal::LogoutToken);
        }
        let algorithm = token
            .header
            .text("alg")
            .and_then(Algorithm::from_name)
            .ok_or(Refusal::Algorithm)?;
        let kid = token
            .header
            .text("kid")
            .filter(|kid| fits(kid))
            .ok_or(Refusal::NoKeyId)?
            .to_owned();
        if !algorithm.may_sign_with(token.signature.len()) {
            return Err(Refusal::Signature);
        }
        Ok(Self {
            signed: token.signed,
            signature: token.signature,
            claims,
            algorithm,
            kid,
        })
    }

    /// Whether the token names the person `sub`, as a renewed one must name that of the first one
    /// (OpenID Connect Core, 12.2). Of one provider, and it proves nothing.
    pub fn is_of(&self, sub: &str) -> bool {
        self.claims.text("sub") == Some(sub)
    }

    /// Whether the token says that this provider issued it, for one of its audiences, with an
    /// algorithm it accepts. It chooses the provider and proves nothing.
    pub fn vouched_by(&self, provider: &Provider) -> Result<(), Refusal> {
        if self.claims.text("iss") != Some(&provider.issuer) {
            return Err(Refusal::Issuer);
        }
        let ours = |value: &Json| {
            value
                .text()
                .is_some_and(|client| provider.audiences.iter().any(|ours| ours == client))
        };
        let (accepted, several) = match self.claims.get("aud") {
            Some(Json::List(list)) => (
                list.len() <= MAX_AUDIENCES
                    && list.iter().all(|value| value.text().is_some())
                    && list.iter().any(ours),
                list.len() > 1,
            ),
            Some(one) => (ours(one), false),
            None => (false, false),
        };
        if !accepted {
            return Err(Refusal::Audience);
        }
        if !self.claims.get("azp").map_or(!several, ours) {
            return Err(Refusal::AuthorizedParty);
        }
        if provider.disabled {
            return Err(Refusal::ProviderDisabled);
        }
        if !provider.algorithms.contains(&self.algorithm) {
            return Err(Refusal::AlgorithmNotAccepted);
        }
        Ok(())
    }

    /// Checks [`Self::vouched_by`], then that `keys` are of the record's source, then the signature by
    /// the one the token names. When the provider's record has changed since, call it again
    /// with the new one: what comes back keeps to the record given here.
    pub fn verify<'a>(
        &'a self,
        provider: &'a Provider,
        keys: &KeySet,
    ) -> Result<Signed<'a>, Refusal> {
        self.vouched_by(provider)?;
        if keys.source != provider.key_source {
            return Err(Refusal::KeysOfAnotherSource);
        }
        let key = keys.get(&self.kid).ok_or(Refusal::UnknownKey)?;
        if key.algorithm != self.algorithm {
            return Err(Refusal::KeyAlgorithm);
        }
        key.public
            .verify_sig(self.signed, &self.signature)
            .map_err(|_| Refusal::Signature)?;
        Ok(Signed {
            claims: &self.claims,
            provider,
        })
    }
}

/// A token its provider signed. It may be expired, or name nobody: only [`Signed::check`] gives an
/// [`Identity`].
pub struct Signed<'a> {
    claims: &'a Object,
    provider: &'a Provider,
}

impl fmt::Debug for Signed<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Signed(..)")
    }
}

impl Signed<'_> {
    /// What to count this token's failures by.
    pub fn subject_to_count(&self) -> SubjectKey {
        SubjectKey {
            provider: self.provider.key_source.provider,
            subject: self.subject().map(str::to_owned),
        }
    }

    /// Whether the token is of the sign-in that was asked for with `nonce` (OpenID Connect Core,
    /// 3.1.3.7), for the client that asked. The API is given no nonce to compare.
    pub fn has_nonce(&self, nonce: &str) -> bool {
        self.claims.text("nonce") == Some(nonce)
    }

    /// Whether its `nonce` begins with `prefix`: which program's sign-in it is of, as that program marks
    /// its own.
    pub fn has_nonce_of(&self, prefix: &str) -> bool {
        self.nonce_after(prefix).is_some()
    }

    /// What follows `prefix` in its `nonce`, if that begins with it.
    pub fn nonce_after(&self, prefix: &str) -> Option<&str> {
        self.claims.text("nonce")?.strip_prefix(prefix)
    }

    /// Whether the provider made it for the client `client`: its `azp`, or its one audience where it has
    /// none ([`Unverified::vouched_by`] took no other without it).
    pub fn is_for(&self, client: &str) -> bool {
        let of = self.claims.get("azp").or_else(|| self.claims.get("aud"));
        match of {
            Some(Json::List(list)) => matches!(&list[..], [one] if one.text() == Some(client)),
            Some(one) => one.text() == Some(client),
            None => false,
        }
    }

    /// What the provider calls the person, to be shown to them beside the subject. Many providers let
    /// people choose it, so it decides nothing.
    pub fn shown_name(&self) -> Option<&str> {
        ["preferred_username", "email", "name"]
            .into_iter()
            .filter_map(|claim| self.claims.text(claim))
            .find(|name| is_name(name))
    }

    fn subject(&self) -> Option<&str> {
        self.claims
            .text(self.provider.subject_claim.name())
            .filter(|subject| is_name(subject))
    }

    /// Checks the times at `now`, the subject and the groups.
    pub fn check(&self, now: OffsetDateTime) -> Result<Identity, Refusal> {
        let until = self.until(now)?;
        let subject = self.subject().ok_or(Refusal::NoSubject)?;
        Ok(Identity {
            provider: self.provider.key_source.provider,
            subject: subject.to_owned(),
            groups: self.groups()?,
            issued: self.time("iat")?.ok_or(Refusal::BadTimes)?,
            until,
        })
    }

    /// The time a claim holds, if the token has the claim: whole seconds since 1970, to year 9999.
    fn time(&self, name: &str) -> Result<Option<OffsetDateTime>, Refusal> {
        let time = |claim: &Json| match claim {
            Json::Integer(at) => OffsetDateTime::from_unix_timestamp(*at).ok(),
            _ => None,
        };
        self.claims
            .get(name)
            .map(|claim| time(claim).ok_or(Refusal::BadTimes))
            .transpose()
    }

    /// When access by this token ends, once its times hold at `now`. The leeway is added to neither
    /// the greatest age nor `tokens_not_before`. Both go by the token's `iat`, so by the provider's
    /// clock: one that is ahead (by [`LEEWAY`] at most) makes a token last longer by as much, and
    /// lets one issued just before `tokens_not_before` pass.
    fn until(&self, now: OffsetDateTime) -> Result<OffsetDateTime, Refusal> {
        let expires = self.time("exp")?.ok_or(Refusal::BadTimes)?;
        let issued = self.time("iat")?.ok_or(Refusal::BadTimes)?;
        let not_before = self.time("nbf")?;
        if now >= expires.saturating_add(LEEWAY) {
            return Err(Refusal::TokenExpired);
        }
        let latest = now.saturating_add(LEEWAY);
        if issued > latest || not_before.is_some_and(|at| at > latest) {
            return Err(Refusal::TokenFromTheFuture);
        }
        let too_old_after = issued.saturating_add(self.provider.max_token_age);
        if now > too_old_after {
            return Err(Refusal::TokenTooOld);
        }
        let sessions_from = self.provider.tokens_not_before;
        if sessions_from.is_some_and(|from| issued < from) {
            return Err(Refusal::SignedOut);
        }
        Ok(expires.min(too_old_after))
    }

    fn groups(&self) -> Result<Groups, Refusal> {
        let Some(name) = self.provider.groups_claim.as_deref() else {
            return Ok(Groups::NotStated);
        };
        if self.groups_are_elsewhere(name) {
            return Err(Refusal::GroupsNotInToken);
        }
        let groups = match self.claims.get(name) {
            None => return Ok(Groups::NotStated),
            Some(Json::List(groups)) => groups,
            Some(_) => return Err(Refusal::BadGroups),
        };
        if groups.len() > MAX_GROUPS {
            return Err(Refusal::TooManyGroups);
        }
        groups
            .iter()
            .map(|group| {
                group
                    .text()
                    .filter(|group| is_name(group))
                    .map(str::to_owned)
            })
            .collect::<Option<_>>()
            .map(Groups::Stated)
            .ok_or(Refusal::BadGroups)
    }

    /// Microsoft Entra ID, for a person in more than 200 groups, sends no `groups` but names it in
    /// `_claim_names` (OpenID Connect Core, 5.6.2), or sends `hasgroups`. Read as "no groups", it
    /// would drop what a rule says of a group. Where the record reads another claim, those two marks
    /// count only when the token lacks that claim; a mark on the claim itself always does.
    fn groups_are_elsewhere(&self, name: &str) -> bool {
        let (own, groups) = match self.claims.get("_claim_names") {
            None => (false, false),
            Some(Json::Object(names)) => (names.get(name).is_some(), names.get("groups").is_some()),
            Some(_) => (true, true),
        };
        let marked = !matches!(self.claims.get("hasgroups"), None | Some(Json::False));
        own || (groups || marked) && (name == "groups" || self.claims.get(name).is_none())
    }
}

/// Whose failures to count: a provider's subject, or all its tokens that name none. It is not who
/// the caller is, for the times are not checked, so it can be compared and nothing else.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct SubjectKey {
    provider: Uuid,
    subject: Option<String>,
}

impl fmt::Debug for SubjectKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SubjectKey(..)")
    }
}

/// Who a token that passed every check is for. Only this crate makes one.
#[derive(Clone)]
pub struct Identity {
    provider: Uuid,
    subject: String,
    groups: Groups,
    issued: OffsetDateTime,
    until: OffsetDateTime,
}

impl Identity {
    /// The uid of the provider's record.
    pub fn provider(&self) -> Uuid {
        self.provider
    }

    /// The value of the record's `subject_claim`: with the provider, who the caller is.
    pub fn subject(&self) -> &str {
        &self.subject
    }

    /// The groups, as the token lists them, or that it says nothing of them.
    pub fn groups(&self) -> &Groups {
        &self.groups
    }

    /// The token's `iat`, by the provider's clock: up to [`LEEWAY`] ahead.
    pub fn issued(&self) -> OffsetDateTime {
        self.issued
    }

    /// The earlier of the token's `exp`, and its `iat` plus the record's greatest age. Up to
    /// [`LEEWAY`] in the past when the token has just expired.
    pub fn until(&self) -> OffsetDateTime {
        self.until
    }
}

impl fmt::Debug for Identity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Identity(..)")
    }
}

#[cfg(test)]
mod tests;

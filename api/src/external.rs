//! What an organization says of another one: whether it lets that one's people in, and its own out to
//! it.
//!
//! People of an organization come into another only while both say so: the one they come to lets them
//! in, and their own lets them out. Each says its half alone. That alone gives nobody anything there:
//! a role does. Service accounts are to come by the same agreement, each trusted by itself.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::tenancy::SYSTEM_ORGANIZATION;
use crate::{Etag, Name};

/// Most organizations whose people one organization lets in.
pub const MAX_INBOUND: usize = 32;
/// Most organizations that one organization lets its people out to.
pub const MAX_OUTBOUND: usize = 1024;

/// Why an organization cannot say this of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ExternalError {
    #[error("inbound_access and outbound_access are both false: delete it instead")]
    Neither,
    #[error("an organization lets in and out people of others, not its own")]
    Itself,
    #[error(
        "neither the platform nor the platform's own organization, {SYSTEM_ORGANIZATION}, has such an agreement"
    )]
    System,
}

/// The body of the `PUT`. It replaces what was said before, or is the first that is said; the same again
/// changes nothing. What is said of a name that no organization has yet waits for the one that gets it.
/// While the organization is suspended it is refused, also to end one direction alone: only the `DELETE`,
/// which ends both, is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PutExternalAgreementRequest {
    /// Whether the other organization's people may come into this one, and later its service accounts
    /// that are trusted here one by one.
    pub inbound_access: bool,
    /// Whether this organization's people may go to the other one, and later its service accounts.
    pub outbound_access: bool,
    /// Of what is there now, as it was read: refused if it has changed since. Absent: whatever is
    /// there, if anything is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
}

impl PutExternalAgreementRequest {
    /// Checks what `org` would say of `other`. Whether there is such an organization is not told.
    pub fn validate_between(&self, org: &Name, other: &Name) -> Result<(), ExternalError> {
        if !self.inbound_access && !self.outbound_access {
            return Err(ExternalError::Neither);
        }
        two_customers(org, other)
    }
}

/// Checks that one of `org` and `other` can let the other's people in: they are two, and neither is the
/// platform's own.
pub(crate) fn two_customers(org: &Name, other: &Name) -> Result<(), ExternalError> {
    if org == other {
        return Err(ExternalError::Itself);
    }
    if [org, other]
        .iter()
        .any(|n| n.as_str() == SYSTEM_ORGANIZATION)
    {
        return Err(ExternalError::System);
    }
    Ok(())
}

/// Whether the other organization says its half too.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum AgreementState {
    /// Both say so.
    Agreed,
    /// The other does not say so. The same whether it did not yet, no longer does, was deleted or was
    /// never there.
    Waiting,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// What an organization says of another one, and whether that one agrees.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ExternalAgreement {
    /// The other organization's name.
    pub name: Name,
    /// Whether its people may come into this one. Absent, as `outbound_access` is, when what is stored cannot
    /// be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_access: Option<bool>,
    /// Whether this organization's people may go there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_access: Option<bool>,
    /// Whether the other one lets its people out to this one. Only with `inbound_access`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inbound_state: Option<AgreementState>,
    /// Whether the other one lets this one's people in. Only with `outbound_access`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub outbound_state: Option<AgreementState>,
    pub etag: Etag,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub update_time: Option<OffsetDateTime>,
    /// What is stored cannot be read: it lets nobody in or out until it is set again or deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// Most organizations that the service accounts of one organization may be allowed into, all of its
/// accounts together: one that two of them are is counted twice.
pub const MAX_ACCOUNTS_OUTBOUND: usize = 1024;

/// What says for which organization a service account acts, beside the account's name: the platform makes
/// it, another one for each organization, and it is no secret.
///
/// A program that acts for many customers holds one key for all of them. A customer that names another
/// one's service account to it has another external ID than that one, and so does not get in there.
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize)]
#[serde(transparent)]
pub struct ExternalId(String);

impl ExternalId {
    /// How many digits it has: 16 random bytes.
    pub const LEN: usize = 32;

    pub fn new(s: impl Into<String>) -> Result<Self, NotExternalId> {
        let s = s.into();
        let digits = s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'));
        if s.len() != Self::LEN || !digits {
            return Err(NotExternalId);
        }
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl<'de> Deserialize<'de> for ExternalId {
    fn deserialize<D: serde::Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

/// A text is no external ID.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an external ID is {} digits, 0-9 and a-f", ExternalId::LEN)]
pub struct NotExternalId;

/// The body of the `PUT` that allows a service account into another organization: `{}`. The platform makes
/// the external ID. When the account is allowed there already nothing changes, and the external ID stays.
///
/// What is allowed for a name that no organization has yet waits for the one that gets it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AllowExternalRequest {
    /// Of what is there now, as it was read: refused if it has changed since. Absent: whatever is
    /// there, if anything is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
}

impl AllowExternalRequest {
    /// Checks that a service account of `org` can be allowed into `other`. Whether there is such an
    /// organization is not told.
    pub fn validate_between(org: &Name, other: &Name) -> Result<(), ExternalError> {
        two_customers(org, other)
    }
}

/// The body of the `POST` that makes a new external ID: the one before is over. The other organization
/// needs the new one.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NewExternalIdRequest {
    /// Of what is there now, as it was read: refused if it has changed since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
}

/// Another organization that a service account may act in: that is what its own organization says of it.
///
/// By itself it gives nothing. The other organization is to trust the account too, with this external ID,
/// and both have to agree (`externalOrganizations`). The account then gets a session there
/// (`POST /v1/orgs/{org}/sessions:impersonate`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AllowedExternal {
    /// The other organization's name.
    pub name: Name,
    /// For that organization's administrator, who gives it when they trust the account. Absent when
    /// what is stored cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub external_id: Option<ExternalId>,
    pub etag: Etag,
    /// When the external ID was made.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub external_id_time: Option<OffsetDateTime>,
    /// What is stored cannot be read: it allows nothing until the account is allowed there again, or it
    /// is deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// Most service accounts of other organizations that one service account may trust.
pub const MAX_ACCOUNT_TRUSTS: usize = 4;

/// The body of the `PUT` that makes a service account trust one of another organization. The same again
/// changes nothing; another external ID takes the place of the one before.
///
/// Refused, with one text for every reason, unless both organizations have agreed that the other's people
/// may come here (`externalOrganizations`) and the other one has allowed its service account in here with
/// this external ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TrustAccountRequest {
    /// As the other organization's administrator gave it.
    pub external_id: ExternalId,
    /// Of this organization's service account, as it was read: refused if it has changed since. Send it:
    /// without it, a request that arrives late makes a trust again that somebody has ended meanwhile.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
}

impl TrustAccountRequest {
    /// Checks that a service account of `org` can trust one of `other`. Whether there is such an
    /// organization is not told.
    pub fn validate_between(org: &Name, other: &Name) -> Result<(), ExternalError> {
        two_customers(org, other)
    }
}

/// A service account of another organization that a service account trusts.
///
/// It says who may come to act as this service account, with what the roles given to it allow and nothing
/// more. By itself it lets nobody in: both organizations have to agree (`externalOrganizations`), and the
/// other one has to allow its account in here with this external ID.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AccountTrust {
    /// The other organization's name.
    pub organization: Name,
    /// Its service account's name.
    pub account: Name,
    pub external_id: ExternalId,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn read(body: Value) -> Result<PutExternalAgreementRequest, serde_json::Error> {
        serde_json::from_value(body)
    }

    /// Neither side is the organization itself nor the platform's own, and something is said.
    #[test]
    fn what_an_organization_can_say_of_another() {
        let name = |n: &str| Name::new(n).unwrap();
        let says = |inbound_access, outbound_access, org: &str, other: &str| {
            let asked =
                read(json!({"inbound_access": inbound_access, "outbound_access": outbound_access}))
                    .unwrap();
            asked.validate_between(&name(org), &name(other))
        };
        for (inbound_access, outbound_access) in [(true, false), (false, true), (true, true)] {
            let says = |org, other| says(inbound_access, outbound_access, org, other);
            assert_eq!(says("acme", "partner"), Ok(()));
            assert_eq!(says("acme", "acme"), Err(ExternalError::Itself));
            assert_eq!(says("acme", "system"), Err(ExternalError::System));
            assert_eq!(says("system", "acme"), Err(ExternalError::System));
        }
        let nothing = says(false, false, "acme", "partner");
        assert_eq!(nothing, Err(ExternalError::Neither));
    }

    /// Both halves are said, so that one left out is not taken for either; and a field that is not
    /// known is not passed over.
    #[test]
    fn an_agreement_is_said_whole() {
        for bad in [
            json!({}),
            json!({"inbound_access": true}),
            json!({"outbound_access": true}),
            json!({"inbound_access": true, "outbound_access": null}),
            json!({"inbound_access": true, "outbound_access": false, "organization": "partner"}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    /// Other texts are none: the server makes each, so one of another form was typed wrong.
    #[test]
    fn a_reference_is_read_only_as_one() {
        let one = "0123456789abcdef".repeat(2);
        let read = ExternalId::new(one.clone()).unwrap();
        assert_eq!(read.as_str(), one);
        assert_eq!(json!(read), json!(one));
        let again: ExternalId = serde_json::from_value(json!(one)).unwrap();
        assert_eq!(again, read);
        for bad in [
            String::new(),
            one[1..].to_owned(),
            format!("{one}0"),
            one.to_uppercase(),
            one.replace('0', "g"),
            one.replace('0', " "),
            "é".repeat(16),
        ] {
            assert_eq!(ExternalId::new(bad.clone()), Err(NotExternalId));
            assert!(serde_json::from_value::<ExternalId>(json!(bad)).is_err());
        }
    }

    /// Nothing but the etag is a client's to say: a reference least of all.
    #[test]
    fn who_allows_an_account_chooses_no_reference() {
        let one = "0123456789abcdef".repeat(2);
        let asked = |body: Value| serde_json::from_value::<AllowExternalRequest>(body).is_ok();
        let anew = |body: Value| serde_json::from_value::<NewExternalIdRequest>(body).is_ok();
        for (body, good) in [
            (json!({}), true),
            (json!({"etag": "x"}), true),
            (json!({"reference": one}), false),
            (json!({"external_id": one}), false),
            (json!({"name": "partner"}), false),
        ] {
            assert_eq!((asked(body.clone()), anew(body)), (good, good));
        }
    }

    #[test]
    fn a_state_of_a_later_release_is_read() {
        let state: AgreementState = serde_json::from_value(json!("paused")).unwrap();
        assert_eq!(state, AgreementState::Other);
    }
}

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
pub const MAX_LET_IN: usize = 32;
/// Most organizations that one organization lets its people out to.
pub const MAX_LET_OUT: usize = 1024;

/// Why an organization cannot say this of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum OutsideError {
    #[error("lets_in and lets_out are both false: delete it instead")]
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
/// While the organization is frozen it is refused, also to end one direction alone: only the `DELETE`,
/// which ends both, is not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PutOutsideAgreementRequest {
    /// Whether the other organization's people may come into this one, and later its service accounts
    /// that are trusted here one by one.
    pub lets_in: bool,
    /// Whether this organization's people may go to the other one, and later its service accounts.
    pub lets_out: bool,
    /// Of what is there now, as it was read: refused if it has changed since. Absent: whatever is
    /// there, if anything is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
}

impl PutOutsideAgreementRequest {
    /// Checks what `org` would say of `other`. Whether there is such an organization is not told.
    pub fn validate_between(&self, org: &Name, other: &Name) -> Result<(), OutsideError> {
        if !self.lets_in && !self.lets_out {
            return Err(OutsideError::Neither);
        }
        two_customers(org, other)
    }
}

/// Checks that one of `org` and `other` can let the other's people in: they are two, and neither is the
/// platform's own.
pub(crate) fn two_customers(org: &Name, other: &Name) -> Result<(), OutsideError> {
    if org == other {
        return Err(OutsideError::Itself);
    }
    if [org, other]
        .iter()
        .any(|n| n.as_str() == SYSTEM_ORGANIZATION)
    {
        return Err(OutsideError::System);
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
pub struct OutsideAgreement {
    /// The other organization's name.
    pub name: Name,
    /// Whether its people may come into this one. Absent, as `lets_out` is, when what is stored cannot
    /// be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lets_in: Option<bool>,
    /// Whether this organization's people may go there.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lets_out: Option<bool>,
    /// Whether the other one lets its people out to this one. Only with `lets_in`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub in_state: Option<AgreementState>,
    /// Whether the other one lets this one's people in. Only with `lets_out`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub out_state: Option<AgreementState>,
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

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn read(body: Value) -> Result<PutOutsideAgreementRequest, serde_json::Error> {
        serde_json::from_value(body)
    }

    /// Neither side is the organization itself nor the platform's own, and something is said.
    #[test]
    fn what_an_organization_can_say_of_another() {
        let name = |n: &str| Name::new(n).unwrap();
        let says = |lets_in, lets_out, org: &str, other: &str| {
            let asked = read(json!({"lets_in": lets_in, "lets_out": lets_out})).unwrap();
            asked.validate_between(&name(org), &name(other))
        };
        for (lets_in, lets_out) in [(true, false), (false, true), (true, true)] {
            let says = |org, other| says(lets_in, lets_out, org, other);
            assert_eq!(says("acme", "partner"), Ok(()));
            assert_eq!(says("acme", "acme"), Err(OutsideError::Itself));
            assert_eq!(says("acme", "system"), Err(OutsideError::System));
            assert_eq!(says("system", "acme"), Err(OutsideError::System));
        }
        let nothing = says(false, false, "acme", "partner");
        assert_eq!(nothing, Err(OutsideError::Neither));
    }

    /// Both halves are said, so that one left out is not taken for either; and a field that is not
    /// known is not passed over.
    #[test]
    fn an_agreement_is_said_whole() {
        for bad in [
            json!({}),
            json!({"lets_in": true}),
            json!({"lets_out": true}),
            json!({"lets_in": true, "lets_out": null}),
            json!({"lets_in": true, "lets_out": false, "organization": "partner"}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }

    #[test]
    fn a_state_of_a_later_release_is_read() {
        let state: AgreementState = serde_json::from_value(json!("paused")).unwrap();
        assert_eq!(state, AgreementState::Other);
    }
}

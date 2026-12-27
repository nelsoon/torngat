//! What the platform's operator does so that somebody can administer an organization: its first
//! administrator (`POST /v1/platform/organizations/{org}:setup`), and one more for an organization
//! that lost its administrators (`POST /v1/platform/organizations/{org}:recover`). Each names a user
//! of an identity provider of the organization.

use serde::{Deserialize, Serialize};

use crate::Etag;
use crate::iam::{Identity, MAX_PRINCIPAL_ID_LEN, RoleBinding, present, valid_principal_id};
use crate::identity::IdentityProviderSpec;
use crate::view::IdentityProviderView;

/// Body of `POST /v1/platform/organizations/{org}:setup`. The organization must be empty: no identity
/// provider, no role binding on it, no project, no service account, no agreement with another
/// organization, no emergency account. Sent again, it is answered as the first time; with other content
/// it is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SetUpOrganization {
    /// Who gets the role `admin` on the organization. `provider` is the name that the provider below
    /// gets.
    pub user: Identity,
    /// The organization's first identity provider. Not disabled.
    pub identity_provider: IdentityProviderSpec,
}

/// Body of `POST /v1/platform/organizations/{org}:recover`: the user gets the role `admin`, whatever
/// the organization has. Sent again, it changes nothing more.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RecoverOrganization {
    /// Who gets the role `admin` on the organization. `provider` names one that it has, or the one
    /// that this makes.
    pub user: Identity,
    /// The provider to make, when the organization has none of that name. One that it has must be as
    /// this says, but for `disabled`.
    #[cfg_attr(feature = "schema", schemars(with = "IdentityProviderSpec"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub identity_provider: Option<IdentityProviderSpec>,
    /// Of a provider that is disabled, its `metadata.etag` as it was read: it is enabled. Without it
    /// a disabled one refuses the request, as whoever stopped it may have had a reason.
    #[cfg_attr(feature = "schema", schemars(with = "Etag"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub identity_provider_etag: Option<Etag>,
}

/// The answer to both: the provider and the role binding as they are now.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OrganizationAdministrator {
    pub identity_provider: IdentityProviderView,
    pub role_binding: RoleBinding,
}

/// What is wrong with a request that names an administrator. No message repeats a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AdministratorError {
    #[error("user.provider_uid and user.organization_uid are set by the server")]
    ServerSet,
    #[error("user.organization: the administrator is a person of the organization itself")]
    Outside,
    #[error(
        "user.id must be 1 to {MAX_PRINCIPAL_ID_LEN} bytes, without control or hidden characters"
    )]
    UserId,
    #[error("identity_provider.disabled: nobody could sign in with it")]
    Disabled,
}

fn checked(
    user: &Identity,
    provider: Option<&IdentityProviderSpec>,
) -> Result<(), AdministratorError> {
    if user.provider_uid.or(user.organization_uid).is_some() {
        return Err(AdministratorError::ServerSet);
    }
    if user.organization.is_some() {
        return Err(AdministratorError::Outside);
    }
    if !valid_principal_id(&user.id) {
        return Err(AdministratorError::UserId);
    }
    if provider.is_some_and(|p| p.disabled) {
        return Err(AdministratorError::Disabled);
    }
    Ok(())
}

impl SetUpOrganization {
    /// The provider's spec has checks of its own ([`IdentityProviderSpec::validate`]).
    pub fn validate(&self) -> Result<(), AdministratorError> {
        checked(&self.user, Some(&self.identity_provider))
    }
}

impl RecoverOrganization {
    /// As [`SetUpOrganization::validate`].
    pub fn validate(&self) -> Result<(), AdministratorError> {
        checked(&self.user, self.identity_provider.as_ref())
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn setup(user: Value, provider: Value) -> Option<Result<(), AdministratorError>> {
        let body = json!({"user": user, "identity_provider": provider});
        let read = serde_json::from_value::<SetUpOrganization>(body.clone()).ok();
        let also = serde_json::from_value::<RecoverOrganization>(body).ok();
        let (read, also) = (read.map(|r| r.validate()), also.map(|r| r.validate()));
        assert_eq!(read, also);
        read
    }

    /// The first administrator is a person: the body has no place for a group or a service account.
    #[test]
    fn an_administrator_is_named_as_a_user_alone() {
        let ann = json!({"provider": "corp", "id": "ann"});
        let corp = json!({"issuer": "https://idp.example", "audiences": ["a"]});
        assert_eq!(setup(ann.clone(), corp.clone()), Some(Ok(())));
        for (field, value) in [
            ("kind", json!("group")),
            ("kind", json!("user")),
            ("owner", json!({"kind": "platform"})),
        ] {
            let mut who = ann.clone();
            who[field] = value;
            assert_eq!(setup(who, corp.clone()), None, "{field}");
        }
        let long = "x".repeat(MAX_PRINCIPAL_ID_LEN + 1);
        for id in ["", "a\u{200b}n", long.as_str()] {
            let who = json!({"provider": "corp", "id": id});
            let said = setup(who, corp.clone()).unwrap();
            assert_eq!(said, Err(AdministratorError::UserId), "{id:?}");
        }
        let mut with_uid = ann.clone();
        with_uid["provider_uid"] = json!(uuid::Uuid::from_u128(1));
        let said = setup(with_uid, corp.clone()).unwrap();
        assert_eq!(said, Err(AdministratorError::ServerSet));
        for (field, value, error) in [
            (
                "organization",
                json!("partner"),
                AdministratorError::Outside,
            ),
            (
                "organization_uid",
                json!(uuid::Uuid::from_u128(1)),
                AdministratorError::ServerSet,
            ),
        ] {
            let mut who = ann.clone();
            who[field] = value;
            let said = setup(who, corp.clone()).unwrap();
            assert_eq!(said, Err(error), "{field}");
        }
        let mut stopped = corp;
        stopped["disabled"] = json!(true);
        assert_eq!(setup(ann, stopped), Some(Err(AdministratorError::Disabled)));
    }

    #[test]
    fn a_recovery_takes_no_null() {
        for field in ["identity_provider", "identity_provider_etag"] {
            let mut body = json!({"user": {"provider": "corp", "id": "ann"}});
            assert!(serde_json::from_value::<RecoverOrganization>(body.clone()).is_ok());
            body[field] = Value::Null;
            assert!(serde_json::from_value::<RecoverOrganization>(body).is_err());
        }
    }
}

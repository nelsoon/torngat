//! An organization's local users: people whose account the organization keeps here itself, with no identity
//! provider, and who sign in with a passkey.
//!
//! A user is created by an administrator (`POST /v1/orgs/{org}/users?user_id=`), and the answer has a code,
//! shown this once, with which the user enrols their first passkey. Role bindings, deny rules and
//! eligibilities name a user by the provider `local` and their uid.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::emergency::{MAX_CODE_TTL_SECONDS, MIN_CODE_TTL_SECONDS, NewEmergencyCode};
use crate::{Etag, Name};

/// Local users of one organization, those that are disabled too.
pub const MAX_USERS_PER_ORGANIZATION: usize = 256;
/// The reason in the refusal of a change that the organization's emergency account alone makes.
pub const EMERGENCY_ACCOUNT_ONLY: &str = "EMERGENCY_ACCOUNT_ONLY";
/// Longest `display_name` of a user, in bytes.
pub const MAX_USER_DISPLAY_NAME_LEN: usize = 64;

/// What is wrong with such a request. No message repeats a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum UserError {
    #[error(
        "display_name is longer than {MAX_USER_DISPLAY_NAME_LEN} bytes or has control or hidden characters"
    )]
    DisplayName,
    #[error("code_ttl_seconds must be between {MIN_CODE_TTL_SECONDS} and {MAX_CODE_TTL_SECONDS}")]
    CodeTtl,
}

/// What a client says of a user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UserSpec {
    /// A name for people to read, at most 64 bytes.
    #[serde(default)]
    pub display_name: String,
}

impl UserSpec {
    pub fn validate(&self) -> Result<(), UserError> {
        let is_shown = is_shown(&self.display_name);
        is_shown.then_some(()).ok_or(UserError::DisplayName)
    }
}

/// Whether `name` can be the `display_name` of a user, or of a group of them.
pub(crate) fn is_shown(name: &str) -> bool {
    name.len() <= MAX_USER_DISPLAY_NAME_LEN && !name.contains(crate::is_hidden)
}

/// The body that creates a user.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateUserRequest {
    #[serde(default)]
    pub spec: UserSpec,
    /// How long the code for the first passkey can be used, in seconds: 60 to 604800, 86400 if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_ttl_seconds: Option<u64>,
}

impl CreateUserRequest {
    pub fn validate(&self) -> Result<(), UserError> {
        self.spec.validate()?;
        check_ttl(self.code_ttl_seconds)
    }

    pub fn code_ttl(&self) -> time::Duration {
        code(self.code_ttl_seconds).ttl()
    }
}

/// The bounds of a code are the same for every account.
fn code(ttl_seconds: Option<u64>) -> NewEmergencyCode {
    NewEmergencyCode { ttl_seconds }
}

fn check_ttl(seconds: Option<u64>) -> Result<(), UserError> {
    code(seconds).validate().map_err(|_| UserError::CodeTtl)
}

/// The answer to `POST /v1/orgs/{org}/users`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CreateUserResponse {
    pub user: User,
    /// The code with which the user enrols their first passkey, once, until `user.status.code_expire_time`.
    /// Only its hash is stored: it is shown this once. Whoever has it can sign in as the user.
    pub code: String,
}

/// Nothing of the code.
impl fmt::Debug for CreateUserResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateUserResponse")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// The body of `POST .../users/{user}:disable`; none is `{}`. The user signs in no more, all their
/// sessions are over, and a code that was not used is gone. A user who is disabled already stays as they
/// are. It names no version, so that no other change holds it back.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DisableUserRequest {
    /// The caller knows that this is themself, or the only user left who administers the organization.
    /// Without it either is refused, with `WOULD_LOCK_OUT`.
    #[serde(default)]
    pub acknowledge_lock_out: bool,
}

/// The body of `POST .../users/{user}:enable`: the user can sign in again, with the passkeys that they had. No
/// session comes back, and no code.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EnableUserRequest {
    /// The user's `metadata.etag` as it was read. Without it the request is refused: one that comes late
    /// must not undo a `:disable` made since.
    #[serde(default)]
    pub etag: Option<Etag>,
}

/// The body of `POST .../users/{user}:revokeSessions`; none is `{}`. All sessions of the user are over; they
/// can sign in again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RevokeUserSessionsRequest {}

/// The body of `POST .../users/{user}:rename`. The user keeps their uid, and with it their passkeys, their
/// sessions and what role bindings and deny rules say of them. From then on they sign in with the new name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RenameUserRequest {
    /// The new name, which no other local user of the organization has.
    pub name: Name,
    /// The user's `metadata.etag` as it was read: the user is then renamed only if they did not change since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
}

/// The body of `POST .../users/{user}:resetPasskeys`; none is `{}`. The answer has a new code. The passkeys
/// that the user has do not sign in from then on, also if the code is never used; with it the user enrols a
/// new one, which replaces them all. A code that was made before is good for nothing. All sessions of the user are
/// over. A user who is disabled stays so. For somebody else who has the role `admin` on the organization, also
/// under a condition or for a time that is over, only the organization's emergency account can do it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ResetUserPasskeysRequest {
    /// How long the code can be used, in seconds: 60 to 604800, 86400 if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_ttl_seconds: Option<u64>,
    /// The caller knows that this is themself, or the only user left who administers the organization.
    /// Without it either is refused, with `WOULD_LOCK_OUT`.
    #[serde(default)]
    pub acknowledge_lock_out: bool,
}

impl ResetUserPasskeysRequest {
    pub fn validate(&self) -> Result<(), UserError> {
        check_ttl(self.code_ttl_seconds)
    }

    pub fn code_ttl(&self) -> time::Duration {
        code(self.code_ttl_seconds).ttl()
    }
}

/// The answer to `POST .../users/{user}:resetPasskeys`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ResetUserPasskeysResponse {
    pub user: User,
    /// The code with which the user enrols a passkey, once, until `user.status.code_expire_time`. Only its
    /// hash is stored: it is shown this once. Whoever has it can sign in as the user.
    pub code: String,
}

/// Nothing of the code.
impl fmt::Debug for ResetUserPasskeysResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ResetUserPasskeysResponse")
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

/// The body of `POST .../users/{user}:removePasskey`. The last one is not removed. All sessions of the user
/// are over: one could be of that passkey.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RemoveUserPasskeyRequest {
    /// The passkey's, as `status.passkeys` has it.
    pub name: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UserMeta {
    /// Unique among the organization's local users.
    pub name: Name,
    /// Who the user is: role bindings, deny rules and eligibilities name them by it. No other user ever gets it. Absent
    /// when what is stored cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    /// It changes with the user, and not when they sign in or enrol a passkey.
    pub etag: Etag,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub create_time: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum UserState {
    /// No passkey was enrolled yet.
    Invited,
    /// Their passkeys sign in.
    Active,
    /// Nothing signs in until the user is enabled again.
    Disabled,
    /// No passkey signs in: a new code was made and not used yet, or the account cannot be read.
    Reset,
    /// What is stored of the user cannot be read: nothing signs in.
    Unreadable,
}

/// A passkey of a user.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UserPasskey {
    pub name: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use_time: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct UserStatus {
    pub state: UserState,
    /// Until when the newest code can be used, if it was not used.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub code_expire_time: Option<OffsetDateTime>,
    /// Four at most. They sign in only while the user is `active`.
    #[serde(default)]
    pub passkeys: Vec<UserPasskey>,
    /// The groups that the user is in, by their uid, 32 at most.
    #[serde(default)]
    pub groups: Vec<Uuid>,
}

/// A local user of an organization.
///
/// Not an [`crate::Object`]: who somebody is, is their uid and not their name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct User {
    pub metadata: UserMeta,
    /// Absent when what is stored cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<UserSpec>,
    pub status: UserStatus,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn what_a_user_is_created_with() {
        let empty: CreateUserRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, CreateUserRequest::default());
        assert_eq!(empty.validate(), Ok(()));
        assert_eq!(empty.code_ttl(), time::Duration::days(1));
        for (seconds, is_good) in [
            (59, false),
            (60, true),
            (604_800, true),
            (604_801, false),
            (u64::MAX, false),
        ] {
            let asked = CreateUserRequest {
                code_ttl_seconds: Some(seconds),
                ..empty.clone()
            };
            let said = if is_good {
                Ok(())
            } else {
                Err(UserError::CodeTtl)
            };
            assert_eq!(asked.validate(), said, "{seconds}");
        }
        for (display_name, is_good) in [
            ("Marie Tremblay".to_owned(), true),
            ("é".repeat(32), true),
            ("a".repeat(65), false),
            ("a\nb".to_owned(), false),
            // It reads as another name.
            ("ma\u{202E}eir".to_owned(), false),
            ("ma\u{200B}rie".to_owned(), false),
        ] {
            let spec = UserSpec { display_name };
            assert_eq!(spec.validate().is_ok(), is_good, "{spec:?}");
        }
        for unknown in [
            r#"{"name":"marie"}"#,
            r#"{"spec":{"disabled":true}}"#,
            r#"{"code":"x"}"#,
        ] {
            let read = serde_json::from_str::<CreateUserRequest>(unknown);
            assert!(read.is_err(), "{unknown}");
        }
    }

    #[test]
    fn a_user_s_code_is_not_printed() {
        let user = crate::view::samples::user();
        let code = "torngat-secret".to_owned();
        let shown = format!("{:?}", CreateUserResponse { user, code });
        assert!(
            shown.contains("marie") && !shown.contains("secret"),
            "{shown}"
        );
    }
}

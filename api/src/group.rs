//! Groups of an organization's [local users](crate::user).
//!
//! A group has a name, and a uid by which it is known: a group that is created later under the name is another.
//! Its members are local users of the organization. A user is in the groups of now from their next sign-in on:
//! who is put into one, or taken out, is signed out.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::user::MAX_USER_DISPLAY_NAME_LEN;
use crate::{Etag, Name};

/// Groups of local users of one organization. One user is in 32 at most.
pub const MAX_GROUPS_PER_ORGANIZATION: usize = 64;

/// What is wrong with such a request. No message repeats a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum GroupError {
    #[error(
        "display_name is longer than {MAX_USER_DISPLAY_NAME_LEN} bytes or has control or hidden characters"
    )]
    DisplayName,
}

/// What a client says of a group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct GroupSpec {
    /// A name for people to read, at most 64 bytes.
    #[serde(default)]
    pub display_name: String,
}

impl GroupSpec {
    pub fn validate(&self) -> Result<(), GroupError> {
        let is_shown = crate::user::is_shown(&self.display_name);
        is_shown.then_some(()).ok_or(GroupError::DisplayName)
    }
}

/// The body that creates a group.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateGroupRequest {
    #[serde(default)]
    pub spec: GroupSpec,
}

/// The body of `POST .../groups/{group}:rename`. The group keeps its uid and its members.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RenameGroupRequest {
    /// The new name, which no other group of the organization has.
    pub name: Name,
    /// The group's `metadata.etag` as it was read: the group is then renamed only if it did not change since.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
}

/// The body of `POST .../groups/{group}:addMember`. All sessions of the user are over, as a session has the
/// groups of its sign-in. A user who is in the group already stays as they are. Whoever has the role `admin`
/// for a time only adds others, and not themself.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AddGroupMemberRequest {
    /// The local user's name.
    pub user: Name,
}

/// The body of `POST .../groups/{group}:removeMember`. All sessions of the user are over. A user who is not
/// in the group stays as they are.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RemoveGroupMemberRequest {
    /// The local user's name.
    pub user: Name,
    /// The caller knows that nobody would be left who administers the organization. Without it that is refused,
    /// with `WOULD_LOCK_OUT`.
    #[serde(default)]
    pub acknowledge_lock_out: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupMeta {
    /// Unique among the organization's groups of local users.
    pub name: Name,
    /// Which group it is. No other group ever gets it. Absent when what is stored cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    /// It changes with the names of the group, and not with its members.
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

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupStatus {
    /// How many users are in the group, those that are disabled too.
    pub member_count: u32,
}

/// A group of an organization's local users.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Group {
    pub metadata: GroupMeta,
    /// Absent when what is stored cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<GroupSpec>,
    pub status: GroupStatus,
}

/// A local user who is in a group.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct GroupMember {
    pub name: Name,
    pub uid: Uuid,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn what_a_group_is_created_with() {
        let empty: CreateGroupRequest = serde_json::from_str("{}").unwrap();
        assert_eq!(empty, CreateGroupRequest::default());
        for (display_name, is_good) in [
            ("Network team".to_owned(), true),
            ("a".repeat(64), true),
            ("a".repeat(65), false),
            ("a\nb".to_owned(), false),
            // It reads as another name.
            ("ad\u{200B}mins".to_owned(), false),
        ] {
            let spec = GroupSpec { display_name };
            assert_eq!(spec.validate().is_ok(), is_good, "{spec:?}");
        }
        for unknown in [r#"{"name":"ops"}"#, r#"{"spec":{"members":[]}}"#] {
            let read = serde_json::from_str::<CreateGroupRequest>(unknown);
            assert!(read.is_err(), "{unknown}");
        }
        assert!(serde_json::from_str::<AddGroupMemberRequest>("{}").is_err());
        assert!(serde_json::from_str::<RemoveGroupMemberRequest>("{}").is_err());
    }
}

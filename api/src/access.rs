//! Access for a time: who may ask for a role, who approves it, and each request for one.
//!
//! An [`Eligibility`] says who may ask, for which role, where, for how long at most, and who may
//! approve it. It gives nothing by itself. Somebody it names asks ([`AccessRequest`]), one of its approvers
//! approves, and that makes an ordinary role binding that ends at a time
//! ([`crate::iam::Origin::Approval`]). An approver needs no role: to be named is enough.
//!
//! This module has the types of the requests and answers; whether somebody counts, only the server
//! knows.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::deny::NamedUser;
use crate::iam::{
    AccountRef, Identity, Node, NodeKind, Principal, RoleBindingError, RoleBindingStatus, RoleName,
    RoleOwner, present, valid_principal_id,
};
use crate::{Etag, Name};

/// Most eligibilities of an organization, those on its folders and projects among them.
pub const MAX_ELIGIBILITIES_PER_ORGANIZATION: usize = 256;

/// Most requests of an organization's own people that wait for an answer or whose time runs.
pub const MAX_OPEN_ACCESS_REQUESTS: usize = 64;
/// Most of these that one person asked for.
pub const MAX_OPEN_ACCESS_REQUESTS_OF_ONE: usize = 4;
/// Most requests of the platform's support for one organization that wait for an answer or whose time
/// runs, beside those.
pub const MAX_OPEN_SUPPORT_REQUESTS: usize = 8;
/// For how long support asks when it does not say: an hour.
pub const DEFAULT_SUPPORT_SECONDS: u32 = 3600;

// These bound what is stored too: a record beyond one is not read, and a role binding that lasts longer
// gives nothing. To allow less, give the check of a request a limit of its own and leave these.

/// Most approvers that an eligibility names; it has at least one.
pub const MAX_APPROVERS: usize = 8;
/// The shortest time that a role is asked for, in seconds.
pub const MIN_ACCESS_SECONDS: u32 = 300;
/// The longest time that a role is asked for, in seconds: a day.
pub const MAX_ACCESS_SECONDS: u32 = 86_400;
/// Longest reason of a request, in bytes.
pub const MAX_ACCESS_REASON_LEN: usize = 500;
/// Longest reference of a request, in bytes.
pub const MAX_ACCESS_REFERENCE_LEN: usize = 64;

/// What is wrong with an eligibility or a request. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum AccessError {
    #[error("access for a time is on an organization or a project or folder of it")]
    Node,
    #[error(
        "the platform's support has access to the organization or to a project of it, never to a folder"
    )]
    Folder,
    #[error("a time is {MIN_ACCESS_SECONDS} to {MAX_ACCESS_SECONDS} seconds")]
    Seconds,
    #[error("an eligibility names 1 to {MAX_APPROVERS} approvers")]
    ApproverCount,
    #[error("an approver is there twice")]
    ApproverTwice,
    #[error("nobody approves what they ask for themself: name another approver")]
    OwnApprover,
    #[error("a user's or a group's id is not one a provider can give")]
    PrincipalId,
    #[error("only people of the organization itself are eligible, or approve")]
    Guest,
    #[error("provider_uid is set by the server")]
    ServerSet,
    #[error(
        "reason must be 1 to {MAX_ACCESS_REASON_LEN} bytes, not blank, without control or hidden characters"
    )]
    Reason,
    #[error(
        "reference must be 1 to {MAX_ACCESS_REFERENCE_LEN} bytes, not blank, without control or hidden characters"
    )]
    Reference,
    #[error(transparent)]
    Role(#[from] RoleBindingError),
}

/// People of the organization: one of them, or those of a group. Never a service account.
///
/// Stored as it is, whole or not at all: a new field, or a check that takes less, changes what is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Member {
    User(Identity),
    /// Every user of a group, each for themself.
    Group(Identity),
}

impl Member {
    pub fn identity(&self) -> &Identity {
        match self {
            Self::User(who) | Self::Group(who) => who,
        }
    }

    pub fn identity_mut(&mut self) -> &mut Identity {
        match self {
            Self::User(who) | Self::Group(who) => who,
        }
    }
}

/// As a role binding names them.
impl From<Member> for Principal {
    fn from(member: Member) -> Self {
        match member {
            Member::User(who) => Self::User(who),
            Member::Group(who) => Self::Group(who),
        }
    }
}

/// Who may ask for a role, and who may approve it.
///
/// In a request without the uids, which the server sets.
///
/// Stored as it is, whole or not at all: a new field, or a check that takes less, changes what is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EligibilitySpec {
    pub role: RoleName,
    /// Whose role it is; left out for a predefined role.
    #[cfg_attr(feature = "schema", schemars(with = "RoleOwner"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_owner: Option<RoleOwner>,
    /// Set by the server, and refused in a request: the uid of a custom role. One made again under its
    /// name is another, which this does not name.
    #[cfg_attr(feature = "schema", schemars(with = "Uuid"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_uid: Option<Uuid>,
    /// Who may ask. Of a group, each of its users for themself.
    pub principal: Member,
    /// The longest that they may ask for: 300 to 86,400 seconds.
    pub max_seconds: u32,
    /// Who may approve, 1 to 8. Any one of them is enough, and nobody approves what they asked for
    /// themself. They need no role.
    pub approvers: Vec<Member>,
}

impl EligibilitySpec {
    /// Whether an eligibility on `node` can say this: for a request and for what is stored alike.
    pub fn check_on(&self, node: &Node) -> Result<(), AccessError> {
        check_node(node)?;
        match self.role_owner {
            None => self.role.check_on(node.kind())?,
            Some(owner) => owner.check_on(&self.role, node.kind())?,
        }
        check_seconds(self.max_seconds)?;
        if !(1..=MAX_APPROVERS).contains(&self.approvers.len()) {
            return Err(AccessError::ApproverCount);
        }
        check_member(self.principal.identity())?;
        for (i, approver) in self.approvers.iter().enumerate() {
            check_member(approver.identity())?;
            if self.approvers[..i].contains(approver) {
                return Err(AccessError::ApproverTwice);
            }
        }
        Ok(())
    }
}

/// Body of a `POST` on an organization's `eligibilities`. The caller must have every permission of the
/// role there, as to give it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateEligibilityRequest {
    /// The organization itself, or a folder or a project of it.
    pub node: Node,
    pub spec: EligibilitySpec,
}

impl CreateEligibilityRequest {
    /// Whether there is such a role, and such a provider, only the server knows.
    pub fn validate(&self) -> Result<(), AccessError> {
        let mut members = [&self.spec.principal]
            .into_iter()
            .chain(&self.spec.approvers);
        if self.spec.role_uid.is_some() || members.any(|m| m.identity().provider_uid.is_some()) {
            return Err(AccessError::ServerSet);
        }
        self.spec.check_on(&self.node)?;
        // Of a group that approves for itself, one approves what another asks for.
        match (&self.spec.principal, &self.spec.approvers[..]) {
            (Member::User(who), [Member::User(only)]) if who == only => {
                Err(AccessError::OwnApprover)
            }
            _ => Ok(()),
        }
    }
}

/// What the server says of an eligibility beside what was asked: of one that cannot be read, only its
/// id.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EligibilityMeta {
    /// The eligibility's id, in paths too. Never used again.
    ///
    /// A UUID in every one that the server makes; of one that cannot be read, whatever is in its place,
    /// which removes it all the same.
    pub uid: String,
    /// Where the role is.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<Node>,
    /// The uid that the organization, the folder or the project had when it was made: of another one of
    /// the name it says nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<Uuid>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    /// Who made it, as a role binding says who gave the role.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

/// Whether an eligibility counts now. Computed when it is read, never stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EligibilityStatus {
    /// Whether who it names can ask, and why not, as a role binding says it of the same role, place and
    /// people.
    pub principal: RoleBindingStatus,
    /// Whether each approver counts, in the order of the approvers. That somebody is still known to
    /// their identity provider is not said: only the provider knows.
    #[serde(default)]
    pub approvers: Vec<RoleBindingStatus>,
}

/// Who may ask for a role for a time, and who may approve it. By itself it gives nothing.
///
/// It is never changed: it is removed, and another is made. What was approved by it stays to its end.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Eligibility {
    pub metadata: EligibilityMeta,
    /// Absent when what is stored cannot be read; the status then says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<EligibilitySpec>,
    #[serde(default)]
    pub status: EligibilityStatus,
}

/// Whose request it is.
///
/// Stored as it is, but for a word that is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestKind {
    /// Of somebody of the organization, by an eligibility.
    Member,
    /// Of the platform's support.
    Support,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// Who asked, approved or ended.
///
/// A kind that is not known is refused, as a role binding's principal is. Of those here a request is asked
/// by a user or an administrator's key, and answered by a user or the super admin.
///
/// Stored as it is, whole or not at all: a new field, or a check that takes less, changes what is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Actor {
    // Never a person of the platform. Should one ask for support or end it, they get a kind of their own.
    /// A person of the organization, or of another one that has a role in it.
    User(Identity),
    /// The organization's own, of which there is one.
    #[serde(rename = "emergency_account")]
    SuperAdmin {},
    ServiceAccount(AccountRef),
    /// The platform's operator, with an administrator's key.
    AdminKey {
        /// The key's name. Shown, and never used to decide.
        label: Name,
        /// The fingerprint of the public key: `torngatk1-sha256:` and the SHA-256 of its
        /// SubjectPublicKeyInfo, 64 lowercase hex digits.
        fingerprint: String,
    },
}

/// What was asked. It never changes.
///
/// Stored as it is, whole or not at all: a new field, or a check that takes less, changes what is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AskedAccess {
    pub role: RoleName,
    /// Whose role it is; absent for a predefined role.
    #[cfg_attr(feature = "schema", schemars(with = "RoleOwner"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_owner: Option<RoleOwner>,
    /// The uid of a custom role; absent for a predefined one.
    #[cfg_attr(feature = "schema", schemars(with = "Uuid"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_uid: Option<Uuid>,
    pub node: Node,
    /// The uid that the organization, the folder or the project had: another one of the name is not what
    /// was asked for.
    pub node_uid: Uuid,
    /// For how long, from the approval on.
    pub seconds: u32,
}

/// What was approved: as asked or less.
///
/// Stored as it is, whole or not at all: a new field, or a check that takes less, changes what is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApprovedAccess {
    /// Who approved it, as a role binding says who gave the role.
    pub by: String,
    /// The same, for who may read and end it: also when the eligibility that named them is gone.
    pub who: Actor,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    /// Of the owner that was asked, if any.
    pub role: RoleName,
    pub node: Node,
    pub node_uid: Uuid,
    pub seconds: u32,
    /// When the role ends.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub until: OffsetDateTime,
    /// The id of the role binding that the approval made.
    pub binding: Uuid,
}

/// Why a request is over.
///
/// Stored as it is, but for a word that is not known.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum EndCause {
    /// An approver said no.
    Denied,
    /// It was taken back before an answer, by who asked or by somebody else who may end it.
    Cancelled,
    /// Nobody answered in time.
    Unanswered,
    /// The time that was approved is over.
    Expired,
    /// Somebody ended it before its time.
    Ended,
    /// Its role binding was removed.
    BindingRemoved,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

impl EndCause {
    /// Whether it ends what was approved; the others end what still waited.
    pub fn is_after_approval(self) -> bool {
        matches!(self, Self::Expired | Self::Ended | Self::BindingRemoved)
    }

    /// Whether somebody did it; the others come with the time.
    pub fn is_by_somebody(self) -> bool {
        !matches!(self, Self::Unanswered | Self::Expired)
    }
}

/// How a request ended.
///
/// Stored as it is, whole or not at all: a new field, or a check that takes less, changes what is stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndedAccess {
    pub cause: EndCause,
    /// Who did it; absent when it came with the time.
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub by: Option<String>,
    /// The same; there when `by` is.
    #[cfg_attr(feature = "schema", schemars(with = "Actor"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub who: Option<Actor>,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
}

/// Where a request is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum AccessRequestState {
    /// For an answer.
    Pending,
    /// Approved, and its time runs.
    Active,
    /// It gives nothing, or no longer; `ended` says why.
    Ended,
    /// What is stored is not a request that this server writes: it is removed by its id.
    Unreadable,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// A request for a role for a time, with what became of it. Of one that cannot be read, only its id and
/// its state are there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AccessRequest {
    /// The request's id, in paths too. Never used again.
    pub uid: String,
    pub etag: Etag,
    /// Computed when it is read, never stored.
    pub state: AccessRequestState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kind: Option<AccessRequestKind>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asker: Option<Actor>,
    /// The eligibility that a member asked by.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub eligibility: Option<Uuid>,
    /// Why, in the words of who asked.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// What who asked refers to, a ticket's number for example.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<AskedAccess>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub request_time: Option<OffsetDateTime>,
    /// Without an answer by then, it is over.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub answer_by: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<ApprovedAccess>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<EndedAccess>,
    /// The organization's own local users among who asked, who approved and who ended it, as they are now.
    /// Of one of another organization nothing is said, and one whose record cannot be read is left out.
    /// Absent: there is none, or it could not be told.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_users: Vec<NamedUser>,
}

/// Body of a `POST` on an organization's `accessRequests`: somebody asks for the role of an eligibility
/// that names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateAccessRequest {
    /// Its id.
    pub eligibility: Uuid,
    /// A folder or a project in the place that the eligibility is on; left out: that place, with all that is
    /// in it.
    #[cfg_attr(feature = "schema", schemars(with = "Node"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub node: Option<Node>,
    /// For how long; left out: the longest that the eligibility allows.
    #[cfg_attr(feature = "schema", schemars(with = "u32"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub seconds: Option<u32>,
    /// Why, for who approves: 1 to 500 bytes.
    pub reason: String,
    /// A ticket's number for example: at most 64 bytes.
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub reference: Option<String>,
}

impl CreateAccessRequest {
    /// Whether the eligibility allows it, only the server knows.
    pub fn validate(&self) -> Result<(), AccessError> {
        check_words(&self.reason, self.reference.as_deref())?;
        check_part(self.node.as_ref(), self.seconds)
    }
}

/// The role that the platform's support asks for. No other is given to it, and neither gives roles.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SupportRole {
    #[default]
    Viewer,
    Editor,
}

impl SupportRole {
    /// The predefined role of this name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Viewer => "viewer",
            Self::Editor => "editor",
        }
    }
}

/// Body of `POST /v1/platform/organizations/{org}/accessRequests`: the platform's support asks an
/// organization for access. The organization decides.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateSupportRequest {
    /// `viewer` if left out.
    #[serde(default)]
    pub role: SupportRole,
    /// A project of the organization, never a folder; left out: the organization, with all of its projects.
    #[cfg_attr(feature = "schema", schemars(with = "Node"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub node: Option<Node>,
    /// For how long, from the approval on: 300 to 86,400 seconds; an hour if left out.
    #[cfg_attr(feature = "schema", schemars(with = "u32"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub seconds: Option<u32>,
    /// Why, for who approves in the organization: 1 to 500 bytes.
    pub reason: String,
    /// A ticket's number for example: at most 64 bytes.
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub reference: Option<String>,
}

impl CreateSupportRequest {
    pub fn validate(&self) -> Result<(), AccessError> {
        check_words(&self.reason, self.reference.as_deref())?;
        if matches!(self.node, Some(Node::Folder { .. })) {
            return Err(AccessError::Folder);
        }
        check_part(self.node.as_ref(), self.seconds)
    }
}

/// An administrator's key, as the operators read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct AdminKeyRef {
    /// The key's name when it was used.
    pub name: Name,
    pub fingerprint: String,
}

impl AdminKeyRef {
    /// Of nobody of the organization: the operators read of them only that the organization did it.
    fn of(who: Actor) -> Option<Self> {
        match who {
            Actor::AdminKey { label, fingerprint } => Some(Self {
                name: label,
                fingerprint,
            }),
            Actor::User(_) | Actor::SuperAdmin {} | Actor::ServiceAccount(_) => None,
        }
    }
}

/// What an organization approved for the platform's support: as asked or less.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ApprovedSupport {
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub role: RoleName,
    pub node: Node,
    pub node_uid: Uuid,
    pub seconds: u32,
    /// When the access ends.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub until: OffsetDateTime,
}

/// How a request of the platform's support ended.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EndedSupport {
    pub cause: EndCause,
    /// The administrator's key that did it; absent when the organization did, or it came with the time.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<AdminKeyRef>,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
}

/// A request of the platform's support for access to an organization, with what became of it.
///
/// As the operators read it: nobody of the organization is named. Of one that cannot be read, only its id
/// and its state are there.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SupportRequest {
    /// The request's id, in paths too. Never used again.
    pub uid: String,
    pub etag: Etag,
    /// Computed when it is read, never stored.
    pub state: AccessRequestState,
    /// The administrator's key that asked. What is approved is for each of them.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<AdminKeyRef>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reference: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub asked: Option<AskedAccess>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub request_time: Option<OffsetDateTime>,
    /// Without an answer by then, it is over.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub answer_by: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub approved: Option<ApprovedSupport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ended: Option<EndedSupport>,
}

impl From<AccessRequest> for SupportRequest {
    fn from(r: AccessRequest) -> Self {
        let AccessRequest {
            uid,
            etag,
            state,
            kind: _,
            asker,
            eligibility: _,
            reason,
            reference,
            asked,
            request_time,
            answer_by,
            approved,
            ended,
            local_users: _,
        } = r;
        Self {
            uid,
            etag,
            state,
            key: asker.and_then(AdminKeyRef::of),
            reason,
            reference,
            asked,
            request_time,
            answer_by,
            approved: approved.map(|a| ApprovedSupport {
                time: a.time,
                role: a.role,
                node: a.node,
                node_uid: a.node_uid,
                seconds: a.seconds,
                until: a.until,
            }),
            ended: ended.map(|e| EndedSupport {
                cause: e.cause,
                key: e.who.and_then(AdminKeyRef::of),
                time: e.time,
            }),
        }
    }
}

/// Body of `POST /v1/orgs/{org}/accessRequests/{id}:approve`: `{}` approves what was asked, and each
/// field less of it.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ApproveAccessRequest {
    /// A folder or a project in the place that was asked. For the platform's support a project alone.
    #[cfg_attr(feature = "schema", schemars(with = "Node"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub node: Option<Node>,
    /// At most as long as was asked.
    #[cfg_attr(feature = "schema", schemars(with = "u32"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub seconds: Option<u32>,
    /// `viewer` where the platform's support asked for `editor`. No other request is approved with
    /// another role.
    #[cfg_attr(feature = "schema", schemars(with = "SupportRole"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role: Option<SupportRole>,
    /// If given, the request must still be as it was read with this etag, or nothing is approved.
    #[cfg_attr(feature = "schema", schemars(with = "Etag"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub etag: Option<Etag>,
}

impl ApproveAccessRequest {
    /// Whether it is no more than was asked, only the server knows.
    pub fn validate(&self) -> Result<(), AccessError> {
        check_part(self.node.as_ref(), self.seconds)
    }
}

/// Whether `who` can be of the organization itself, whether the server has set the provider's uid or not.
pub fn check_member(who: &Identity) -> Result<(), AccessError> {
    if who.organization.is_some() || who.organization_uid.is_some() {
        return Err(AccessError::Guest);
    }
    if !valid_principal_id(&who.id) {
        return Err(AccessError::PrincipalId);
    }
    Ok(())
}

/// Whether access for a time can be on `node`: for a request and for what is stored alike.
pub fn check_node(node: &Node) -> Result<(), AccessError> {
    match node.kind() {
        NodeKind::Platform => Err(AccessError::Node),
        NodeKind::Organization | NodeKind::Folder | NodeKind::Project => Ok(()),
    }
}

/// Whether a role can be asked for, or given, for this long.
pub fn check_seconds(seconds: u32) -> Result<(), AccessError> {
    if (MIN_ACCESS_SECONDS..=MAX_ACCESS_SECONDS).contains(&seconds) {
        Ok(())
    } else {
        Err(AccessError::Seconds)
    }
}

/// Whether a request can say this for its reason, and what it refers to.
pub fn check_words(reason: &str, reference: Option<&str>) -> Result<(), AccessError> {
    let is_text = |text: &str, max| {
        !text.trim().is_empty() && text.len() <= max && !text.contains(crate::is_hidden)
    };
    if !is_text(reason, MAX_ACCESS_REASON_LEN) {
        return Err(AccessError::Reason);
    }
    if reference.is_some_and(|r| !is_text(r, MAX_ACCESS_REFERENCE_LEN)) {
        return Err(AccessError::Reference);
    }
    Ok(())
}

/// Checks the place and the time that a body names, if it does.
fn check_part(node: Option<&Node>, seconds: Option<u32>) -> Result<(), AccessError> {
    node.map_or(Ok(()), check_node)?;
    seconds.map_or(Ok(()), check_seconds)
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

    fn create(at: &str, value: Value) -> Result<(), AccessError> {
        let mut asked = json!({
            "node": {"kind": "organization", "org": "acme"},
            "spec": {
                "role": "admin",
                "principal": {"kind": "user", "provider": "corp", "id": "ann"},
                "max_seconds": 3600,
                "approvers": [
                    {"kind": "user", "provider": "corp", "id": "bob"},
                    {"kind": "group", "provider": "corp", "id": "leads"},
                ],
            },
        });
        if let Some(there) = asked.pointer_mut(at) {
            *there = value;
        } else {
            let (parent, field) = at.rsplit_once('/').unwrap();
            asked.pointer_mut(parent).unwrap()[field] = value;
        }
        serde_json::from_value::<CreateEligibilityRequest>(asked)
            .unwrap()
            .validate()
    }

    #[test]
    fn what_an_eligibility_s_request_refuses() {
        let user = |id: &str| json!({"kind": "user", "provider": "corp", "id": id});
        let many = |n: usize| (0..n).map(|i| user(&i.to_string())).collect::<Vec<_>>();
        for (at, value) in [
            ("/spec/max_seconds", json!(300)),
            ("/spec/max_seconds", json!(86_400)),
            ("/spec/approvers", json!(many(1))),
            ("/spec/approvers", json!(many(8))),
            // Two of one identifier, of two kinds or two providers, are two.
            (
                "/spec/approvers/1",
                json!({"kind": "group", "provider": "corp", "id": "bob"}),
            ),
            (
                "/spec/approvers/1",
                json!({"kind": "user", "provider": "other", "id": "bob"}),
            ),
            (
                "/node",
                json!({"kind": "project", "org": "acme", "project": "web"}),
            ),
            (
                "/node",
                json!({"kind": "folder", "org": "acme", "folder": "eng"}),
            ),
        ] {
            assert_eq!(create(at, value.clone()), Ok(()), "{at} {value}");
        }
        for (at, value, error) in [
            ("/node", json!({"kind": "platform"}), AccessError::Node),
            ("/spec/max_seconds", json!(299), AccessError::Seconds),
            ("/spec/max_seconds", json!(86_401), AccessError::Seconds),
            ("/spec/approvers", json!([]), AccessError::ApproverCount),
            (
                "/spec/approvers",
                json!(many(9)),
                AccessError::ApproverCount,
            ),
            ("/spec/approvers/1", user("bob"), AccessError::ApproverTwice),
            ("/spec/principal", user(""), AccessError::PrincipalId),
            (
                "/spec/approvers/0",
                user("b\u{200B}ob"),
                AccessError::PrincipalId,
            ),
            (
                "/spec/principal/organization",
                json!("partner"),
                AccessError::Guest,
            ),
            (
                "/spec/approvers/1/organization",
                json!("partner"),
                AccessError::Guest,
            ),
            (
                "/spec/principal/provider_uid",
                json!(UID),
                AccessError::ServerSet,
            ),
            (
                "/spec/approvers/1/provider_uid",
                json!(UID),
                AccessError::ServerSet,
            ),
            ("/spec/role_uid", json!(UID), AccessError::ServerSet),
            (
                "/spec/role",
                json!("platform.admin"),
                AccessError::Role(RoleBindingError::PlatformRole),
            ),
            (
                "/spec/role_owner",
                json!("platform"),
                AccessError::Role(RoleBindingError::PlatformRole),
            ),
        ] {
            assert_eq!(create(at, value.clone()), Err(error), "{at} {value}");
        }
    }

    /// Nobody approves what they ask for themself, so nobody could approve one whose only approver may
    /// ask. With another approver, or of a group, whose people approve for each other, somebody can.
    #[test]
    fn an_eligibility_has_an_approver_who_is_not_who_asks() {
        let who = |kind: &str, provider: &str, id: &str| json!({"kind": kind, "provider": provider, "id": id});
        let ann = who("user", "corp", "ann");
        let ops = who("group", "corp", "ops");
        for (principal, approvers, want) in [
            (&ann, json!([ann]), Err(AccessError::OwnApprover)),
            (&ann, json!([ann, who("user", "corp", "bob")]), Ok(())),
            (&ann, json!([who("user", "other", "ann")]), Ok(())),
            (&ann, json!([who("group", "corp", "ann")]), Ok(())),
            (&ops, json!([ops]), Ok(())),
        ] {
            let spec = json!({"role": "admin", "max_seconds": 3600, "principal": principal,
                "approvers": approvers});
            assert_eq!(create("/spec", spec.clone()), want, "{spec}");
        }
    }

    /// No service account, and nothing that is not known, is passed over.
    #[test]
    fn an_eligibility_names_people_alone() {
        let account = json!({
            "kind": "service_account",
            "owner": {"kind": "organization", "org": "acme"},
            "account": "ci",
        });
        let later = json!({"kind": "user", "provider": "corp", "id": "ann", "until": 1});
        for refused in [account, later, json!({"kind": "everyone"})] {
            assert!(
                serde_json::from_value::<Member>(refused.clone()).is_err(),
                "{refused}"
            );
        }
    }

    #[test]
    fn what_a_request_for_access_refuses() {
        let ask = |field: &str, value: Value| {
            let mut asked = json!({"eligibility": UID, "reason": "the disk is full"});
            asked[field] = value;
            serde_json::from_value::<CreateAccessRequest>(asked)
                .unwrap()
                .validate()
        };
        let long = |n: usize| json!("a".repeat(n));
        let web = json!({"kind": "project", "org": "acme", "project": "web"});
        let eng = json!({"kind": "folder", "org": "acme", "folder": "eng"});
        for (field, value, want) in [
            ("reason", long(500), Ok(())),
            ("reason", long(501), Err(AccessError::Reason)),
            ("reason", json!(" "), Err(AccessError::Reason)),
            ("reason", json!("a\nb"), Err(AccessError::Reason)),
            ("reference", long(64), Ok(())),
            ("reference", long(65), Err(AccessError::Reference)),
            ("reference", json!(""), Err(AccessError::Reference)),
            ("node", web, Ok(())),
            ("node", eng, Ok(())),
            ("node", json!({"kind": "platform"}), Err(AccessError::Node)),
            ("seconds", json!(300), Ok(())),
            ("seconds", json!(299), Err(AccessError::Seconds)),
        ] {
            assert_eq!(ask(field, value.clone()), want, "{field} {value}");
            if matches!(field, "node" | "seconds") {
                let approve = json!({ field: value });
                let approve: ApproveAccessRequest = serde_json::from_value(approve).unwrap();
                assert_eq!(approve.validate(), want, "{approve:?}");
            }
        }
        // A role is not the approver's to name.
        let role = json!({"role": "admin"});
        assert!(serde_json::from_value::<ApproveAccessRequest>(role).is_err());
        assert_eq!(ApproveAccessRequest::default().validate(), Ok(()));
    }

    #[test]
    fn support_asks_for_no_folder() {
        let ask = |node: Value| {
            let asked = json!({"reason": "the disk is full", "node": node});
            serde_json::from_value::<CreateSupportRequest>(asked)
                .unwrap()
                .validate()
        };
        for (node, want) in [
            (json!({"kind": "organization", "org": "acme"}), Ok(())),
            (
                json!({"kind": "project", "org": "acme", "project": "web"}),
                Ok(()),
            ),
            (
                json!({"kind": "folder", "org": "acme", "folder": "eng"}),
                Err(AccessError::Folder),
            ),
            (json!({"kind": "platform"}), Err(AccessError::Node)),
        ] {
            assert_eq!(ask(node.clone()), want, "{node}");
        }
    }

    /// Only ever added to. A field of a later release keeps nobody from reading an answer.
    #[test]
    fn an_answered_eligibility_known_answer() {
        const KNOWN: &str = r#"{"metadata":{"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","create_time":"2026-12-28T10:00:00Z","created_by":"platform"},"spec":{"role":"admin","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"max_seconds":3600,"approvers":[{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"leads"}]},"status":{"principal":{"applies":true},"approvers":[{"applies":false,"reason":"provider_disabled"}]}}"#;
        const DAMAGED: &str = r#"{"metadata":{"uid":"x"},"status":{"principal":{"applies":false,"reason":"unreadable"},"approvers":[]}}"#;
        for known in [KNOWN, DAMAGED] {
            let read: Eligibility = serde_json::from_str(known).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), known);
            let mut later: Value = serde_json::from_str(known).unwrap();
            for at in ["", "/metadata", "/status"] {
                later.pointer_mut(at).unwrap()["note"] = json!("of a later release");
            }
            assert_eq!(serde_json::from_value::<Eligibility>(later).unwrap(), read);
        }
    }

    /// Only ever added to: of a member, approved for less and ended; of support; and one that cannot be
    /// read.
    #[test]
    fn an_answered_request_known_answer() {
        const KNOWN: [&str; 3] = [
            r#"{"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","etag":"5","state":"ended","kind":"member","asker":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"eligibility":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","reason":"the disk is full","reference":"T-12","asked":{"role":"admin","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"request_time":"2026-12-28T10:00:00Z","answer_by":"2026-12-29T10:00:00Z","approved":{"by":"bob","who":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"bob"},"time":"2026-12-28T10:05:00Z","role":"admin","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","seconds":1800,"until":"2026-12-28T10:35:00Z","binding":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70"},"ended":{"cause":"ended","by":"ann","who":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"time":"2026-12-28T10:20:00Z"}}"#,
            r#"{"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","etag":"5","state":"pending","kind":"support","asker":{"kind":"admin_key","label":"laptop","fingerprint":"torngatk1-sha256:0f0f"},"reason":"ticket","asked":{"role":"viewer","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","seconds":3600},"request_time":"2026-12-28T10:00:00Z","answer_by":"2027-01-01T10:00:00Z"}"#,
            r#"{"uid":"x","etag":"5","state":"unreadable"}"#,
        ];
        for known in KNOWN {
            let read: AccessRequest = serde_json::from_str(known).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), known);
            let mut later: Value = serde_json::from_str(known).unwrap();
            later["state"] = json!("of_a_later_release");
            // A field of a later release is passed over, wherever an answer has it.
            for part in ["", "/asked", "/approved", "/ended"] {
                if let Some(part) = later.pointer_mut(part) {
                    part["of_a_later_release"] = json!(1);
                }
            }
            let later: AccessRequest = serde_json::from_value(later).unwrap();
            let want = AccessRequest {
                state: AccessRequestState::Other,
                ..read
            };
            assert_eq!(later, want);
        }
    }
}

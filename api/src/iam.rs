//! Roles and role bindings: who may do what, and where.
//!
//! A role is a named list of permissions. A role binding (people say *grant*) gives one role to
//! one user, one group or one service account on one [`Node`]: the platform, an organization, a
//! folder or a project.
//! It reaches that node and everything below it. A binding is never changed: it is deleted, and
//! another is made.
//!
//! Some roles are predefined, the same everywhere; others are made by an organization or by the
//! platform's operators for themselves (*custom* roles). A predefined role and a custom one can
//! have the same name: a custom role is always named with its [`RoleOwner`], and a name alone is a
//! predefined role's.
//!
//! A service account is an identity for a program. It belongs to the platform, an organization or a
//! project, and is always named with its [`AccountOwner`]: three accounts can have one name.
//!
//! What a role holds, and who is allowed what, is the server's to say; this module has the types
//! of the requests and answers.

use std::collections::BTreeSet;
use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Deserializer, Serialize};
use time::{Duration, OffsetDateTime};
use uuid::Uuid;

use crate::condition::{Condition, ConditionError, NewCondition};
use crate::external::{AccountTrust, ExternalError, two_customers};
use crate::network::IpRange;
use crate::{Etag, Name, Scope};

/// Longest identifier of a user or a group, in bytes.
pub const MAX_PRINCIPAL_ID_LEN: usize = 255;
/// Most custom roles that one refusal names.
pub const MAX_CUSTOM_ROLES_NAMED: usize = 16;
/// Most role bindings on one node (those it inherits are not counted).
pub const MAX_ROLE_BINDINGS_PER_NODE: usize = 256;
/// Longest record of a role binding as stored, in bytes, beside its condition, which has a bound of its
/// own (8 KiB). One that names a user by an identifier full
/// of characters that JSON escapes, or that such a user makes, can be longer: it is refused.
pub const MAX_ROLE_BINDING_RECORD_LEN: usize = 1536;
/// What the name of a role of the platform starts with, and of no other role.
pub const PLATFORM_ROLE_PREFIX: &str = "platform.";
/// The predefined role that makes and removes the keys of service accounts, and nothing else. It is
/// granted on an organization, whose accounts are all there are yet, and to people: a program gets it
/// only when it can be limited to accounts that are named.
pub const ACCOUNT_KEY_ROLE: &str = "service-account-key-admin";
/// Most custom roles of one owner: an organization, or the platform.
pub const MAX_CUSTOM_ROLES_PER_OWNER: usize = 64;
/// Most permissions in a custom role, which has at least one.
pub const MAX_ROLE_PERMISSIONS: usize = 128;
/// Longest title of a custom role, in bytes.
pub const MAX_ROLE_TITLE_LEN: usize = 64;
/// Longest description of a custom role, in bytes.
pub const MAX_ROLE_DESCRIPTION_LEN: usize = 256;
/// Longest custom role as the server stores it, in bytes.
pub const MAX_ROLE_RECORD_LEN: usize = 8 * 1024;
/// The reason in a `401`: the service account whose key the request came with is disabled.
pub const ACCOUNT_DISABLED: &str = "ACCOUNT_DISABLED";
/// The reason in a `401`: the service account's key that the request came with is past its
/// `expire_time`.
pub const KEY_EXPIRED: &str = "KEY_EXPIRED";
/// Most keys of a service account: two, so that one can take the other's place.
pub const MAX_ACCOUNT_KEYS: usize = 2;
/// Most ranges of addresses that one service account's keys work from.
pub const MAX_ACCOUNT_ADDRESSES: usize = 16;
/// Most service accounts of an organization's own.
pub const MAX_ACCOUNTS_PER_ORGANIZATION: usize = 256;
/// Most keys that the service accounts in an organization have in all.
pub const MAX_ACCOUNT_KEYS_PER_ORGANIZATION: usize = 2048;
/// How long a service account's key works when its request names no end.
pub const DEFAULT_ACCOUNT_KEY_LIFETIME: Duration = Duration::days(90);
/// The longest a service account's key can work.
pub const MAX_ACCOUNT_KEY_LIFETIME: Duration = Duration::days(366);

/// What is wrong with a role's name or a role binding. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoleBindingError {
    #[error(
        "a role is named as other objects are, a role of the platform with \"platform.\" first"
    )]
    RoleName,
    #[error("a role of the platform is granted on the platform only")]
    PlatformRole,
    #[error("on the platform only a role of the platform is granted")]
    TenantRole,
    #[error(
        "principal.id must be 1 to {MAX_PRINCIPAL_ID_LEN} bytes without control or hidden characters"
    )]
    PrincipalId,
    #[error(
        "principal.provider_uid, principal.organization_uid, principal.account_uid and role_uid are set by the server"
    )]
    ServerSet,
    /// The platform itself counts as its own organization.
    #[error("principal.organization: {0}")]
    External(#[from] ExternalError),
    #[error("role_owner is \"organization\" or \"platform\", or left out for a predefined role")]
    RoleOwner,
    #[error("a role with a role_owner is named as other objects are, without a \".\"")]
    CustomRoleName,
    #[error("a service account of a project is granted roles only in its own project")]
    ProjectAccount,
    #[error(
        "a service account is granted roles only in its own organization, one of the platform only on the platform"
    )]
    ForeignAccount,
    #[error(
        "{ACCOUNT_KEY_ROLE} is granted on an organization: a project has no service accounts of its own yet"
    )]
    AccountKeyRolePlace,
    #[error("{ACCOUNT_KEY_ROLE} is granted to a user or a group, not to a service account")]
    AccountKeyRoleHolder,
    #[error(
        "the platform's support is granted no role: it asks for access, which the organization approves for a time"
    )]
    PlatformSupport,
    #[error(transparent)]
    Condition(#[from] ConditionError),
}

/// A role's name: a [`Name`], or `platform.` and a [`Name`] for a role of the platform.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RoleName(String);

impl RoleName {
    pub fn new(s: impl Into<String>) -> Result<Self, RoleBindingError> {
        let s = s.into();
        let last = s.strip_prefix(PLATFORM_ROLE_PREFIX).unwrap_or(&s);
        Name::new(last).map_err(|_| RoleBindingError::RoleName)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether it is a role of the platform, granted there and nowhere else.
    pub fn is_platform(&self) -> bool {
        self.0.starts_with(PLATFORM_ROLE_PREFIX)
    }

    /// Whether the predefined role of this name can be granted on a node of this kind, if there is
    /// one.
    pub fn check_on(&self, kind: NodeKind) -> Result<(), RoleBindingError> {
        match (self.is_platform(), kind) {
            (true, NodeKind::Platform) | (false, NodeKind::Organization) => Ok(()),
            (true, _) => Err(RoleBindingError::PlatformRole),
            (false, NodeKind::Platform) => Err(RoleBindingError::TenantRole),
            (false, _) if self.0 == ACCOUNT_KEY_ROLE => Err(RoleBindingError::AccountKeyRolePlace),
            (false, _) => Ok(()),
        }
    }

    /// Whether the role of this name and owner can be granted to `to`, if there is one: the one
    /// place that says so, for a request and for a decision alike.
    pub fn check_to(
        &self,
        owner: Option<RoleOwner>,
        to: &Principal,
    ) -> Result<(), RoleBindingError> {
        match to {
            Principal::ServiceAccount(_) if !self.is_for_accounts(owner) => {
                Err(RoleBindingError::AccountKeyRoleHolder)
            }
            _ => Ok(()),
        }
    }

    /// Whether a service account can hold the role of this name and owner, if there is one.
    pub fn is_for_accounts(&self, owner: Option<RoleOwner>) -> bool {
        owner.is_some() || self.0 != ACCOUNT_KEY_ROLE
    }
}

impl<'de> Deserialize<'de> for RoleName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for RoleName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Who a custom role belongs to. A predefined role has no owner.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum RoleOwner {
    /// The organization of the node the role is granted on, never another.
    Organization,
    Platform,
    /// Any word this version does not know, one of a later release. There is no such role here: it
    /// gives nothing and is never granted. Never read as no owner, which would name the predefined
    /// role of that name.
    ///
    /// The word itself is not kept: written again it would be `other`. So a record that holds it
    /// is never written again.
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

impl RoleOwner {
    /// Whether a role of this owner and name can be granted on a node of this kind, if there is
    /// one.
    pub fn check_on(self, role: &RoleName, kind: NodeKind) -> Result<(), RoleBindingError> {
        match (self, kind) {
            (Self::Other, _) => Err(RoleBindingError::RoleOwner),
            _ if role.is_platform() => Err(RoleBindingError::CustomRoleName),
            (Self::Organization, NodeKind::Platform) => Err(RoleBindingError::TenantRole),
            (Self::Platform, NodeKind::Platform) | (Self::Organization, _) => Ok(()),
            (Self::Platform, _) => Err(RoleBindingError::PlatformRole),
        }
    }
}

impl<'de> Deserialize<'de> for RoleOwner {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Ok(match String::deserialize(d)?.as_str() {
            "organization" => Self::Organization,
            "platform" => Self::Platform,
            _ => Self::Other,
        })
    }
}

/// The value of a field that is there: `null` is refused. Read as a field left out, it would turn
/// a custom role into the predefined one of its name, or keep what a change was to clear.
#[doc(hidden)]
pub fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
    d: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

/// Where a role is granted.
///
/// Not a [`crate::Scope`], which says where a resource lives: nothing
/// lives in a folder, but a role can be granted on one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "GrantNode"))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Node {
    // Braces, as serde lets a variant without them take any field.
    Platform {},
    Organization { org: Name },
    Folder { org: Name, folder: Name },
    Project { org: Name, project: Name },
}

/// What a role can be granted on.
///
/// The kind of a [`Node`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "GrantNodeKind"))]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Platform,
    Organization,
    Folder,
    Project,
}

impl Node {
    pub fn kind(&self) -> NodeKind {
        match self {
            Self::Platform {} => NodeKind::Platform,
            Self::Organization { .. } => NodeKind::Organization,
            Self::Folder { .. } => NodeKind::Folder,
            Self::Project { .. } => NodeKind::Project,
        }
    }

    /// The organization it is, or is in; `None` for the platform.
    pub fn org(&self) -> Option<&Name> {
        match self {
            Self::Platform {} => None,
            Self::Organization { org } | Self::Folder { org, .. } | Self::Project { org, .. } => {
                Some(org)
            }
        }
    }

    /// The segments of its path, outermost first, as [`Scope::segments`].
    pub fn segments(&self) -> Vec<&str> {
        match self {
            Self::Platform {} => vec!["platform"],
            Self::Organization { org } => vec!["orgs", org.as_str()],
            Self::Folder { org, folder } => vec!["orgs", org.as_str(), "folders", folder.as_str()],
            Self::Project { org, project } => {
                vec!["orgs", org.as_str(), "projects", project.as_str()]
            }
        }
    }

    /// The scope of the resources in it; `None` for a folder, where none lives.
    pub fn scope(&self) -> Option<Scope> {
        match self.clone() {
            Self::Platform {} => Some(Scope::Platform),
            Self::Organization { org } => Some(Scope::Organization { org }),
            Self::Folder { .. } => None,
            Self::Project { org, project } => Some(Scope::Project { org, project }),
        }
    }
}

/// Its path: `platform`, `orgs/acme`, `orgs/acme/folders/eng`, `orgs/acme/projects/web`.
impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.segments().join("/"))
    }
}

/// A role can be granted wherever a resource can live.
impl From<&Scope> for Node {
    fn from(of: &Scope) -> Self {
        match of.clone() {
            Scope::Platform => Self::Platform {},
            Scope::Organization { org } => Self::Organization { org },
            Scope::Project { org, project } => Self::Project { org, project },
        }
    }
}

/// So that what is asked about a node takes a [`Scope`] too, as `impl Into<Node>`.
impl From<&Node> for Node {
    fn from(of: &Node) -> Self {
        of.clone()
    }
}

/// Who a role is granted to.
///
/// A kind that is not known is refused: a stored binding with one does not decode, and gives
/// nothing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Principal {
    User(Identity),
    /// Every user of a group.
    Group(Identity),
    ServiceAccount(AccountRef),
    /// The platform's support, whoever of its administrators works for it: only by the approval of a
    /// request for access, and refused in a request for a role binding.
    // Braces, as serde lets a variant without them take any field.
    PlatformSupport {},
}

/// A user or a group of an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Identity {
    /// The organization they belong to, whose provider it is, when that is another than the one of the
    /// role or the rule. Left out: its own. In a request, both must have agreed that its people may come
    /// (`externalOrganizations`).
    ///
    /// Never the organization itself: such a record is not read.
    #[cfg_attr(feature = "schema", schemars(with = "Name"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub organization: Option<Name>,
    /// Set by the server, and refused in a request: that organization's uid. There exactly when
    /// `organization` is.
    #[cfg_attr(feature = "schema", schemars(with = "Uuid"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub organization_uid: Option<Uuid>,
    /// The provider's name when the role was granted. Shown, and never used to decide.
    pub provider: Name,
    /// Set by the server, and refused in a request: the provider's uid. A provider deleted and made
    /// again under its name is another one, and gets none of the first one's roles.
    #[cfg_attr(feature = "schema", schemars(with = "Uuid"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub provider_uid: Option<Uuid>,
    /// The user's or the group's identifier, exactly as the provider gives it: compared byte for
    /// byte. Never an e-mail address or a display name for a user.
    pub id: String,
}

impl Identity {
    /// Somebody of the organization itself, as it is stored: it names no other one.
    pub fn at_home(provider: Name, provider_uid: Uuid, id: String) -> Self {
        Self {
            organization: None,
            organization_uid: None,
            provider,
            provider_uid: Some(provider_uid),
            id,
        }
    }

    /// Whether what it says of another organization can be so in `own`, which is absent on the
    /// platform: nothing, or its name and its uid, of another one than `own`.
    pub fn is_proper_in(&self, own: Option<&Name>) -> bool {
        match (&self.organization, self.organization_uid) {
            (None, None) => true,
            (Some(other), Some(uid)) => own.is_some_and(|own| own != other) && !uid.is_nil(),
            _ => false,
        }
    }
}

/// A service account, as a role binding names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AccountRef {
    /// Whose account it is. Never left out: a name alone could be the organization's account or a
    /// project's.
    pub owner: AccountOwner,
    /// The account's name when the role was granted. Shown, and never used to decide.
    pub account: Name,
    /// Set by the server, and refused in a request: the account's uid. An account deleted and made
    /// again under its name is another one, and gets none of the first one's roles.
    #[cfg_attr(feature = "schema", schemars(with = "Uuid"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub account_uid: Option<Uuid>,
}

/// Who a service account belongs to. It names the organization in full, so that it means the same
/// wherever it is read.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum AccountOwner {
    // Braces, as serde lets a variant without them take any field.
    Platform {},
    Organization { org: Name },
    Project { org: Name, project: Name },
}

impl AccountOwner {
    /// The node that it is.
    pub fn node(&self) -> Node {
        match self.clone() {
            Self::Platform {} => Node::Platform {},
            Self::Organization { org } => Node::Organization { org },
            Self::Project { org, project } => Node::Project { org, project },
        }
    }

    /// Whether an account of this owner can be granted a role on `node`: the one place that says
    /// so, for a request and for a decision alike.
    ///
    /// To let a project's account in elsewhere in its organization (Q677 b) takes more than this
    /// check: a decision there must also load, and a write prove, the state key of the account's
    /// own project; the organization's switch comes in as an argument; and a grant that is only
    /// switched off is not logged as a damaged one.
    pub fn check_on(&self, node: &Node) -> Result<(), RoleBindingError> {
        let own = self.node();
        if own.org() != node.org() {
            Err(RoleBindingError::ForeignAccount)
        } else if own.kind() == NodeKind::Project && own != *node {
            Err(RoleBindingError::ProjectAccount)
        } else {
            Ok(())
        }
    }

    /// The full name of its account `name`, the one way an account is shown:
    /// `orgs/acme/projects/dev/serviceAccounts/app`.
    pub fn full_name(&self, name: &Name) -> String {
        format!("{}/serviceAccounts/{name}", self.node())
    }
}

/// The role that a role binding gives, and who has it.
///
/// In an answer. In a request it is [`NewRoleBindingSpec`], which has the same fields and takes no
/// other; its condition is without the tags that it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleBindingSpec {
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
    pub principal: Principal,
    /// The binding gives its role only while this holds; absent when it always gives it.
    #[cfg_attr(feature = "schema", schemars(with = "Condition"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub condition: Option<Condition>,
}

/// The role that a role binding is to give, and to whom.
///
/// A field that is not known is refused, not left out: a misspelt `role_owner` would ask for the predefined role of the name, and one of a later release
/// could narrow what the binding gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NewRoleBindingSpec {
    pub role: RoleName,
    /// Whose role it is. Left out for a predefined role, and then no other role is meant.
    #[cfg_attr(feature = "schema", schemars(with = "RoleOwner"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_owner: Option<RoleOwner>,
    /// Set by the server, and refused in a request: the uid of a custom role. A role deleted and
    /// made again under its name is another one, and gets none of the first one's bindings.
    #[cfg_attr(feature = "schema", schemars(with = "Uuid"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub role_uid: Option<Uuid>,
    pub principal: Principal,
    /// The binding gives its role only while this is true; left out when it always gives it.
    #[cfg_attr(feature = "schema", schemars(with = "NewCondition"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub condition: Option<NewCondition>,
}

/// Whether `id` can be a user's or a group's identifier: 1 to [`MAX_PRINCIPAL_ID_LEN`] bytes,
/// without control or hidden characters.
pub fn valid_principal_id(id: &str) -> bool {
    (1..=MAX_PRINCIPAL_ID_LEN).contains(&id.len()) && !id.contains(crate::is_hidden)
}

/// The body that makes a role binding. The caller must have every permission of the role there. A
/// role that has none is not given, but in `system` by an administrator's key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateRoleBindingRequest {
    pub spec: NewRoleBindingSpec,
}

impl CreateRoleBindingRequest {
    /// Checks a request for a binding on `node`. Whether there is such a role, and such a provider
    /// or account, only the server knows.
    pub fn validate_on(&self, node: &Node) -> Result<(), RoleBindingError> {
        self.validate(node.kind())?;
        let who = match &self.spec.principal {
            Principal::ServiceAccount(account) => return account.owner.check_on(node),
            Principal::User(who) | Principal::Group(who) => who,
            Principal::PlatformSupport {} => return Err(RoleBindingError::PlatformSupport),
        };
        let Some(other) = &who.organization else {
            return Ok(());
        };
        let own = node.org().ok_or(ExternalError::System)?;
        Ok(two_customers(own, other)?)
    }

    /// What the kind of node is enough to check. Not public: it does not say whether a service
    /// account can be granted a role there.
    fn validate(&self, on: NodeKind) -> Result<(), RoleBindingError> {
        let NewRoleBindingSpec {
            role,
            role_owner,
            role_uid,
            principal,
            condition,
        } = &self.spec;
        match role_owner {
            None => role.check_on(on)?,
            Some(owner) => owner.check_on(role, on)?,
        }
        role.check_to(*role_owner, principal)?;
        let (principal_uid, who) = match principal {
            Principal::User(who) | Principal::Group(who) => {
                (who.provider_uid.or(who.organization_uid), Some(who))
            }
            Principal::ServiceAccount(account) => (account.account_uid, None),
            Principal::PlatformSupport {} => return Err(RoleBindingError::PlatformSupport),
        };
        if role_uid.is_some() || principal_uid.is_some() {
            return Err(RoleBindingError::ServerSet);
        }
        if who.is_some_and(|who| !valid_principal_id(&who.id)) {
            return Err(RoleBindingError::PrincipalId);
        }
        Ok((condition.as_ref()).map_or(Ok(()), NewCondition::validate)?)
    }
}

/// How a role binding was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// By someone who holds the role there.
    Direct,
    /// To who set the organization up with the one-time code its operator gave them.
    SetupCode,
    /// By the platform's operator, for an organization that had lost its administrators, in an earlier
    /// version. None is made so any more.
    Recovery,
    /// By the approval of a request for access for a time, which `request` names: it ends by itself.
    Approval,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// What the server says of a role binding: of one that cannot be read, only its id and where it is.
///
/// The id revokes such a one ([`NotApplied::Unreadable`]).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleBindingMeta {
    /// The binding's id, in paths too. Never used again.
    ///
    /// A UUID in every binding that the server makes; of one that cannot be read, whatever is in its
    /// place, which revokes it all the same.
    pub uid: String,
    pub node: Node,
    /// The uid that the organization, folder or project had when the role was granted: one deleted
    /// and made again under its name is another one, where the binding gives nothing. Absent on the
    /// platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<Uuid>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    /// Who granted the role; `platform` when it was whoever runs the platform.
    ///
    /// As the server's log names them, but for the administrator keys, which are not named.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    /// The request whose approval made it, when `origin` is `approval`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Uuid>,
}

/// Why a role binding gives nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum NotApplied {
    /// What is stored is not a role binding that this server writes.
    Unreadable,
    /// It was made on an earlier object of the node's name.
    AnotherIncarnation,
    /// The server knows no role of this name and owner.
    UnknownRole,
    /// The role was deleted, and another made under its name.
    RoleReplaced,
    /// What is stored of the role is not a role that this server writes.
    RoleUnreadable,
    /// The role is not one that is granted on this kind of node.
    MisplacedRole,
    /// The service account is not one that is granted roles on this node.
    MisplacedAccount,
    /// The service account was deleted; one made again under its name is another.
    AccountGone,
    /// The identity provider was deleted.
    ProviderGone,
    ProviderDisabled,
    /// The local user was deleted; one created again under their name is another.
    UserGone,
    /// The local user is disabled.
    UserDisabled,
    /// The group of local users was deleted; one created again under its name is another.
    GroupGone,
    /// It is for people of another organization, and the two do not agree that they come here. Not
    /// told apart from an organization that was deleted.
    ExternalNotAllowed,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// Whether a role binding gives its role now.
///
/// Computed when it is read, never stored.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleBindingStatus {
    /// Whether the binding gives its role now; absent where it was not computed, as when only its
    /// condition decides, which is asked at each request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies: Option<bool>,
    /// Why not, when it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<NotApplied>,
    /// The name that this local user has now: whoever is given the role, may ask for it or approves it. What
    /// names them has their uid, as a name can change and be somebody else's later. Of the organization's own
    /// users alone; absent also when it could not be told.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user_name: Option<String>,
}

/// One role, given in one place to one user, one group or one service account.
///
/// As an answer shows it. Not an [`crate::Object`]: it has no name, no labels, and can sit on a
/// folder. A field of a later release is passed over, but for one in `node`, in `principal` or in
/// `condition`.
///
/// A role binding only ever gives: none denies anything or narrows another. So one that cannot be
/// read gives nothing, and is shown without its `spec`, to be revoked by its id. What denies is
/// never a field of this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RoleBinding {
    pub metadata: RoleBindingMeta,
    /// Absent when what is stored cannot be read; the status then says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<RoleBindingSpec>,
    #[serde(default)]
    pub status: RoleBindingStatus,
}

/// The role bindings that count in one place: those made there, and those made above it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Policy {
    pub node: Node,
    /// Changes with every change of the bindings made there, and not with what `status` says of them:
    /// one stops applying under the same etag when its provider is disabled.
    pub etag: Etag,
    /// Each says in its `metadata` where it was made.
    pub bindings: Vec<RoleBinding>,
    /// There is a place above whose bindings the caller may not list, whether it has any or not. Also
    /// when a condition that would let them do so could not be checked now.
    pub inherited_hidden: bool,
}

/// What is wrong with a custom role. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoleError {
    #[error("title is longer than {MAX_ROLE_TITLE_LEN} bytes or has control or hidden characters")]
    Title,
    #[error(
        "description is longer than {MAX_ROLE_DESCRIPTION_LEN} bytes or has control or hidden characters"
    )]
    Description,
    #[error("a role has 1 to {MAX_ROLE_PERMISSIONS} permissions")]
    PermissionCount,
    #[error("a permission is there twice")]
    PermissionTwice,
    #[error("the name of a permission has control or hidden characters")]
    PermissionName,
}

/// The body that makes a custom role. Its name and its owner are in the address.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateRoleRequest {
    #[serde(default)]
    pub title: String,
    #[serde(default)]
    pub description: String,
    /// The names of the permissions it holds.
    pub permissions: Vec<String>,
}

impl CreateRoleRequest {
    /// Whether there are such permissions, and whether the name is free, only the server knows.
    pub fn validate(&self) -> Result<(), RoleError> {
        validate_role_texts(&self.title, &self.description)?;
        validate_role_permissions(self.permissions.iter())
    }
}

/// The body that changes a custom role. What is left out stays as it is; `null` is refused. The other
/// fields of a role may be sent as the role has them: they change nothing, and refuse the change if
/// they are not.
///
/// So `null` is taken neither for a field left out nor for an empty value.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdateRoleRequest {
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub title: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub description: Option<String>,
    /// The whole new list: a permission that is not in it is taken out.
    #[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub permissions: Option<Vec<String>>,
    /// Refuses the change when the role is no longer the one this etag was read with.
    #[cfg_attr(feature = "schema", schemars(with = "Etag"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub etag: Option<Etag>,
}

impl UpdateRoleRequest {
    /// Whether there are such permissions, only the server knows.
    pub fn validate(&self) -> Result<(), RoleError> {
        // An empty text is within its bounds, as one left out is.
        let (title, description) = (self.title.as_deref(), self.description.as_deref());
        validate_role_texts(title.unwrap_or_default(), description.unwrap_or_default())?;
        let permissions = self.permissions.as_ref();
        permissions.map_or(Ok(()), |p| validate_role_permissions(p.iter()))
    }
}

/// Checks a custom role's title and description.
pub fn validate_role_texts(title: &str, description: &str) -> Result<(), RoleError> {
    let ok = |s: &str, max| s.len() <= max && !s.chars().any(crate::is_hidden);
    if !ok(title, MAX_ROLE_TITLE_LEN) {
        return Err(RoleError::Title);
    }
    if !ok(description, MAX_ROLE_DESCRIPTION_LEN) {
        return Err(RoleError::Description);
    }
    Ok(())
}

/// Checks the list of a custom role's permissions, but not whether there are such permissions.
pub fn validate_role_permissions<'a>(
    permissions: impl ExactSizeIterator<Item = &'a String>,
) -> Result<(), RoleError> {
    if !(1..=MAX_ROLE_PERMISSIONS).contains(&permissions.len()) {
        return Err(RoleError::PermissionCount);
    }
    let mut seen = BTreeSet::new();
    for p in permissions {
        if p.chars().any(crate::is_hidden) {
            return Err(RoleError::PermissionName);
        }
        if !seen.insert(p) {
            return Err(RoleError::PermissionTwice);
        }
    }
    Ok(())
}

/// A role, predefined or custom.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "IamRole"))]
pub struct Role {
    pub name: RoleName,
    /// Absent for a predefined role, as is all that says who made it and when.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<RoleOwner>,
    /// A role made again under its name has another uid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
    pub title: String,
    pub description: String,
    /// What it can be granted on.
    pub granted_on: Vec<NodeKind>,
    /// The names of the permissions it holds (`compute.instances.get`), sorted.
    pub permissions: Vec<String>,
    /// Permissions it was made with that give nothing now: the server does not know them, or only
    /// predefined roles may hold them.
    ///
    /// Those not known are a later release's. None is a typing mistake: those are refused when a role
    /// is made or changed.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inactive_permissions: Vec<String>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub update_time: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updated_by: Option<String>,
    /// What is stored cannot be read: the role gives nothing, and only its name and owner are known.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
    /// A custom role with the name of a predefined one, which a later release added. They are two
    /// roles.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub same_name_as_predefined: bool,
}

/// The `details` of a `403 PERMISSION_DENIED`: what was refused, and which roles would do. It says
/// nothing of whether the resource exists, and names no binding and no other principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct PermissionDenied {
    /// The custom roles that do, of the organization or of the platform, 16 at most. Left out for a
    /// caller who does not belong there.
    ///
    /// At most [`MAX_CUSTOM_ROLES_NAMED`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub custom_roles: Vec<RoleName>,
    /// The organization's deny rules that refused it, by full name and in their order, 4 at most:
    /// `orgs/acme/denyRules/no-deletes`. Only for a caller whose roles would have allowed it; no role
    /// would do then, and none is named.
    ///
    /// At most [`MAX_DENY_RULES_NAMED`].
    #[serde(default)]
    pub decided_by: Vec<String>,
    /// There are more of them than `custom_roles` names.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub more_roles: bool,
    pub permission: String,
    /// Why, when it is not for want of a role: `DENIED_BY_RULE`.
    ///
    /// [`DENIED_BY_RULE`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The platform, organization, folder or project that the permission was asked on, as the
    /// request named it.
    pub resource: String,
    /// The predefined roles that hold the permission there.
    pub roles: Vec<RoleName>,
}

/// The [`PermissionDenied::reason`] of a refusal by a deny rule.
pub const DENIED_BY_RULE: &str = "DENIED_BY_RULE";
/// Most deny rules that a refusal names.
pub const MAX_DENY_RULES_NAMED: usize = 4;

/// What the server says of a service account.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceAccountMeta {
    pub name: Name,
    pub owner: AccountOwner,
    /// The uid of the organization or the project it belongs to; absent for the platform.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner_uid: Option<Uuid>,
    /// An account made again under its name has another uid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    pub etag: Etag,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_by: Option<String>,
}

/// Where the keys of a service account work. Elsewhere they are refused as keys that nobody has. A
/// service account of another organization that acts as this one works only from there too, and only
/// from where its own account does.
///
/// A field of a later release is refused, not left out: it would say that they work in fewer places.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UsableFrom {
    /// The ranges that the caller's address is in one of, 1 to 16: the address that the API sees, which
    /// is a balancer's when one stands before it and puts its own in place.
    pub addresses: Vec<IpRange>,
}

/// The number of ranges of addresses is not one that a service account can have.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "usable_from.addresses has 1 to {MAX_ACCOUNT_ADDRESSES} ranges: leave usable_from out for every address"
)]
pub struct UsableFromError;

impl UsableFrom {
    pub fn validate(&self) -> Result<(), UsableFromError> {
        let some = (1..=MAX_ACCOUNT_ADDRESSES).contains(&self.addresses.len());
        some.then_some(()).ok_or(UsableFromError)
    }

    /// Whether they work for a caller at `address`.
    pub fn has(&self, address: IpAddr) -> bool {
        self.addresses.iter().any(|r| r.contains(address))
    }
}

/// What a client says of a service account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ServiceAccountSpec {
    /// While it is set, its keys do not work.
    #[serde(default)]
    pub disabled: bool,
    /// Where its keys work, and a service account of another organization that acts as it; everywhere if
    /// absent. A change of it needs the account's etag, and an account cannot change its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usable_from: Option<UsableFrom>,
}

impl ServiceAccountSpec {
    pub fn validate(&self) -> Result<(), UsableFromError> {
        self.usable_from
            .as_ref()
            .map_or(Ok(()), UsableFrom::validate)
    }
}

/// A key of a service account: its holder is the account. Torngat has the fingerprint of the public
/// key and nothing else of it. Only the customers' API takes such a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceAccountKey {
    /// The key's name, unique among the account's.
    pub name: Name,
    /// The fingerprint of the public key: `torngatk1-sha256:` and the SHA-256 of its
    /// SubjectPublicKeyInfo (DER), in 64 lowercase hex digits.
    pub fingerprint: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    /// It works until then, and every key has an end.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
    pub created_by: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceAccountStatus {
    /// Two at most.
    ///
    /// [`MAX_ACCOUNT_KEYS`].
    #[serde(default)]
    pub keys: Vec<ServiceAccountKey>,
    /// The service accounts of other organizations that may come to act as this one, four at most.
    ///
    /// [`crate::external::MAX_ACCOUNT_TRUSTS`].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub trusts: Vec<AccountTrust>,
    /// What is stored cannot be read: none of its keys works, and only its name, its owner and its
    /// etag are known. It can be deleted.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// An identity for a program, granted roles as a person is.
///
/// Not an [`crate::Object`]: it can belong to an organization or to the platform.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ServiceAccount {
    pub metadata: ServiceAccountMeta,
    /// Absent when what is stored cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<ServiceAccountSpec>,
    #[serde(default)]
    pub status: ServiceAccountStatus,
}

/// The body that makes a service account.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateServiceAccountRequest {
    #[serde(default)]
    pub spec: ServiceAccountSpec,
}

/// The body that adds a key to a service account. The key is made where it is used: no
/// certificate and no private key is ever sent. Only the customers' API takes such a key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateServiceAccountKeyRequest {
    pub name: Name,
    /// The fingerprint of the public key: `torngatk1-sha256:` and the SHA-256 of its
    /// SubjectPublicKeyInfo (DER), in 64 lowercase hex digits.
    pub fingerprint: String,
    /// 90 days from now if absent, 366 at most.
    ///
    /// [`DEFAULT_ACCOUNT_KEY_LIFETIME`], [`MAX_ACCOUNT_KEY_LIFETIME`].
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub expire_time: Option<OffsetDateTime>,
}

/// The end asked for a service account's key is past, or too far.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("expire_time must be later than now, and at most {} days from now", MAX_ACCOUNT_KEY_LIFETIME.whole_days())]
pub struct KeyLifetimeError;

impl CreateServiceAccountKeyRequest {
    /// When the key ends, if it is added at `now`.
    pub fn expires(&self, now: OffsetDateTime) -> Result<OffsetDateTime, KeyLifetimeError> {
        let end = self
            .expire_time
            .unwrap_or(now + DEFAULT_ACCOUNT_KEY_LIFETIME);
        if end > now && end - now <= MAX_ACCOUNT_KEY_LIFETIME {
            Ok(end)
        } else {
            Err(KeyLifetimeError)
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    const KINDS: [NodeKind; 4] = [
        NodeKind::Platform,
        NodeKind::Organization,
        NodeKind::Folder,
        NodeKind::Project,
    ];

    fn request(role: &str, id: &str) -> CreateRoleBindingRequest {
        serde_json::from_value(json!({"spec": {
            "role": role,
            "principal": {"kind": "user", "provider": "corp", "id": id},
        }}))
        .unwrap()
    }

    #[test]
    fn a_role_is_named_as_an_object_is() {
        for ok in ["viewer", "net-ops", "platform.viewer", "platform"] {
            assert_eq!(RoleName::new(ok).unwrap().as_str(), ok);
        }
        for bad in [
            "",
            "Viewer",
            "acme.viewer",
            "platform.",
            "platform.a.b",
            "platform.platform.a",
            ".viewer",
            "a/b",
        ] {
            assert_eq!(
                RoleName::new(bad),
                Err(RoleBindingError::RoleName),
                "{bad:?}"
            );
            assert!(
                serde_json::from_value::<RoleName>(json!(bad)).is_err(),
                "{bad:?}"
            );
        }
    }

    /// I4: the platform takes its own roles only, and they are granted nowhere else.
    #[test]
    fn a_platform_binding_refuses_a_tenant_role() {
        for kind in KINDS {
            let tenant_role = request("admin", "u").validate(kind);
            let platform_role = request("platform.admin", "u").validate(kind);
            if kind == NodeKind::Platform {
                assert_eq!(tenant_role, Err(RoleBindingError::TenantRole));
                assert_eq!(platform_role, Ok(()));
            } else {
                assert_eq!(tenant_role, Ok(()), "{kind:?}");
                assert_eq!(
                    platform_role,
                    Err(RoleBindingError::PlatformRole),
                    "{kind:?}"
                );
            }
        }
    }

    /// The role for service accounts' keys: on an organization, to a person or a group. A custom role
    /// of that name is another role.
    #[test]
    fn the_key_role_is_for_people_on_an_organization() {
        let owner = json!({"kind": "organization", "org": "acme"});
        let app = json!({"kind": "service_account", "owner": owner, "account": "app"});
        for kind in KINDS {
            let mut asked = request(ACCOUNT_KEY_ROLE, "u");
            let want = match kind {
                NodeKind::Platform => Err(RoleBindingError::TenantRole),
                NodeKind::Organization => Ok(()),
                _ => Err(RoleBindingError::AccountKeyRolePlace),
            };
            assert_eq!(asked.validate(kind), want, "{kind:?}");
            asked.spec.principal = serde_json::from_value(app.clone()).unwrap();
            let to_app = want.and(Err(RoleBindingError::AccountKeyRoleHolder));
            assert_eq!(asked.validate(kind), to_app, "{kind:?}");
            asked.spec.role_owner = Some(RoleOwner::Organization);
            assert_eq!(asked.validate(kind).is_ok(), kind != NodeKind::Platform);
        }
    }

    /// An identifier is taken at its bound, in bytes, and refused over it, empty, or with a
    /// character that does not show.
    #[test]
    fn a_principal_s_identifier_is_bounded() {
        let check = |id: &str| request("viewer", id).validate(NodeKind::Project);
        for ok in ["u", "a b/c:d", &"a".repeat(255), &"é".repeat(127)] {
            assert_eq!(check(ok), Ok(()), "{ok:?}");
        }
        for bad in ["", &"a".repeat(256), &"é".repeat(128), "a\nb", "a\u{202E}b"] {
            assert_eq!(check(bad), Err(RoleBindingError::PrincipalId), "{bad:?}");
        }
    }

    /// The provider's uid decides who gets the role, so a client never gives it.
    #[test]
    fn a_request_that_sets_the_provider_s_uid_is_refused() {
        let mut r = request("viewer", "u");
        let Principal::User(who) = &mut r.spec.principal else {
            unreachable!()
        };
        who.provider_uid = Some(Uuid::nil());
        assert_eq!(
            r.validate(NodeKind::Project),
            Err(RoleBindingError::ServerSet)
        );
    }

    /// A request names a person or a group of another customer, on a customer's organization or in it:
    /// never of the platform's own organization nor in it, nor one's own people as if they were
    /// another's. A client never says that organization's uid.
    #[test]
    fn a_request_names_another_organization_by_its_name_alone() {
        for kind in ["user", "group"] {
            let ask_on = |org: &str, more: serde_json::Value| {
                let mut who = json!({"kind": kind, "provider": "corp", "id": "u"});
                let fields = who.as_object_mut().unwrap();
                fields.extend(more.as_object().unwrap().clone());
                let body = json!({"spec": {"role": "viewer", "principal": who}});
                let on = [
                    json!({"kind": "organization", "org": org}),
                    json!({"kind": "project", "org": org, "project": "web"}),
                ];
                let on = on.map(|on| serde_json::from_value::<Node>(on).unwrap());
                let read = serde_json::from_value::<CreateRoleBindingRequest>(body);
                read.map(|r| {
                    let said = on.map(|on| r.validate_on(&on));
                    assert_eq!(said[0], said[1]);
                    said[0]
                })
            };
            let ask = |more| ask_on("acme", more);
            let named = json!({"organization": "partner"});
            assert_eq!(ask(json!({})).unwrap(), Ok(()));
            assert_eq!(ask(named.clone()).unwrap(), Ok(()));
            let system = RoleBindingError::External(ExternalError::System);
            assert_eq!(ask_on("system", named.clone()).unwrap(), Err(system));
            let of_system = json!({"organization": "system"});
            assert_eq!(ask(of_system).unwrap(), Err(system));
            let of_acme = json!({"organization": "acme"});
            let own = RoleBindingError::External(ExternalError::Itself);
            assert_eq!(ask(of_acme).unwrap(), Err(own));
            let who =
                json!({"kind": kind, "organization": "partner", "provider": "corp", "id": "u"});
            let on_platform = json!({"spec": {"role": "platform.viewer", "principal": who}});
            let on_platform: CreateRoleBindingRequest =
                serde_json::from_value(on_platform).unwrap();
            assert_eq!(on_platform.validate_on(&Node::Platform {}), Err(system));
            for with_uid in [
                json!({"organization_uid": UID}),
                json!({"organization": "partner", "organization_uid": UID}),
            ] {
                assert_eq!(ask(with_uid).unwrap(), Err(RoleBindingError::ServerSet));
            }
            // Read as left out, it would be this organization's own user.
            assert!(ask(json!({"organization": null})).is_err());
            assert!(ask(json!({"organization": "Not a name"})).is_err());
        }
    }

    /// A person of another organization, as stored and answered: only ever added to. Their
    /// organization is named with its uid, and is never the one the role is in.
    #[test]
    fn a_principal_of_another_organization_known_answer() {
        for kind in ["user", "group"] {
            let known = format!(
                r#"{{"kind":"{kind}","organization":"partner","organization_uid":"{UID}","provider":"corp","provider_uid":"{UID}","id":"u"}}"#
            );
            let read: Principal = serde_json::from_str(&known).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), known);
            let (Principal::User(who) | Principal::Group(who)) = read else {
                unreachable!()
            };
            let name = |s: &str| Name::new(s).unwrap();
            assert!(who.is_proper_in(Some(&name("acme"))));
            assert!(!who.is_proper_in(Some(&name("partner"))));
            assert!(!who.is_proper_in(None));
            for (organization, organization_uid) in [
                (None, who.organization_uid),
                (who.organization.clone(), None),
                (who.organization.clone(), Some(Uuid::nil())),
            ] {
                let half = Identity {
                    organization,
                    organization_uid,
                    ..who.clone()
                };
                assert!(!half.is_proper_in(Some(&name("acme"))), "{half:?}");
            }
        }
        let reason = serde_json::to_value(NotApplied::ExternalNotAllowed).unwrap();
        assert_eq!(reason, json!("external_not_allowed"));
    }

    /// The binding as answered. A field of a later release does not keep a client from reading it,
    /// while the same field in a request is refused.
    #[test]
    fn an_answered_role_binding_known_answer() {
        const KNOWN: &str = r#"{"metadata":{"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","create_time":"2026-12-14T10:00:00Z","created_by":"laptop","origin":"setup_code"},"spec":{"role":"viewer","principal":{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ops"}},"status":{"applies":false,"reason":"provider_gone"}}"#;
        let read: RoleBinding = serde_json::from_str(KNOWN).unwrap();
        assert_eq!(serde_json::to_string(&read).unwrap(), KNOWN);
        let known: serde_json::Value = serde_json::from_str(KNOWN).unwrap();
        for at in ["/metadata/origin", "/status/reason"] {
            let mut later = known.clone();
            *later.pointer_mut(at).unwrap() = json!("of_a_later_release");
            let later = serde_json::from_value::<RoleBinding>(later).unwrap();
            let origin = later.metadata.origin == Some(Origin::Other);
            let reason = later.status.reason == Some(NotApplied::Other);
            assert_eq!(
                (origin, reason),
                (at == "/metadata/origin", at == "/status/reason")
            );
        }
        for at in ["", "/metadata", "/spec", "/status"] {
            let mut later = known.clone();
            later.pointer_mut(at).unwrap()["note"] = json!("of a later release");
            let later = serde_json::from_value::<RoleBinding>(later).unwrap();
            assert_eq!(later, read, "{at:?}");
        }
    }

    /// One that cannot be read (owner's decision Q720 a): what revokes it, and why it gives nothing.
    #[test]
    fn an_unreadable_role_binding_s_answer_known_answer() {
        const KNOWN: &str = r#"{"metadata":{"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"project","org":"acme","project":"web"}},"status":{"applies":false,"reason":"unreadable"}}"#;
        let read: RoleBinding = serde_json::from_str(KNOWN).unwrap();
        assert_eq!(read.spec, None);
        assert_eq!(read.status.reason, Some(NotApplied::Unreadable));
        assert_eq!(serde_json::to_string(&read).unwrap(), KNOWN);
    }

    /// A misspelt owner would otherwise ask for the predefined role of the name.
    #[test]
    fn a_request_refuses_a_field_it_does_not_know() {
        let known = serde_json::to_value(request("viewer", "u")).unwrap();
        assert!(serde_json::from_value::<CreateRoleBindingRequest>(known.clone()).is_ok());
        for (at, field) in [
            ("", "until"),
            ("/spec", "roleOwner"),
            ("/spec", "until"),
            ("/spec/principal", "providerUid"),
        ] {
            let mut more = known.clone();
            more.pointer_mut(at).unwrap()[field] = json!("organization");
            let read = serde_json::from_value::<CreateRoleBindingRequest>(more);
            assert!(read.is_err(), "{at:?}: {field}");
        }
    }

    #[test]
    fn a_node_reads_as_its_path_and_knows_its_kind() {
        for ((node, path), kind) in [
            (json!({"kind": "platform"}), "platform"),
            (json!({"kind": "organization", "org": "acme"}), "orgs/acme"),
            (
                json!({"kind": "folder", "org": "acme", "folder": "eng"}),
                "orgs/acme/folders/eng",
            ),
            (
                json!({"kind": "project", "org": "acme", "project": "web"}),
                "orgs/acme/projects/web",
            ),
        ]
        .into_iter()
        .zip(KINDS)
        {
            let node: Node = serde_json::from_value(node).unwrap();
            assert_eq!((node.to_string().as_str(), node.kind()), (path, kind));
        }
    }

    /// Every scope is a node of the same path, and a folder is the one node that is no scope.
    #[test]
    fn a_scope_is_a_node_and_a_folder_is_no_scope() {
        let n = |s: &str| Name::new(s).unwrap();
        let (org, project) = (n("acme"), n("web"));
        let of_org = Scope::Organization { org: org.clone() };
        let web = Scope::Project {
            org: org.clone(),
            project,
        };
        for scope in [Scope::Platform, of_org, web] {
            let node = Node::from(&scope);
            assert_eq!(node.segments(), scope.segments());
            assert_eq!(node.scope(), Some(scope));
        }
        let folder = n("eng");
        assert_eq!(Node::Folder { org, folder }.scope(), None);
    }

    /// The reasons that a service account's key is refused with, as clients read them.
    #[test]
    fn an_account_key_s_reasons_known_answer() {
        let reasons = [ACCOUNT_DISABLED, KEY_EXPIRED];
        assert_eq!(reasons, ["ACCOUNT_DISABLED", "KEY_EXPIRED"]);
    }

    /// The details of a refusal, as clients parse them.
    #[test]
    fn a_refusal_s_details_known_answer() {
        let details = PermissionDenied {
            permission: "compute.instances.create".into(),
            resource: "orgs/acme/projects/web".into(),
            roles: ["editor", "admin"]
                .map(|r| RoleName::new(r).unwrap())
                .into(),
            custom_roles: Vec::new(),
            more_roles: false,
            reason: None,
            decided_by: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(details).unwrap(),
            json!({
                "permission": "compute.instances.create",
                "resource": "orgs/acme/projects/web",
                "roles": ["editor", "admin"],
                "decided_by": [],
            })
        );
    }

    fn custom(role: &str, owner: &str) -> CreateRoleBindingRequest {
        let mut r = serde_json::to_value(request(role, "u")).unwrap();
        r["spec"]["role_owner"] = json!(owner);
        serde_json::from_value(r).unwrap()
    }

    /// X44: an organization's role is granted in it, the platform's on the platform, and neither has
    /// the name of a predefined role of the platform.
    #[test]
    fn a_role_s_owner_is_named_only_where_it_is() {
        for kind in KINDS {
            let organization = custom("billing", "organization").validate(kind);
            let platform = custom("billing", "platform").validate(kind);
            if kind == NodeKind::Platform {
                assert_eq!(organization, Err(RoleBindingError::TenantRole));
                assert_eq!(platform, Ok(()));
            } else {
                assert_eq!(organization, Ok(()), "{kind:?}");
                assert_eq!(platform, Err(RoleBindingError::PlatformRole), "{kind:?}");
            }
            for owner in ["organization", "platform"] {
                assert_eq!(
                    custom("platform.viewer", owner).validate(kind),
                    Err(RoleBindingError::CustomRoleName),
                    "{owner} on {kind:?}"
                );
            }
        }
    }

    /// X45: an owner of a later release is read as one that is not known, never as none, and is
    /// refused in a request. What is no word at all is not read.
    #[test]
    fn a_request_with_an_owner_that_is_not_known_is_refused() {
        for owner in ["project", "other", "", "Organization"] {
            let request = custom("viewer", owner);
            assert_eq!(request.spec.role_owner, Some(RoleOwner::Other), "{owner:?}");
            for kind in KINDS {
                let refused = Err(RoleBindingError::RoleOwner);
                assert_eq!(request.validate(kind), refused, "{owner:?}");
            }
        }
        for field in ["role_owner", "role_uid"] {
            for no_word in [json!(null), json!(1), json!({"kind": "organization"})] {
                let mut r = serde_json::to_value(request("viewer", "u")).unwrap();
                r["spec"][field] = no_word.clone();
                let read = serde_json::from_value::<CreateRoleBindingRequest>(r);
                assert!(read.is_err(), "{field}: {no_word}");
            }
        }
    }

    /// X31: the role's uid is what a role made again does not have, so a client never gives it.
    #[test]
    fn the_role_s_uid_is_never_taken_from_a_client() {
        for mut r in [request("viewer", "u"), custom("billing", "organization")] {
            assert_eq!(r.validate(NodeKind::Project), Ok(()));
            r.spec.role_uid = Some(Uuid::from_u128(7));
            assert_eq!(
                r.validate(NodeKind::Project),
                Err(RoleBindingError::ServerSet)
            );
        }
    }

    /// X36: the role in a grant, as sent, stored and answered. Only ever added to.
    #[test]
    fn the_grant_s_role_fields_known_answer() {
        const PRINCIPAL: &str = r#""principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"u"}"#;
        for (role, owner, uid) in [
            (r#""role":"viewer""#, None, None),
            (
                r#""role":"billing","role_owner":"organization","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e""#,
                Some(RoleOwner::Organization),
                Some("0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e"),
            ),
            (
                r#""role":"node-reader","role_owner":"platform","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f""#,
                Some(RoleOwner::Platform),
                Some("0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f"),
            ),
        ] {
            let known = format!("{{{role},{PRINCIPAL}}}");
            let read: RoleBindingSpec = serde_json::from_str(&known).unwrap();
            assert_eq!(read.role_owner, owner);
            assert_eq!(read.role_uid, uid.map(|u| u.parse().unwrap()));
            assert_eq!(serde_json::to_string(&read).unwrap(), known);
            let sent: NewRoleBindingSpec = serde_json::from_str(&known).unwrap();
            assert_eq!(serde_json::to_string(&sent).unwrap(), known);
        }
        for (reason, known) in [
            (NotApplied::RoleReplaced, "role_replaced"),
            (NotApplied::RoleUnreadable, "role_unreadable"),
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), json!(known));
        }
    }

    /// X16: the bounds of a role's texts and of its list, at a create and at a change alike.
    #[test]
    fn what_a_custom_role_s_request_refuses() {
        let some = || vec!["compute.instances.get".to_owned()];
        let check = |title: &str, description: &str, permissions: Vec<String>| {
            let create = CreateRoleRequest {
                title: title.to_owned(),
                description: description.to_owned(),
                permissions: permissions.clone(),
            }
            .validate();
            let update = UpdateRoleRequest {
                title: Some(title.to_owned()),
                description: Some(description.to_owned()),
                permissions: Some(permissions),
                etag: None,
            }
            .validate();
            assert_eq!(create, update);
            create
        };
        let named = |n: usize| (0..n).map(|i| format!("a.b.c{i}")).collect::<Vec<_>>();
        assert_eq!(check("", "", some()), Ok(()));
        assert_eq!(check(&"é".repeat(32), &"é".repeat(128), named(128)), Ok(()));
        for bad in [&"a".repeat(65), &"é".repeat(33), "a\nb", "a\u{202E}b"] {
            assert_eq!(check(bad, "", some()), Err(RoleError::Title), "{bad:?}");
        }
        for bad in [&"a".repeat(257), &"é".repeat(129), "a\0b", "a\u{200B}b"] {
            let got = check("", bad, some());
            assert_eq!(got, Err(RoleError::Description), "{bad:?}");
        }
        for bad in [0, 129] {
            assert_eq!(check("", "", named(bad)), Err(RoleError::PermissionCount));
        }
        let twice = [named(3), named(1)].concat();
        assert_eq!(check("", "", twice), Err(RoleError::PermissionTwice));
        let hidden = vec!["compute.instances.get\u{200B}".to_owned()];
        assert_eq!(check("", "", hidden), Err(RoleError::PermissionName));
        assert_eq!(UpdateRoleRequest::default().validate(), Ok(()));
    }

    /// A predefined role is answered as before there were others; a custom one with its owner.
    #[test]
    fn a_role_s_answer_known_answer() {
        let predefined = json!({
            "name": "viewer",
            "title": "Viewer",
            "description": "Reads.",
            "granted_on": ["organization", "folder", "project"],
            "permissions": ["compute.instances.get"],
        });
        let mut custom = predefined.clone();
        for (field, value) in [
            ("name", json!("billing")),
            ("owner", json!("organization")),
            ("uid", json!("0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e")),
            ("etag", json!("7-abc")),
            ("inactive_permissions", json!(["compute.instances.dance"])),
            ("create_time", json!("2026-12-22T10:00:00Z")),
            ("created_by", json!("laptop")),
            ("update_time", json!("2026-12-22T11:00:00Z")),
            ("updated_by", json!("laptop")),
            ("unreadable", json!(true)),
            ("same_name_as_predefined", json!(true)),
        ] {
            custom[field] = value;
        }
        for known in [predefined, custom] {
            let read: Role = serde_json::from_value(known.clone()).unwrap();
            assert_eq!(serde_json::to_value(&read).unwrap(), known);
        }
    }

    /// A refusal by a deny rule names the rule and no role.
    #[test]
    fn a_refusal_by_a_rule_known_answer() {
        let known = json!({
            "permission": "storage.volumes.delete",
            "resource": "orgs/acme/projects/web",
            "roles": [],
            "reason": "DENIED_BY_RULE",
            "decided_by": ["orgs/acme/denyRules/no-deletes"],
        });
        let read: PermissionDenied = serde_json::from_value(known.clone()).unwrap();
        assert_eq!(read.reason.as_deref(), Some(DENIED_BY_RULE));
        assert_eq!(serde_json::to_value(&read).unwrap(), known);
    }

    /// A refusal lists custom roles apart, and only when there are some to tell.
    #[test]
    fn a_refusal_lists_custom_roles_apart() {
        let known = json!({
            "permission": "compute.instances.create",
            "resource": "orgs/acme/projects/web",
            "roles": ["editor", "admin"],
            "custom_roles": ["editor"],
            "decided_by": [],
        });
        let read: PermissionDenied = serde_json::from_value(known.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), known);
    }

    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d";

    /// The three owners an account can have, as JSON, each with the full name of its `app`.
    const OWNERS: [(&str, &str); 3] = [
        (r#"{"kind":"platform"}"#, "platform/serviceAccounts/app"),
        (
            r#"{"kind":"organization","org":"acme"}"#,
            "orgs/acme/serviceAccounts/app",
        ),
        (
            r#"{"kind":"project","org":"acme","project":"dev"}"#,
            "orgs/acme/projects/dev/serviceAccounts/app",
        ),
    ];

    /// A request for a role that can be granted on `node`, to the account `app` of `owner`.
    fn to_account(node: &Node, owner: &str) -> CreateRoleBindingRequest {
        let role = match node.kind() {
            NodeKind::Platform => "platform.viewer",
            _ => "viewer",
        };
        serde_json::from_str(&format!(
            r#"{{"spec":{{"role":"{role}","principal":{{"kind":"service_account","owner":{owner},"account":"app"}}}}}}"#
        ))
        .unwrap()
    }

    fn nodes() -> [Node; 7] {
        let name = |s| Name::new(s).unwrap();
        let organization = |o| Node::Organization { org: name(o) };
        let project = |o, p| Node::Project {
            org: name(o),
            project: name(p),
        };
        [
            Node::Platform {},
            organization("acme"),
            Node::Folder {
                org: name("acme"),
                folder: name("dev"),
            },
            project("acme", "dev"),
            project("acme", "prod"),
            organization("umbrella"),
            project("umbrella", "dev"),
        ]
    }

    /// S-R7, S-R22: which account can be named in a grant on which node, all of it.
    #[test]
    fn a_grant_cannot_name_another_organization_s_account() {
        let (yes, away) = (Ok(()), Err(RoleBindingError::ForeignAccount));
        let beside = Err(RoleBindingError::ProjectAccount);
        let known = [
            [yes, away, away, away, away, away, away],
            [away, yes, yes, yes, yes, away, away],
            [away, beside, beside, yes, beside, away, away],
        ];
        for ((owner, _), known) in OWNERS.into_iter().zip(known) {
            for (node, known) in nodes().iter().zip(known) {
                let got = to_account(node, owner).validate_on(node);
                assert_eq!(got, known, "{owner} on {node}");
            }
        }
    }

    /// S-R22 (Q677 a), and the refusal's words.
    #[test]
    fn a_grant_on_one_project_cannot_name_another_s_account() {
        let [_, _, _, dev, prod, ..] = nodes();
        let ask = |node| to_account(node, OWNERS[2].0).validate_on(node);
        assert_eq!(ask(&dev), Ok(()));
        let text = ask(&prod).unwrap_err().to_string();
        assert!(text.ends_with("only in its own project"), "{text}");
    }

    /// #552: support has a role by an approval alone, whatever the role and the node are.
    #[test]
    fn no_request_grants_support_a_role() {
        for node in nodes() {
            let role = match node.kind() {
                NodeKind::Platform => "platform.viewer",
                _ => "viewer",
            };
            let mut r = request(role, "u");
            assert_eq!(r.validate_on(&node), Ok(()), "{node}");
            r.spec.principal = Principal::PlatformSupport {};
            let refused = Err(RoleBindingError::PlatformSupport);
            assert_eq!(r.validate_on(&node), refused, "{node}");
        }
        // It has no field, so nothing says which administrator it would be for.
        let named = json!({"kind": "platform_support", "id": "alice"});
        assert!(serde_json::from_value::<Principal>(named).is_err());
    }

    /// What is asked of a binding on a kind of node is asked on each node.
    #[test]
    fn a_request_is_checked_whole_on_its_node() {
        for node in nodes() {
            let on_platform = node.kind() == NodeKind::Platform;
            let tenant_role = request("viewer", "u").validate_on(&node);
            assert_eq!(tenant_role.is_ok(), !on_platform, "{node}");
            let role = ["viewer", "platform.viewer"][usize::from(on_platform)];
            assert_eq!(request(role, "u").validate_on(&node), Ok(()));
            let bad = request(role, "").validate_on(&node);
            assert_eq!(bad, Err(RoleBindingError::PrincipalId));
        }
    }

    /// S-R7: the uid is what an account made again does not have, so a client never gives it.
    #[test]
    fn the_account_s_uid_is_never_taken_from_a_client() {
        let [_, acme, ..] = nodes();
        let mut r = to_account(&acme, OWNERS[1].0);
        assert_eq!(r.validate_on(&acme), Ok(()));
        let Principal::ServiceAccount(account) = &mut r.spec.principal else {
            unreachable!()
        };
        account.account_uid = Some(Uuid::nil());
        assert_eq!(r.validate_on(&acme), Err(RoleBindingError::ServerSet));
    }

    /// The grantee of a grant, as sent, stored and answered. Only ever added to.
    #[test]
    fn the_grant_s_principal_known_answer() {
        let identity = format!(r#""provider":"corp","provider_uid":"{UID}","id":"u""#);
        let mut known = vec![
            format!(r#"{{"kind":"user",{identity}}}"#),
            format!(r#"{{"kind":"group",{identity}}}"#),
        ];
        for (owner, _) in OWNERS {
            known.push(format!(
                r#"{{"kind":"service_account","owner":{owner},"account":"app","account_uid":"{UID}"}}"#
            ));
        }
        known.push(r#"{"kind":"platform_support"}"#.to_owned());
        for known in known {
            let read: Principal = serde_json::from_str(&known).unwrap();
            assert_eq!(serde_json::to_string(&read).unwrap(), known);
        }
        for (reason, known) in [
            (NotApplied::MisplacedAccount, "misplaced_account"),
            (NotApplied::AccountGone, "account_gone"),
        ] {
            assert_eq!(serde_json::to_value(reason).unwrap(), json!(known));
        }
    }

    /// An account without its owner, or with one that cannot own any, is refused and never taken
    /// for another's; so is any other form than the one that is written.
    #[test]
    fn an_account_without_its_owner_is_refused() {
        let good = json!({
            "kind": "service_account",
            "owner": {"kind": "project", "org": "acme", "project": "dev"},
            "account": "app",
            "account_uid": UID,
        });
        let read = |v: &serde_json::Value| serde_json::from_value::<Principal>(v.clone());
        assert!(read(&good).is_ok());
        for field in ["kind", "owner", "account"] {
            let mut less = good.clone();
            less.as_object_mut().unwrap().remove(field);
            assert!(read(&less).is_err(), "{field} left out");
        }
        for (field, value) in [
            ("owner", json!(null)),
            ("owner", json!("organization")),
            ("owner", json!({"org": "acme"})),
            ("owner", json!({"kind": "organization"})),
            ("owner", json!({"kind": "project", "org": "acme"})),
            ("owner", json!({"kind": "project", "project": "dev"})),
            ("owner", json!({"kind": "platform", "org": "acme"})),
            (
                "owner",
                json!({"kind": "organization", "org": "acme", "project": "dev"}),
            ),
            (
                "owner",
                json!({"kind": "folder", "org": "acme", "folder": "dev"}),
            ),
            ("account", json!("projects/dev/app")),
            ("account_uid", json!(null)),
            ("provider", json!("corp")),
            ("kind", json!("user")),
            ("kind", json!("robot")),
        ] {
            let mut other = good.clone();
            other[field] = value.clone();
            assert!(read(&other).is_err(), "{field}: {value}");
        }
    }

    /// S-R23: accounts of one name have three full names, each under its owner.
    #[test]
    fn an_account_s_full_name_has_its_owner() {
        for (owner, known) in OWNERS {
            let owner: AccountOwner = serde_json::from_str(owner).unwrap();
            assert_eq!(owner.full_name(&Name::new("app").unwrap()), known);
        }
    }

    #[test]
    fn a_service_account_known_answer() {
        let known = json!({
            "metadata": {
                "name": "app",
                "owner": {"kind": "project", "org": "acme", "project": "dev"},
                "owner_uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e",
                "uid": UID,
                "etag": "7-abc",
                "create_time": "2026-12-22T10:00:00Z",
                "created_by": "laptop",
            },
            "spec": {"disabled": false},
            "status": {"keys": [{
                "name": "ci",
                "fingerprint": format!("torngatk1-sha256:{}", "0f".repeat(32)),
                "create_time": "2026-12-22T10:00:00Z",
                "expire_time": "2027-03-22T10:00:00Z",
                "created_by": "laptop",
            }]},
        });
        let read: ServiceAccount = serde_json::from_value(known.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), known);
        let more = json!({"disabled": false, "roles": []});
        assert!(serde_json::from_value::<ServiceAccountSpec>(more).is_err());
        let empty: CreateServiceAccountRequest = serde_json::from_value(json!({})).unwrap();
        assert!(!empty.spec.disabled);
    }

    /// U6: 1 to 16 ranges, each with the bits after its number zero, and never every address there is.
    /// An IPv4 address that a caller has as an IPv6 one is that IPv4 address (U5).
    #[test]
    fn usable_from_takes_only_proper_ranges() {
        let read = |range: &str| {
            let spec = json!({"usable_from": {"addresses": [range]}});
            serde_json::from_value::<ServiceAccountSpec>(spec)
        };
        for ok in [
            "203.0.113.0/24",
            "203.0.113.7/32",
            "128.0.0.0/1",
            "2001:db8:12::/48",
            "2001:db8::7/128",
            "8000::/1",
        ] {
            let spec = read(ok).unwrap();
            assert_eq!(spec.validate(), Ok(()), "{ok}");
            assert_eq!(spec.usable_from.unwrap().addresses[0].to_string(), ok);
        }
        for bad in [
            "0.0.0.0/0",
            "::/0",
            "203.0.113.7/24",
            "2001:db8::1/64",
            "203.0.113.0/33",
            "2001:db8::/129",
            "203.0.113.0",
            "203.0.113.0/",
            "203.0.113.0/024",
            "203.0.113.0/+24",
            "203.0.113.0/255.255.255.0",
            "::ffff:203.0.113.0/120",
            "fe80::%eth0/64",
            "app.example/24",
            "",
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
        let range = IpRange::parse("203.0.113.0/24").unwrap();
        for (many, ok) in [(0, false), (1, true), (16, true), (17, false)] {
            let addresses = vec![range; many];
            let from = UsableFrom { addresses };
            assert_eq!(from.validate().is_ok(), ok, "{many}");
        }
        let addresses = ["203.0.113.0/24", "2001:db8:12::/48"];
        let addresses = addresses.map(|r| IpRange::parse(r).unwrap()).to_vec();
        let from = UsableFrom { addresses };
        for (address, has) in [
            ("203.0.113.0", true),
            ("203.0.113.255", true),
            ("203.0.112.255", false),
            ("203.0.114.0", false),
            ("::ffff:203.0.113.9", true),
            ("::ffff:203.0.114.9", false),
            ("2001:db8:12:ffff::1", true),
            ("2001:db8:13::", false),
            // The bits of 203.0.113.0, as an IPv6 address.
            ("cb00:7100::", false),
        ] {
            assert_eq!(from.has(address.parse().unwrap()), has, "{address}");
        }
        for not_all in [json!({}), json!({"addresses": [], "networks": []})] {
            assert!(serde_json::from_value::<UsableFrom>(not_all).is_err());
        }
    }

    /// Q672 a: every key ends, after 90 days when nothing is said, and at most 366.
    #[test]
    fn a_service_account_s_key_always_ends() {
        let now = OffsetDateTime::UNIX_EPOCH;
        let ask = |expire_time| {
            let request = CreateServiceAccountKeyRequest {
                name: Name::new("ci").unwrap(),
                fingerprint: String::new(),
                expire_time,
            };
            request.expires(now)
        };
        assert_eq!(ask(None), Ok(now + Duration::days(90)));
        for ok in [Duration::SECOND, Duration::days(366)] {
            assert_eq!(ask(Some(now + ok)), Ok(now + ok));
        }
        let over = Duration::days(366) + Duration::NANOSECOND;
        for bad in [-Duration::SECOND, Duration::ZERO, over] {
            assert_eq!(ask(Some(now + bad)), Err(KeyLifetimeError), "{bad}");
        }
        let text = KeyLifetimeError.to_string();
        assert!(text.ends_with("at most 366 days from now"), "{text}");
    }
}

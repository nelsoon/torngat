//! Why somebody has a permission in a place, or does not: `POST /v1/orgs/{org}/policy:troubleshoot`.
//!
//! The answer says what a request of theirs would be told now, and each role binding and deny rule about
//! them with what it does to this permission. It decides nothing and changes nothing.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Name;
use crate::iam::{
    AccountOwner, Node, Principal, RoleBinding, RoleName, present, valid_principal_id,
};
use crate::suspension::SuspensionLevel;

/// Most groups that a person can be asked about with: as many as a sign-in takes from a token.
pub const MAX_ASKED_GROUPS: usize = 256;

/// The question.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TroubleshootPolicyRequest {
    /// A user or a service account of this organization, named as in a role binding, or the platform's
    /// support. A local user is one of the provider `local`, by their uid.
    pub principal: Principal,
    /// The permission, as `iam.roleBindings.create`.
    pub permission: String,
    /// The organization, or a folder or a project of it: the kind of place that a request asks the permission
    /// on. Another is refused.
    pub node: Node,
    /// The groups that the user is in, by their identifiers at the provider: only the user's token says
    /// them. Left out, the answer can be `depends_on_groups`. An empty list is for a user in
    /// no group: `whoami` shows them an empty list too. Where it shows `null`, the token does not say, and this
    /// is left out. For the users of a provider without a `groups_claim`, no group is taken, nor for a local
    /// user, whose groups the organization knows.
    #[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub groups: Option<Vec<String>>,
}

/// What is wrong with a question. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TroubleshootError {
    #[error("node: give the organization of the path, or a folder or a project of it")]
    Node,
    #[error(
        "principal: a group asks for nothing itself. Give a user, and the group's id in groups"
    )]
    Group,
    #[error(
        "principal: people and service accounts of another organization cannot be explained here. Ask an \
         administrator of that organization to check their account, and list the role bindings that name \
         them here"
    )]
    AnotherOrganization,
    #[error("principal.organization is left out for the organization's own people")]
    OwnOrganization,
    #[error("principal: only a service account of the organization itself can be asked about")]
    AccountOwner,
    #[error("principal: the uids are set by the server")]
    ServerSet,
    #[error("principal.id is not one that a provider can give")]
    PrincipalId,
    #[error("groups is given with a user of an identity provider only")]
    GroupsOfAccount,
    #[error("groups has at most {MAX_ASKED_GROUPS}, each an id that a provider can give")]
    Groups,
}

impl TroubleshootPolicyRequest {
    /// Whether it can be asked at all.
    pub fn validate(&self) -> Result<(), TroubleshootError> {
        use TroubleshootError as E;
        match &self.principal {
            Principal::Group(_) => return Err(E::Group),
            Principal::User(who) => {
                if who.provider_uid.is_some() || who.organization_uid.is_some() {
                    return Err(E::ServerSet);
                }
                if !valid_principal_id(&who.id) {
                    return Err(E::PrincipalId);
                }
            }
            Principal::ServiceAccount(account) => {
                if account.account_uid.is_some() {
                    return Err(E::ServerSet);
                }
                if self.groups.is_some() {
                    return Err(E::GroupsOfAccount);
                }
            }
            Principal::PlatformSupport {} if self.groups.is_some() => {
                return Err(E::GroupsOfAccount);
            }
            Principal::PlatformSupport {} => {}
        }
        let groups = self.groups.as_deref().unwrap_or_default();
        if groups.len() > MAX_ASKED_GROUPS || !groups.iter().all(|g| valid_principal_id(g)) {
            return Err(E::Groups);
        }
        Ok(())
    }

    /// The same, in `org`. Whether there are such a permission, a principal and a node, only the server
    /// knows.
    pub fn validate_in(&self, org: &Name) -> Result<(), TroubleshootError> {
        use TroubleshootError as E;
        self.validate()?;
        if self.node.org() != Some(org) {
            return Err(E::Node);
        }
        let from = match &self.principal {
            Principal::User(who) => match &who.organization {
                Some(of) if of == org => return Err(E::OwnOrganization),
                of => of.as_ref(),
            },
            Principal::ServiceAccount(account) => match &account.owner {
                AccountOwner::Organization { org: of } => Some(of),
                AccountOwner::Project { org: of, .. } if of != org => Some(of),
                AccountOwner::Project { .. } | AccountOwner::Platform {} => {
                    return Err(E::AccountOwner);
                }
            },
            Principal::PlatformSupport {} => None,
            Principal::Group(_) => return Err(E::Group),
        };
        match from {
            Some(from) if from != org => Err(E::AnotherOrganization),
            _ => Ok(()),
        }
    }
}

/// The answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TroubleshootPolicyResult {
    pub access: TroubleshootAccess,
    /// Why nothing could be decided. Only with `undecided`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub undecided: Option<UndecidedReason>,
    /// When it was decided. A condition can say something else at another time.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub principal: TroubleshotPrincipal,
    /// The role bindings about the principal, in the place asked about and above it. Those that give the permission come
    /// first. One that cannot be read is here too, as it can be about anybody.
    pub role_bindings: Vec<TroubleshotRoleBinding>,
    /// Whether there are more role bindings than are shown.
    pub truncated: bool,
    /// The deny rules about the principal and the permission, by name. While one of them denies, a new role
    /// does not help.
    pub deny_rules: Vec<TroubleshotDenyRule>,
    /// The suspension that refuses the permission there, also when something else does.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suspension: Option<TroubleshotSuspension>,
    /// The predefined roles that would give the permission, when none does and no deny rule refuses it. The list
    /// is empty while the principal does not belong to the organization.
    pub roles: Vec<RoleName>,
    /// The same of the organization's custom roles; none is named for a service account.
    pub custom_roles: Vec<RoleName>,
    /// What a request needs too, and this answer does not say.
    pub not_checked: Vec<NotChecked>,
}

/// What a request of theirs that needs this one permission would be told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum TroubleshootAccess {
    Allowed,
    Denied,
    /// Only a suspension refuses it. A request that only takes access away may still go through.
    Suspended,
    /// Nothing can be decided now, and a request is refused: `undecided` says why.
    Undecided,
    /// It is refused, and could be allowed to somebody in some group: ask again with `groups`.
    DependsOnGroups,
    /// Any word this version does not know, one of a later release.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// Why nothing could be decided.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum UndecidedReason {
    /// A condition that makes the difference has no answer now: try again.
    ConditionUnanswered,
    /// A deny rule of the organization cannot be read. Everybody there but the super admin is refused
    /// until it is deleted.
    DenyRulesUnreadable,
    /// A record that the decision needs cannot be read.
    RecordUnreadable,
    /// There are more role bindings in one place, or more conditions, than are decided on.
    LimitExceeded,
    /// Any word this version does not know, one of a later release.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// The principal as they are now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TroubleshotPrincipal {
    /// Whether they belong to the organization now: who does not has nothing in it, whatever the role
    /// bindings say. Always true for the platform's support. Absent when that could not be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub belongs: Option<bool>,
    /// Whether the service account, the local user, or the identity provider of the user is disabled: they
    /// cannot make a request then, whatever `access` says.
    pub disabled: bool,
    /// Whether they are a service account, and this is a permission that no role gives to one.
    pub withheld: bool,
    /// Whether the user's groups were said. Never of a provider that says none.
    pub groups_stated: bool,
}

/// A role binding, and what it does to the permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TroubleshotRoleBinding {
    pub effect: RoleBindingEffect,
    /// With `condition_needs_tag`: the tags that the condition needs and that are not there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_tags: Vec<Name>,
    pub role_binding: RoleBinding,
}

/// What a role binding does to the permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum RoleBindingEffect {
    /// It gives it.
    Gives,
    /// It would give it, and its condition is false now. So is that of an approved access whose time is over.
    ConditionFalse,
    /// It would give it, and its condition needs a tag that is not there.
    ConditionNeedsTag,
    /// It would give it, and its condition has no answer now.
    ConditionUnanswered,
    /// It would give it when its condition is true. No answer was needed: it makes no difference.
    ConditionNotNeeded,
    /// It gives it to a group, and the user's groups were not said.
    GroupNotStated,
    /// It gives nobody anything now: its `status` says why.
    NotApplied,
    /// It is about an earlier principal of the same name: the identity provider or the service account was
    /// deleted and made again.
    EarlierPrincipal,
    /// Its role does not have the permission.
    RoleLacksPermission,
    /// Any word this version does not know, one of a later release.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// A deny rule, and what it does to the permission.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TroubleshotDenyRule {
    pub name: Name,
    pub effect: DenyRuleEffect,
    /// With `condition_needs_tag`: the tags that the condition needs and that are not there.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_tags: Vec<Name>,
}

/// What a deny rule does to the permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum DenyRuleEffect {
    /// It denies it.
    Denies,
    /// It does not deny it now: its condition is false.
    ConditionFalse,
    /// It denies it: its condition needs a tag that is not there.
    ConditionNeedsTag,
    /// Its condition has no answer now, so nothing that it could deny is allowed.
    ConditionUnanswered,
    /// It denies it when its condition is true. No answer was needed: it makes no difference.
    ConditionNotNeeded,
    /// Any word this version does not know, one of a later release.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

/// The suspension that refuses the permission, as a refusal names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TroubleshotSuspension {
    /// The organization or the project that is suspended.
    pub node: Node,
    /// Absent, as are the other two, when its record cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub level: Option<SuspensionLevel>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// What an answer does not say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum NotChecked {
    /// Whether they can sign in, or their key works, and from where.
    SignIn,
    /// Whether the organization's constraints and quotas take the request.
    ConstraintsAndQuotas,
    /// Whether the resource is there, and in a state that takes the request.
    Resource,
    /// To give a role takes also to hold what it gives.
    GivingARole,
    /// A request can need more than this one permission.
    OtherPermissions,
    /// Any word this version does not know, one of a later release.
    #[serde(other)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

impl NotChecked {
    /// Every one that this version knows.
    pub const ALL: [Self; 5] = [
        Self::SignIn,
        Self::ConstraintsAndQuotas,
        Self::Resource,
        Self::GivingARole,
        Self::OtherPermissions,
    ];
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn asked(principal: Value, node: Value, groups: Option<Value>) -> Option<TroubleshootError> {
        let mut body = json!({"principal": principal, "permission": "iam.roles.get", "node": node});
        if let Some(groups) = groups {
            body["groups"] = groups;
        }
        let read: TroubleshootPolicyRequest = serde_json::from_value(body).unwrap();
        read.validate_in(&Name::new("acme").unwrap()).err()
    }

    /// Whom can be asked about, and where: nobody of another organization, which is said by what is sent
    /// and never by what is stored.
    #[test]
    fn a_question_is_about_the_organization_s_own() {
        use TroubleshootError as E;
        let acme = || json!({"kind": "organization", "org": "acme"});
        let ann = || json!({"kind": "user", "provider": "corp", "id": "ann"});
        let account =
            |owner: Value| json!({"kind": "service_account", "owner": owner, "account": "app"});
        let uid = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
        let with = |mut principal: Value, field: &str, value: &str| {
            principal[field] = json!(value);
            principal
        };
        let project = |org: &str| json!({"kind": "project", "org": org, "project": "web"});
        let folder = json!({"kind": "folder", "org": "acme", "folder": "eu"});
        for (principal, node) in [
            (ann(), acme()),
            (ann(), project("acme")),
            (ann(), folder),
            (account(acme()), acme()),
            (json!({"kind": "platform_support"}), acme()),
        ] {
            assert_eq!(asked(principal.clone(), node, None), None, "{principal}");
        }
        for (principal, want) in [
            (
                json!({"kind": "group", "provider": "corp", "id": "ops"}),
                E::Group,
            ),
            (
                with(ann(), "organization", "partner"),
                E::AnotherOrganization,
            ),
            (with(ann(), "organization", "acme"), E::OwnOrganization),
            (with(ann(), "provider_uid", uid), E::ServerSet),
            (with(ann(), "organization_uid", uid), E::ServerSet),
            (with(ann(), "id", ""), E::PrincipalId),
            (account(json!({"kind": "platform"})), E::AccountOwner),
            (account(project("acme")), E::AccountOwner),
            (account(project("partner")), E::AnotherOrganization),
            (
                account(json!({"kind": "organization", "org": "partner"})),
                E::AnotherOrganization,
            ),
            (with(account(acme()), "account_uid", uid), E::ServerSet),
        ] {
            assert_eq!(
                asked(principal.clone(), acme(), None),
                Some(want),
                "{principal}"
            );
        }
        for node in [json!({"kind": "platform"}), project("partner")] {
            assert_eq!(asked(ann(), node.clone(), None), Some(E::Node), "{node}");
        }
        for (groups, want) in [
            (json!([]), None),
            (json!(vec!["g"; MAX_ASKED_GROUPS]), None),
            (json!(vec!["g"; MAX_ASKED_GROUPS + 1]), Some(E::Groups)),
            (json!([""]), Some(E::Groups)),
        ] {
            assert_eq!(asked(ann(), acme(), Some(groups)), want);
        }
        for who in [account(acme()), json!({"kind": "platform_support"})] {
            let groups = asked(who, acme(), Some(json!([])));
            assert_eq!(groups, Some(E::GroupsOfAccount));
        }
    }

    /// `null` is not "not said", and a field that is not known is refused: the answer would be about another
    /// question.
    #[test]
    fn a_question_is_read_whole() {
        let good = json!({
            "principal": {"kind": "user", "provider": "corp", "id": "ann"},
            "permission": "iam.roles.get", "node": {"kind": "organization", "org": "acme"},
        });
        let read = |body: Value| serde_json::from_value::<TroubleshootPolicyRequest>(body).is_ok();
        assert!(read(good.clone()));
        for (field, value) in [("groups", json!(null)), ("group", json!(["ops"]))] {
            let mut bad = good.clone();
            bad[field] = value;
            assert!(!read(bad), "{field}");
        }
    }
}

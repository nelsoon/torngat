//! Deny rules: what callers of an organization may not do in it, whatever their roles give.
//!
//! A rule names who it is about, whom of them it lets through, and permissions; it sits on the
//! organization or on one of its projects, and reaches everything below. Nothing below lifts it. A
//! rule is never changed: it is deleted, and another is made.
//!
//! In doubt a rule applies. So no word of one is ever passed over: a kind of principal, a set or a
//! field that is not known is refused, in a request and in what is stored.
//!
//! This module has the request with its bounds, and the answer.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::condition::{Condition, ConditionError, NewCondition};
use crate::external::{ExternalError, two_customers};
use crate::iam::{AccountRef, Identity, Node, NodeKind, present, valid_principal_id};
use crate::{Etag, Name};

/// Most deny rules of an organization, those on its projects among them.
pub const MAX_DENY_RULES_PER_ORGANIZATION: usize = 32;
/// Most principals that a rule is about; it has at least one.
pub const MAX_DENY_PRINCIPALS: usize = 4;
/// Most principals that a rule lets through.
pub const MAX_DENY_EXCEPTIONS: usize = 4;
/// Most permissions that a rule names.
pub const MAX_DENY_PERMISSIONS: usize = 16;

/// What is wrong with a deny rule. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DenyRuleError {
    #[error("a deny rule is on an organization or a project only")]
    Node,
    #[error("a deny rule names 1 to {MAX_DENY_PRINCIPALS} principals")]
    PrincipalCount,
    #[error("a deny rule has at most {MAX_DENY_EXCEPTIONS} exceptions")]
    ExceptionCount,
    #[error("an exception for \"all\" would let everyone through")]
    ExceptAll,
    #[error("a principal's id is not one a provider can give")]
    PrincipalId,
    #[error("a deny rule names service accounts of its own organization only")]
    ForeignAccount,
    #[error("principals' provider_uid, organization_uid and account_uid are set by the server")]
    ServerSet,
    #[error("a principal's organization is another one than the rule's own")]
    OwnOrganization,
    #[error("a principal's organization: {0}")]
    External(ExternalError),
    #[error(
        "a deny rule names a permission or a set, and at most {MAX_DENY_PERMISSIONS} permissions"
    )]
    PermissionCount,
    #[error("a permission or a set is there twice")]
    Twice,
    #[error(transparent)]
    Condition(#[from] ConditionError),
}

/// Who a rule is about, or lets through. `all` means the organization's own callers and the people of
/// another organization that come to it: never an administrator's key, nor the people of the platform.
///
/// Of a user or a group the provider's uid and the identifier count, of a service account its uid:
/// one deleted and made again under its name is another, which the rule does not name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum DenyPrincipal {
    // Braces, as serde lets a variant without them take any field.
    /// Every caller of the organization, and of another one in it.
    All {},
    /// Every person, of any provider of the organization or of another one. In `except`: the
    /// organization's own people alone, as somebody of another one is let through only by name or by
    /// `external`.
    Users {},
    /// Every service account, whoever acts as it. In `except`: the organization's own programs alone, as a
    /// service of another organization that acts as one is let through only by that account's name or by
    /// `external`.
    ServiceAccounts {},
    User(Identity),
    /// Every user of a group. No service account is in one.
    Group(Identity),
    ServiceAccount(AccountRef),
    /// Everybody who comes from another organization: its people and, once they can come, its services.
    /// In a request, both must have agreed that its people may come (`externalOrganizations`).
    External(ExternalOrganization),
}

impl DenyPrincipal {
    /// The other organization that it names, if it does.
    pub fn organization(&self) -> Option<&Name> {
        match self {
            Self::User(who) | Self::Group(who) => who.organization.as_ref(),
            Self::External(other) => Some(&other.organization),
            _ => None,
        }
    }
}

/// Another organization, as a deny rule names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExternalOrganization {
    pub organization: Name,
    /// Set by the server, and refused in a request: the organization's uid.
    #[cfg_attr(feature = "schema", schemars(with = "Uuid"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub organization_uid: Option<Uuid>,
}

/// Permissions by one name.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum PermissionSet {
    /// Whatever does more than get or list, a console among them; but for deleting a deny rule, which no
    /// rule denies.
    Changes,
}

/// What a request asks of a deny rule.
///
/// Stored as it is too, but for the condition, which is stored beside it: the same field of an answer
/// is in [`DenyRuleSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "DenyRuleSpecInput"))]
#[serde(deny_unknown_fields)]
pub struct NewDenyRuleSpec {
    pub principals: Vec<DenyPrincipal>,
    /// Those of them that it lets through.
    #[serde(default)]
    pub except: Vec<DenyPrincipal>,
    /// By name. Whether there is such a one, and whether a rule may deny it, only the server knows.
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub sets: Vec<PermissionSet>,
    /// The rule refuses unless this is false; left out when it always refuses.
    #[cfg_attr(feature = "schema", schemars(with = "NewCondition"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub condition: Option<NewCondition>,
}

/// Body of a `POST` on an organization's `denyRules`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateDenyRuleRequest {
    /// The organization itself, or a project of it.
    pub node: Node,
    pub spec: NewDenyRuleSpec,
}

impl CreateDenyRuleRequest {
    pub fn validate(&self) -> Result<(), DenyRuleError> {
        let of = |uid: Option<Uuid>| uid.is_none().then_some(()).ok_or(DenyRuleError::ServerSet);
        for p in self.spec.principals.iter().chain(&self.spec.except) {
            match p {
                DenyPrincipal::User(who) | DenyPrincipal::Group(who) => {
                    of(who.provider_uid.or(who.organization_uid))?;
                    if !valid_principal_id(&who.id) {
                        return Err(DenyRuleError::PrincipalId);
                    }
                }
                DenyPrincipal::ServiceAccount(account) => of(account.account_uid)?,
                DenyPrincipal::External(other) => of(other.organization_uid)?,
                DenyPrincipal::All {}
                | DenyPrincipal::Users {}
                | DenyPrincipal::ServiceAccounts {} => {}
            }
            if let (Some(own), Some(other)) = (self.node.org(), p.organization())
                && let Err(e @ ExternalError::System) = two_customers(own, other)
            {
                return Err(DenyRuleError::External(e));
            }
        }
        (self.spec.condition.as_ref()).map_or(Ok(()), NewCondition::validate)?;
        self.spec.check_on(&self.node)
    }
}

impl NewDenyRuleSpec {
    /// Whether a rule on `node` can say this: for a request and for what is stored alike, so not
    /// what a later release could judge another way of the same text.
    pub fn check_on(&self, node: &Node) -> Result<(), DenyRuleError> {
        if !matches!(node.kind(), NodeKind::Organization | NodeKind::Project) {
            return Err(DenyRuleError::Node);
        }
        if !(1..=MAX_DENY_PRINCIPALS).contains(&self.principals.len()) {
            return Err(DenyRuleError::PrincipalCount);
        }
        if self.except.len() > MAX_DENY_EXCEPTIONS {
            return Err(DenyRuleError::ExceptionCount);
        }
        if self.except.contains(&DenyPrincipal::All {}) {
            return Err(DenyRuleError::ExceptAll);
        }
        for p in self.principals.iter().chain(&self.except) {
            if let DenyPrincipal::ServiceAccount(a) = p
                && a.owner.node().org() != node.org()
            {
                return Err(DenyRuleError::ForeignAccount);
            }
            let other = p.organization();
            if other.is_some() && other == node.org() {
                return Err(DenyRuleError::OwnOrganization);
            }
        }
        let (permissions, sets) = (&self.permissions, &self.sets);
        if permissions.len() > MAX_DENY_PERMISSIONS || permissions.is_empty() && sets.is_empty() {
            return Err(DenyRuleError::PermissionCount);
        }
        let once = permissions.iter().collect::<BTreeSet<_>>().len() == permissions.len()
            && sets.iter().collect::<BTreeSet<_>>().len() == sets.len();
        if once {
            Ok(())
        } else {
            Err(DenyRuleError::Twice)
        }
    }
}

/// What the server says of a deny rule beside what was asked. Of one that cannot be used
/// (`unreadable`) only the name and the etag are there.
///
/// [`DenyRuleState::Unreadable`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DenyRuleMeta {
    /// In paths too, and in the refusals it makes.
    ///
    /// Not always a [`crate::Name`], when it is no rule that this server made.
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
    /// The organization, or a project of it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node: Option<Node>,
    /// The uid that the organization or the project had when the rule was made.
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

/// Whether a deny rule holds anything.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum DenyRuleState {
    /// It counts; one with a condition, unless that is false.
    Active,
    /// It is on a project that is gone: it refuses nothing any more, also when another project has
    /// the name, and still counts among the organization's.
    NodeGone,
    /// What is stored is no rule that this version can use. Until it is deleted, every caller of the
    /// organization is refused all that a rule can deny.
    Unreadable,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[cfg_attr(feature = "schema", schemars(skip))]
    #[serde(other)]
    Other,
}

/// What became of a local user whom a deny rule or a request for access names.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(transform = crate::schema::open))]
#[serde(rename_all = "snake_case")]
pub enum NamedUserState {
    /// They are there, and are not disabled.
    Active,
    /// Nothing signs in as them. A rule about them holds once they are enabled again.
    Disabled,
    /// They were deleted: a rule about them is about nobody. One created again under their name is another.
    Gone,
    /// Any word this version does not know, one of a later release: in an answer alone.
    #[cfg_attr(feature = "schema", schemars(skip))]
    #[serde(other)]
    Other,
}

/// A local user of the organization that a deny rule names, or who asked for access, approved it or ended it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NamedUser {
    /// The user's uid, as what names them has it.
    pub id: String,
    /// The name that they have now. Absent when they are gone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub state: NamedUserState,
}

/// Computed when a rule is read, never stored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DenyRuleStatus {
    /// Absent while what it is on cannot be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state: Option<DenyRuleState>,
    /// The organization's own local users among the rule's principals and exceptions. Of one of another
    /// organization nothing is said, and one whose record cannot be read is left out. Absent: there is
    /// none, or it could not be told.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub local_users: Vec<NamedUser>,
}

/// What a deny rule says: what was asked, with the uids that the server set.
///
/// The fields of [`NewDenyRuleSpec`], but for the condition, which has the tags that it names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DenyRuleSpec {
    pub principals: Vec<DenyPrincipal>,
    /// Those of them that it lets through.
    #[serde(default)]
    pub except: Vec<DenyPrincipal>,
    /// By name.
    #[serde(default)]
    pub permissions: Vec<String>,
    #[serde(default)]
    pub sets: Vec<PermissionSet>,
    /// The rule refuses unless this is false; absent when it always refuses.
    #[cfg_attr(feature = "schema", schemars(with = "Condition"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub condition: Option<Condition>,
}

impl DenyRuleSpec {
    /// What `spec` says, with `condition` as it is stored, whatever `spec` asked for.
    pub fn new(spec: NewDenyRuleSpec, condition: Option<Condition>) -> Self {
        let NewDenyRuleSpec {
            principals,
            except,
            permissions,
            sets,
            condition: _,
        } = spec;
        Self {
            principals,
            except,
            permissions,
            sets,
            condition,
        }
    }
}

/// A deny rule as an answer shows it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DenyRule {
    pub metadata: DenyRuleMeta,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<DenyRuleSpec>,
    pub status: DenyRuleStatus,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn request() -> Value {
        json!({
            "node": {"kind": "project", "org": "acme", "project": "prod"},
            "spec": {
                "principals": [
                    {"kind": "users"},
                    {"kind": "group", "provider": "corp", "id": "ops"},
                ],
                "except": [{
                    "kind": "service_account",
                    "owner": {"kind": "project", "org": "acme", "project": "prod"},
                    "account": "deploy",
                }],
                "permissions": ["storage.volumes.delete"],
                "sets": ["changes"],
            },
        })
    }

    fn check(v: &Value) -> Result<(), DenyRuleError> {
        serde_json::from_value::<CreateDenyRuleRequest>(v.clone())
            .unwrap()
            .validate()
    }

    fn with(at: &str, value: Value) -> Value {
        let mut v = request();
        *v.pointer_mut(at).unwrap() = value;
        v
    }

    #[test]
    fn a_deny_rule_s_request_known_answer() {
        let v = request();
        assert_eq!(check(&v), Ok(()));
        let read: CreateDenyRuleRequest = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(serde_json::to_value(read).unwrap(), v);
        for kind in ["all", "users", "service_accounts"] {
            let one = with("/spec/principals", json!([{"kind": kind}]));
            assert_eq!(check(&one), Ok(()), "{kind}");
        }
    }

    /// The bounds, and what a rule cannot say.
    #[test]
    fn a_deny_rule_is_bounded() {
        let group = |n: usize| json!({"kind": "group", "provider": "corp", "id": n.to_string()});
        let groups = |n| Value::from((0..n).map(group).collect::<Vec<_>>());
        let names = |n: usize| json!((0..n).map(|i| format!("a.b.c{i}")).collect::<Vec<_>>());
        let uid = json!(Uuid::nil());
        let mut of_a_provider = group(1);
        of_a_provider["provider_uid"] = uid.clone();
        let mut account = request()["spec"]["except"][0].clone();
        account["account_uid"] = uid;
        let mut foreign = request()["spec"]["except"][0].clone();
        foreign["owner"]["org"] = json!("umbrella");
        let mut nothing = with("/spec/permissions", json!([]));
        nothing["spec"]["sets"] = json!([]);
        for (v, want) in [
            (with("/spec/principals", groups(4)), Ok(())),
            (
                with("/spec/principals", groups(5)),
                Err(DenyRuleError::PrincipalCount),
            ),
            (
                with("/spec/principals", groups(0)),
                Err(DenyRuleError::PrincipalCount),
            ),
            (with("/spec/except", groups(4)), Ok(())),
            (
                with("/spec/except", groups(5)),
                Err(DenyRuleError::ExceptionCount),
            ),
            (
                with("/spec/except", json!([{"kind": "all"}])),
                Err(DenyRuleError::ExceptAll),
            ),
            (with("/spec/permissions", names(16)), Ok(())),
            (
                with("/spec/permissions", names(17)),
                Err(DenyRuleError::PermissionCount),
            ),
            (nothing, Err(DenyRuleError::PermissionCount)),
            (
                with("/spec/permissions", json!(["a", "a"])),
                Err(DenyRuleError::Twice),
            ),
            (
                with("/spec/sets", json!(["changes", "changes"])),
                Err(DenyRuleError::Twice),
            ),
            (
                with("/spec/principals/1/id", json!("")),
                Err(DenyRuleError::PrincipalId),
            ),
            (
                with("/spec/principals/1", of_a_provider),
                Err(DenyRuleError::ServerSet),
            ),
            (
                with("/spec/except/0", account),
                Err(DenyRuleError::ServerSet),
            ),
            (
                with("/spec/except/0", foreign),
                Err(DenyRuleError::ForeignAccount),
            ),
            (
                with("/node", json!({"kind": "platform"})),
                Err(DenyRuleError::Node),
            ),
            (
                with(
                    "/node",
                    json!({"kind": "folder", "org": "acme", "folder": "eng"}),
                ),
                Err(DenyRuleError::Node),
            ),
        ] {
            assert_eq!(check(&v), want, "{v}");
        }
    }

    /// A request names another customer, as who a rule is about or as an exception, and never the
    /// platform's own organization, nor in a rule of that one; and a client never says that
    /// organization's uid. A rule names its own in no other way than by leaving it out.
    #[test]
    fn a_deny_rule_s_request_names_another_organization_by_its_name_alone() {
        let uid = json!(Uuid::from_u128(1));
        let group =
            json!({"kind": "group", "organization": "partner", "provider": "corp", "id": "g"});
        let external = json!({"kind": "external", "organization": "partner"});
        for mut who in [group, external] {
            for at in ["/spec/principals/1", "/spec/except/0"] {
                assert_eq!(check(&with(at, who.clone())), Ok(()));
                let system = Err(DenyRuleError::External(ExternalError::System));
                let mut of_system = with(at, who.clone());
                of_system["node"] = json!({"kind": "organization", "org": "system"});
                assert_eq!(check(&of_system), system);
                who["organization"] = json!("system");
                assert_eq!(check(&with(at, who.clone())), system);
                who["organization"] = json!("acme");
                let own = check(&with(at, who.clone()));
                assert_eq!(own, Err(DenyRuleError::OwnOrganization));
                who["organization"] = json!("partner");
            }
            who["organization_uid"] = uid.clone();
            let said = check(&with("/spec/principals/1", who.clone()));
            assert_eq!(said, Err(DenyRuleError::ServerSet));
            // As stored, with the uids.
            for (named, want) in [
                ("partner", Ok(())),
                ("acme", Err(DenyRuleError::OwnOrganization)),
            ] {
                who["organization"] = json!(named);
                for at in ["/spec/principals/1", "/spec/except/0"] {
                    let v = with(at, who.clone());
                    let v: CreateDenyRuleRequest = serde_json::from_value(v).unwrap();
                    assert_eq!(v.spec.check_on(&v.node), want, "{who} at {at}");
                }
            }
        }
    }

    /// A word that is not known could be what narrows the rule or what widens it.
    #[test]
    fn a_deny_rule_refuses_what_it_does_not_know() {
        let mut unknown = vec![
            with("/spec/sets/0", json!("deletes")),
            with("/spec/principals/0/kind", json!("robots")),
        ];
        for at in [
            "",
            "/node",
            "/spec",
            "/spec/principals/0",
            "/spec/principals/1",
            "/spec/except/0",
        ] {
            let mut v = request();
            v.pointer_mut(at).unwrap()["until"] = json!("x");
            unknown.push(v);
        }
        for v in unknown {
            assert!(
                serde_json::from_value::<CreateDenyRuleRequest>(v.clone()).is_err(),
                "{v}"
            );
        }
    }
}

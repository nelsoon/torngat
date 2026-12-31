//! Deny rules, as they are stored and as a decision reads them (#560).
//!
//! A rule only ever takes away. So what is stored of one is read whole or not at all, and one that
//! cannot be read stops what is decided from it: passed over as a role binding is, it would let
//! through what it is there to refuse.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::deny::{DenyPrincipal, DenyRuleError, NewDenyRuleSpec, PermissionSet};
use torngat_api::iam::{Identity, Node, present};
use torngat_api::identity::Groups;
use uuid::Uuid;

use crate::custom::{IMPLIES, Implies, imply};
use crate::record::{Misread, exactly, written};
use crate::{Condition, Format, Formula, Permission, User, Who};

mod stored;

/// Longest record of a deny rule as stored, in bytes, its condition too. Every rule without one that a
/// request can ask for fits; one with a condition may not, and is then not stored.
pub const MAX_DENY_RULE_RECORD_LEN: usize = 8 * 1024;

/// Why what is stored of a deny rule is not read. For the log: it repeats nothing of what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum DenyRuleDamage {
    #[error(transparent)]
    Misread(#[from] Misread),
    #[error("a uid is missing")]
    Uid,
    #[error("it states another name than its key's")]
    AnotherName,
    #[error("it names a permission that this version does not know, or that no rule denies")]
    Permission,
    #[error(transparent)]
    OutOfBounds(#[from] DenyRuleError),
    #[error(
        "its condition is not one that can be stored, as when its formula names too many tag values: \
         with them the rule takes more than {MAX_DENY_RULE_RECORD_LEN} bytes"
    )]
    Condition,
}

/// A deny rule as stored, at-rest format version 1: JSON with these fields and no other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DenyRuleRecord {
    pub v: Format,
    pub uid: Uuid,
    /// The name in its key too.
    pub name: Name,
    /// The organization, or a project of it.
    pub node: Node,
    /// The uid of the object that had the node's name.
    pub node_uid: Uuid,
    /// Each principal with the uid of its provider's record, or of the account; never with a condition,
    /// which is beside it.
    #[serde(with = "stored::Spec")]
    pub spec: NewDenyRuleSpec,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
    /// Absent: it holds whatever the tags and the time are. It takes its part of the bound of the record.
    /// A release from before there were conditions does not read a rule with one, which stops the
    /// organization there.
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub condition: Option<Condition>,
}

impl DenyRuleRecord {
    /// As stored; an error when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, DenyRuleDamage> {
        self.check()?;
        if !self.condition.as_ref().is_none_or(Condition::has_title) {
            return Err(DenyRuleDamage::Condition);
        }
        match written(self, MAX_DENY_RULE_RECORD_LEN) {
            // Without one, the longest rule that can be asked for is within the bound.
            Err(Misread::TooLong) if self.condition.is_some() => Err(DenyRuleDamage::Condition),
            done => Ok(done?),
        }
    }

    /// The permissions it denies, once all it says is known to be what a rule can say.
    fn check(&self) -> Result<BTreeSet<Permission>, DenyRuleDamage> {
        self.check_implied(IMPLIES)
    }

    /// With the parts of each permission that was split since: a rule goes on denying what it denied.
    fn check_implied(&self, implies: Implies) -> Result<BTreeSet<Permission>, DenyRuleDamage> {
        self.spec.check_on(&self.node)?;
        let named = |p: &DenyPrincipal| match p {
            DenyPrincipal::All {} | DenyPrincipal::Users {} | DenyPrincipal::ServiceAccounts {} => {
                true
            }
            DenyPrincipal::User(who) | DenyPrincipal::Group(who) => {
                who.provider_uid.is_some_and(|u| !u.is_nil())
                    && !who.id.is_empty()
                    && who.is_proper_in(self.node.org())
            }
            DenyPrincipal::ServiceAccount(a) => a.account_uid.is_some_and(|u| !u.is_nil()),
            DenyPrincipal::External(o) => o.organization_uid.is_some_and(|u| !u.is_nil()),
        };
        let mut principals = self.spec.principals.iter().chain(&self.spec.except);
        if self.uid.is_nil() || self.node_uid.is_nil() || !principals.all(named) {
            return Err(DenyRuleDamage::Uid);
        }
        // One as a request has it, without the uids of its tags, is in no record.
        let is_unfit = (self.condition.as_ref()).is_some_and(|c| c.stored_len().is_none());
        if is_unfit || self.spec.condition.is_some() {
            return Err(DenyRuleDamage::Condition);
        }
        let mut denied = BTreeSet::new();
        for name in &self.spec.permissions {
            let p = Permission::from_name(name).filter(|p| p.deniable());
            denied.insert(p.ok_or(DenyRuleDamage::Permission)?);
        }
        for set in &self.spec.sets {
            let of_it = Permission::ALL.iter().filter(|p| p.is_in(*set));
            denied.extend(of_it.copied());
        }
        imply(&mut denied, implies);
        Ok(denied)
    }
}

impl Permission {
    /// Whether a deny rule can take it away. None of the platform's is asked in an organization.
    /// What repairs the rules never is denied, whatever is stored of them, or an organization could
    /// lock itself out for good. Nor is the list of its suspensions: that the operator stopped it, and
    /// why, stays to be read, whatever the rules. Who may read it only by a role under a condition
    /// needs an answer to that one, as for anything else.
    pub fn deniable(self) -> bool {
        let never = matches!(
            self,
            Self::IamDenyRulesList
                | Self::IamDenyRulesGet
                | Self::IamDenyRulesDelete
                | Self::TenancySuspensionsList
        );
        !self.is_platform() && !never
    }

    /// Whether `set` has it. A set has only what a rule can deny.
    fn is_in(self, set: PermissionSet) -> bool {
        let reads = [".get", ".list"].iter().any(|v| self.name().ends_with(v));
        match set {
            PermissionSet::Changes => self.deniable() && !reads,
        }
    }
}

/// A deny rule, read whole.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DenyRule {
    record: DenyRuleRecord,
    /// Those of its sets too.
    denied: BTreeSet<Permission>,
}

/// A deny rule as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredDenyRule {
    /// The name in its key, which deletes it: there also when the rest cannot be read.
    pub name: String,
    pub rule: Result<DenyRule, DenyRuleDamage>,
}

impl StoredDenyRule {
    /// What is stored under the name `name`.
    pub fn decode(name: &str, value: &[u8]) -> Self {
        Self {
            name: name.to_owned(),
            rule: DenyRule::decode(name, value),
        }
    }

    /// The rule, when it can be used in the organization `root`, which is there with the uid `uid`;
    /// `None`: nothing can be decided beside it.
    pub fn of(&self, root: &Node, uid: Option<Uuid>) -> Option<&DenyRule> {
        self.rule.as_ref().ok().filter(|rule| {
            let on = rule.record();
            on.node.org() == root.org() && (on.node != *root || uid == Some(on.node_uid))
        })
    }
}

impl DenyRule {
    fn decode(name: &str, value: &[u8]) -> Result<Self, DenyRuleDamage> {
        let mut record: DenyRuleRecord = exactly(value, MAX_DENY_RULE_RECORD_LEN)?;
        if record.name.as_str() != name {
            return Err(DenyRuleDamage::AnotherName);
        }
        let denied = record.check()?;
        // It decides nothing, so it stops nobody.
        if let Some(c) = record.condition.as_mut().filter(|c| !c.has_title()) {
            c.title.clear();
        }
        Ok(Self { record, denied })
    }

    pub fn record(&self) -> &DenyRuleRecord {
        &self.record
    }

    pub fn denies(&self, permission: Permission) -> bool {
        self.denied.contains(&permission)
    }

    /// What must not be false for it to refuse.
    pub fn formula(&self) -> Option<&Formula> {
        self.record.condition.as_ref().map(|c| &c.formula)
    }

    /// Whether it is about `who`: one of its principals names them, and no exception does. In doubt
    /// it is: whoever does not state their groups is in each group it is about, and in none that it
    /// lets through; an account is let through only by its owner and its uid together, and a person of
    /// another organization only by that one's uid and all the rest, never as one of `users`; a service
    /// of one, by its organization or by the account that it acts as, never as one of `service_accounts`.
    /// `from` is the uid of that organization; `None` for everybody else.
    pub(crate) fn binds(&self, who: &Who, from: Option<Uuid>) -> bool {
        let spec = &self.record.spec;
        spec.principals.iter().any(|p| names(p, who, from, true))
            && !spec.except.iter().any(|p| names(p, who, from, false))
    }
}

/// Whether `principal` names `who`, who comes from the organization `from` if that is another. `in_doubt`:
/// the answer for someone who does not state their groups, of a group; for an account of that uid, but of
/// another owner; for a person of that provider, but of another organization; and for who comes from
/// another organization, of `users` and `service_accounts`.
fn names(principal: &DenyPrincipal, who: &Who, from: Option<Uuid>, in_doubt: bool) -> bool {
    let is_of = |to: &Identity, user: &User| {
        to.provider_uid == Some(user.provider_uid) && (in_doubt || to.organization_uid == from)
    };
    match (principal, who) {
        // No rule of an organization is about the platform's own key, nor about support, which has only
        // what the organization approved.
        (_, Who::Key | Who::Support) => false,
        (DenyPrincipal::All {}, Who::User(_) | Who::Account(_)) => true,
        (DenyPrincipal::Users {}, Who::User(_))
        | (DenyPrincipal::ServiceAccounts {}, Who::Account(_)) => in_doubt || from.is_none(),
        (DenyPrincipal::User(to), Who::User(user)) => is_of(to, user) && to.id == user.id,
        (DenyPrincipal::Group(to), Who::User(user)) => {
            is_of(to, user)
                && match &user.groups {
                    Groups::NotStated => in_doubt,
                    Groups::Stated(groups) => groups.contains(&to.id),
                }
        }
        (DenyPrincipal::ServiceAccount(to), Who::Account(account)) => {
            to.account_uid == Some(account.uid) && (in_doubt || to.owner == account.owner)
        }
        (DenyPrincipal::External(to), Who::User(_) | Who::Account(_)) => {
            from.is_some() && to.organization_uid == from
        }
        (
            DenyPrincipal::Users {} | DenyPrincipal::User(_) | DenyPrincipal::Group(_),
            Who::Account(_),
        )
        | (DenyPrincipal::ServiceAccounts {} | DenyPrincipal::ServiceAccount(_), Who::User(_)) => {
            false
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// A rule made before a permission was split denies its parts too, whether it names the
    /// permission or a set that has it.
    #[test]
    fn a_rule_denies_the_parts_of_a_permission_that_was_split() {
        const SPLIT: Permission = Permission::ComputeInstancesUpdate;
        const PART: Permission = Permission::ComputeInstancesGet;
        const TEST_IMPLIES: Implies = &[(SPLIT, &[PART])];
        for says in [
            format!(r#""permissions":["{SPLIT}"]"#),
            r#""sets":["changes"]"#.to_owned(),
        ] {
            let (uid, on) = (Uuid::from_u128(1), Uuid::from_u128(2));
            let record: DenyRuleRecord = serde_json::from_str(&format!(
                r#"{{"v":1,"uid":"{uid}","name":"r","node":{{"kind":"organization","org":"acme"}},"node_uid":"{on}","spec":{{"principals":[{{"kind":"all"}}],{says}}},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop"}}"#
            ))
            .unwrap();
            for (implies, denies) in [(TEST_IMPLIES, true), (IMPLIES, false)] {
                let denied = record.check_implied(implies).unwrap();
                assert!(denied.contains(&SPLIT), "{says}");
                assert_eq!(denied.contains(&PART), denies, "{says}");
            }
        }
    }

    /// Every permission of an organization, whether a rule can deny it and whether `changes` does.
    /// Lines are only ever added.
    #[test]
    fn the_deniable_permissions_known_answer() {
        const KNOWN: &str = "\
compute.instances.list: deniable
compute.instances.create: changes
compute.instances.get: deniable
compute.instances.update: changes
compute.instances.delete: changes
compute.instances.openConsole: changes
compute.instances.readConsoleOutput: changes
compute.images.list: deniable
compute.images.create: changes
compute.images.get: deniable
compute.images.update: changes
compute.images.delete: changes
compute.images.upload: changes
storage.volumes.list: deniable
storage.volumes.create: changes
storage.volumes.get: deniable
storage.volumes.update: changes
storage.volumes.delete: changes
network.networks.list: deniable
network.networks.create: changes
network.networks.get: deniable
network.networks.update: changes
network.networks.delete: changes
ops.operations.list: deniable
ops.operations.get: deniable
tenancy.organizations.get: deniable
tenancy.organizations.update: changes
tenancy.folders.list: deniable
tenancy.folders.create: changes
tenancy.folders.get: deniable
tenancy.folders.update: changes
tenancy.folders.delete: changes
tenancy.folders.move: changes
tenancy.organizationQuotas.get: deniable
tenancy.projects.list: deniable
tenancy.projects.create: changes
tenancy.projects.get: deniable
tenancy.projects.update: changes
tenancy.projects.delete: changes
tenancy.projects.move: changes
tenancy.projectQuotas.get: deniable
tenancy.projectQuotas.update: changes
tenancy.constraints.get: deniable
tenancy.constraints.update: changes
tenancy.suspensions.list: never denied
iam.identityProviders.list: deniable
iam.identityProviders.create: changes
iam.identityProviders.get: deniable
iam.identityProviders.update: changes
iam.identityProviders.delete: changes
iam.roleBindings.list: deniable
iam.roleBindings.create: changes
iam.roleBindings.get: deniable
iam.roleBindings.delete: changes
iam.policy.get: deniable
iam.policyTroubleshooter.get: deniable
iam.superAdmin.get: deniable
iam.superAdmin.removePasskey: changes
iam.roles.create: changes
iam.roles.update: changes
iam.roles.delete: changes
iam.denyRules.list: never denied
iam.denyRules.create: changes
iam.denyRules.get: never denied
iam.denyRules.delete: never denied
iam.tagKeys.list: deniable
iam.tagKeys.create: changes
iam.tagKeys.delete: changes
iam.tagBindings.create: changes
iam.tagBindings.delete: changes
iam.users.list: deniable
iam.users.create: changes
iam.users.get: deniable
iam.users.update: changes
iam.users.delete: changes
iam.users.disable: changes
iam.users.resetPasskeys: changes
iam.users.removePasskey: changes
iam.groups.list: deniable
iam.groups.create: changes
iam.groups.get: deniable
iam.groups.update: changes
iam.groups.delete: changes
iam.groups.addMember: changes
iam.groups.removeMember: changes
iam.serviceAccounts.list: deniable
iam.serviceAccounts.create: changes
iam.serviceAccounts.get: deniable
iam.serviceAccounts.update: changes
iam.serviceAccounts.delete: changes
iam.serviceAccountKeys.create: changes
iam.serviceAccountKeys.delete: changes
iam.serviceAccounts.allowExternal: changes
iam.serviceAccounts.trust: changes
iam.serviceAccounts.deleteTrust: changes
iam.externalOrganizations.list: deniable
iam.externalOrganizations.get: deniable
iam.externalOrganizations.set: changes
iam.externalOrganizations.delete: changes
iam.eligibilities.list: deniable
iam.eligibilities.get: deniable
iam.eligibilities.create: changes
iam.eligibilities.delete: changes
iam.accessRequests.list: deniable
iam.accessRequests.get: deniable
iam.accessRequests.cancel: changes
iam.accessRequests.revoke: changes
iam.accessRequests.approveSupport: changes
";
        let mut found = String::new();
        for p in Permission::ALL {
            if p.is_platform() {
                assert!(!p.deniable() && !p.is_in(PermissionSet::Changes), "{p}");
                continue;
            }
            let how = match (p.deniable(), p.is_in(PermissionSet::Changes)) {
                (true, true) => "changes",
                (true, false) => "deniable",
                (false, false) => "never denied",
                (false, true) => "a set has what no rule denies",
            };
            found += &format!("{p}: {how}\n");
        }
        assert_eq!(
            found, KNOWN,
            "a permission was added or moved: decide whether a customer's rule may take it away. One \
             that an organization needs to repair itself, such as to list or delete its rules, must \
             never be denied"
        );
    }
}

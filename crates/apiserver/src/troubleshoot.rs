//! Why somebody has a permission in a place, or does not (#560): `POST /v1/orgs/{org}/policy:troubleshoot`.
//!
//! What the gate would decide about them is decided here in the same way: the same read, the same roles
//! ([`with_bound_roles`]), the same [`judge`]. The answer is made of that decision
//! ([`torngat_iam::explain`]), and nothing is told that does not account for it. It decides about nobody's
//! request: no denial is counted for whom it is about.
//!
//! **Nothing is told of somebody of another organization**, and the form of the question alone says so.
//! Everyone else is looked up in the organization of the path alone.

use axum::extract::{Extension, Path, State};
use torngat_api::Name;
use torngat_api::access::SupportRole;
use torngat_api::iam::{AccountOwner, Node, NodeKind, NotApplied, Principal as Grantee, RoleName};
use torngat_api::identity::Groups;
use torngat_api::troubleshoot::{
    DenyRuleEffect, NotChecked, RoleBindingEffect, TroubleshootAccess, TroubleshootError,
    TroubleshootPolicyRequest, TroubleshootPolicyResult, TroubleshotDenyRule, TroubleshotPrincipal,
    TroubleshotRoleBinding, TroubleshotSuspension, UndecidedReason,
};
use torngat_iam::{
    Access, Account, AccountRecord, BindingEffect, Evaluator, Explained, ExplainedBinding,
    ExplainedRule, Outcome, Owner, Permission, Said, Undecided, UnderSuspension, User, Who,
};
use uuid::Uuid;

use std::collections::BTreeSet;
use std::sync::Arc;

use crate::answer::Show;
use crate::auth::{Authorized, with_bound_roles, with_custom};
use crate::conditions::{Question, judge};
use crate::crud::invalid;
use crate::handlers::{body, name, now};
use crate::identity_providers::{no_such_provider, provider_key, uid_to_name, whole_record};
use crate::load::switched::CheckedBy;
use crate::local_users::{self, Found, is_local};
use crate::role_bindings::{shown_as, shown_with, status_of};
use crate::routes::{asked_below_too, asked_on};
use crate::service_accounts::{account_key, no_such_account, unreadable_account};
use crate::suspensions::terms;
use crate::tenancy::{Body, resolved};
use crate::{ApiError, AppState};

impl From<TroubleshootError> for ApiError {
    fn from(e: TroubleshootError) -> Self {
        invalid(e)
    }
}

pub(crate) async fn troubleshoot_policy(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<TroubleshootPolicyRequest>,
) -> Result<Show<TroubleshootPolicyResult>, ApiError> {
    let org = name("organization", &org)?;
    let asked = body(b)?;
    asked.validate()?;
    let root = authorized.node()?;
    let org_uid = resolved(&root.of, root.state)?;
    asked.validate_in(&org)?;
    let permission = Permission::from_name(&asked.permission);
    let permission =
        permission.ok_or_else(|| invalid("permission: there is no such permission"))?;
    if permission.is_platform() {
        return Err(invalid(
            "permission: it is of the platform, and nobody has it in an organization",
        ));
    }
    let (kind, places) = (asked.node.kind(), asked_on(permission));
    if !places.contains(&kind) {
        if let Some(place) = asked_below_too(permission) {
            return Err(invalid(format!(
                "node: {permission} is asked on the organization, and then on {place} too: ask on the \
                 organization. A deny rule on the project can still refuse it, and the refusal names \
                 that rule"
            )));
        }
        let or: Vec<_> = places.iter().map(|k| a_place(*k)).collect();
        return Err(invalid(format!(
            "node: {permission} is asked on {}, and never on {}: a role there does not give it",
            or.join(" or "),
            a_place(kind)
        )));
    }
    let about = About::find(&st, (&org, org_uid), asked.principal, asked.groups).await?;
    let told = about
        .explained(&st, authorized.evaluator(), permission, &asked.node)
        .await?;
    tracing::info!(
        caller = %authorized.principal().name(), principal = %shown_as(&about.asked), %permission,
        node = %asked.node, access = ?told.access, undecided = ?told.undecided,
        "access was asked about"
    );
    Ok(Show(told))
}

fn a_place(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::Platform => "the platform",
        NodeKind::Organization => "the organization",
        NodeKind::Folder => "a folder",
        NodeKind::Project => "a project",
    }
}

/// Whom it is about, as they are now.
struct About {
    asked: Grantee,
    /// The same, as their own request would come.
    who: Who,
    /// The account, the local user, or the provider of another.
    is_disabled: bool,
    /// The name that the local user has now, to be shown: nothing is decided on it.
    user_name: Option<String>,
    /// The user's provider says nobody's groups: that is what every request of theirs is decided on, and no
    /// want of the question.
    says_no_groups: bool,
}

impl About {
    /// Of the organization `org` alone. Who is not there is refused in the words of a role binding for them;
    /// who is disabled is not.
    async fn find(
        st: &AppState,
        (org, org_uid): (&Name, Uuid),
        asked: Grantee,
        groups: Option<Vec<String>>,
    ) -> Result<Self, ApiError> {
        let mut says_no_groups = false;
        let mut user_name = None;
        let (who, is_disabled) = match &asked {
            Grantee::User(user) if is_local(&user.provider) => {
                local_users::check_named(org, user, false)?;
                if groups.as_ref().is_some_and(|groups| !groups.is_empty()) {
                    return Err(invalid(
                        "groups: the organization knows those of a local user, so leave them out",
                    ));
                }
                let these = BTreeSet::from([(false, user.id.as_str())]);
                let found = local_users::find(st, (org, org_uid), these, st.loads.by()).await?;
                let read = found.of(user, false);
                local_users::check_there(user, false, read)?;
                let is_disabled = read.is_some_and(|r| r.found == Found::Disabled);
                user_name = read.and_then(|r| r.name.clone());
                let of = read.map_or(&[][..], |r| &r.groups);
                // As their session says them: it ends when they are put into one or taken out.
                let who = Who::User(User {
                    owner: Owner::Organization(org_uid),
                    provider_uid: org_uid,
                    id: user.id.clone(),
                    groups: Groups::Stated(of.iter().map(Uuid::to_string).collect()),
                    super_admin: false,
                });
                (who, is_disabled)
            }
            Grantee::User(user) => {
                let provider = &user.provider;
                let found = st.seam.get(&provider_key(org, provider)?).await?;
                let found = found.ok_or_else(|| no_such_provider(provider))?;
                let root = torngat_api::Scope::Organization { org: org.clone() };
                let record = whole_record(&root, provider.as_str(), &found.value);
                let (provider_uid, is_disabled) = match &record {
                    Some(p) if p.spec.disabled => (p.metadata.uid, true),
                    record => (uid_to_name(provider, record.as_ref())?, false),
                };
                says_no_groups = record.is_some_and(|p| p.spec.groups_claim.is_empty());
                if says_no_groups && groups.as_ref().is_some_and(|groups| !groups.is_empty()) {
                    return Err(invalid(format!(
                        "groups: the identity provider {provider} says no groups of anybody (it has no \
                         groups_claim), so leave them out"
                    )));
                }
                let groups = groups.filter(|_| !says_no_groups);
                let who = Who::User(User {
                    owner: Owner::Organization(org_uid),
                    provider_uid,
                    id: user.id.clone(),
                    groups: groups.map_or(Groups::NotStated, Groups::Stated),
                    super_admin: false,
                });
                (who, is_disabled)
            }
            Grantee::ServiceAccount(account) => {
                let found = st.seam.get(&account_key(org, &account.account)?).await?;
                let found = found.ok_or_else(|| no_such_account(account))?;
                let owner = AccountOwner::Organization { org: org.clone() };
                let record = AccountRecord::decode(&owner, account.account.as_str(), &found.value);
                let record = record.ok_or_else(|| unreadable_account(account))?;
                let who = Who::Account(Account {
                    owner,
                    owner_uid: Some(org_uid),
                    name: record.name,
                    uid: record.uid,
                    acting_for: None,
                });
                (who, record.disabled)
            }
            Grantee::PlatformSupport {} => (Who::Support, false),
            Grantee::Group(_) => return Err(TroubleshootError::Group.into()),
        };
        Ok(Self {
            asked,
            who,
            is_disabled,
            user_name,
            says_no_groups,
        })
    }

    /// What the gate would decide about them, and what from.
    async fn explained(
        &self,
        st: &AppState,
        evaluator: &Arc<dyn Evaluator>,
        permission: Permission,
        node: &Node,
    ) -> Result<TroubleshootPolicyResult, ApiError> {
        let (who, checked) = (&self.who, CheckedBy::default());
        let read = st.loads.read(
            &st.seam,
            who,
            node.clone(),
            checked,
            false,
            Some(permission),
        );
        let mut read = match read.await {
            Ok(read) => read,
            // Why is in the log.
            Err(ApiError::PermissionUnchecked) => return Ok(self.unreadable()),
            Err(e) => return Err(e),
        };
        resolved(node, read.nodes.last().and_then(|n| n.state))?;
        let with_bound = match with_bound_roles(st, evaluator, &read, None) {
            Ok((with_bound, _)) => with_bound,
            Err(e) => {
                tracing::error!(%permission, error = %e, "access could not be explained");
                return Ok(self.unreadable());
            }
        };
        let mut facts = std::mem::take(&mut read.facts);
        let scope = node.into();
        let question = Question {
            who,
            permission,
            scope,
            gives: None,
        };
        let judged = judge(st, &*with_bound, &mut facts, &mut read.places, &question).await;
        let (facts, outcome) = (judged.facts, &judged.outcome);
        let undecided = outcome.as_ref().err().map(|e| {
            let reason = reason_of(e);
            match reason {
                // Logged with the condition ([`crate::load::Loads::log_unanswered`]).
                UndecidedReason::ConditionUnanswered => {}
                UndecidedReason::DenyRulesUnreadable => st.loads.log_unusable_rules(facts, e),
                _ => tracing::error!(%permission, error = %e, "access could not be explained"),
            }
            reason
        });
        let found = with_bound.explain(facts, who, &self.asked, permission, scope, outcome);
        let mut found =
            found.map_err(|e| ApiError::Internal(format!("{permission} on {node}: {e}")))?;
        if !found.belongs {
            // No role counts for them.
            found.held_by.clear();
        }
        if *who == Who::Support {
            // An organization can approve no other.
            let can_have = |role: &RoleName| {
                [SupportRole::Viewer, SupportRole::Editor]
                    .iter()
                    .any(|can| can.as_str() == role.as_str())
            };
            found.held_by.retain(can_have);
        }
        let custom_roles = match outcome {
            // No role would do while a rule refuses.
            Ok(Outcome::Deny { rules, .. }) if rules.is_empty() && found.belongs => {
                match with_custom(st, evaluator, read.roles(|_| true)) {
                    Ok(all) => all.custom_roles(facts, who, permission, scope),
                    // Their own request is then not decided either.
                    Err(e) => {
                        tracing::error!(%permission, error = %e, "access could not be explained");
                        return Ok(self.unreadable());
                    }
                }
            }
            _ => Vec::new(),
        };
        let delete = permission.under_a_suspension() == UnderSuspension::RefusedUnlessDeletes;
        let suspension = found
            .suspended
            .refuses(permission)
            .then(|| read.named_suspension(delete));
        let suspension = suspension
            .flatten()
            .map(|(on, hold)| TroubleshotSuspension {
                node: (&on).into(),
                uid: hold.as_ref().map(|h| h.uid),
                level: hold.as_ref().map(|h| terms(h.terms()).level),
                reason: hold.map(|h| h.reason),
            });
        Ok(TroubleshootPolicyResult {
            undecided,
            time: facts.now.unwrap_or_else(now),
            custom_roles,
            suspension,
            ..self.told(found)
        })
    }

    fn told(&self, found: Explained<'_>) -> TroubleshootPolicyResult {
        TroubleshootPolicyResult {
            access: match found.access {
                Access::Allowed => TroubleshootAccess::Allowed,
                Access::Denied => TroubleshootAccess::Denied,
                Access::Suspended => TroubleshootAccess::Suspended,
                Access::Undecided => TroubleshootAccess::Undecided,
                Access::DependsOnGroups if self.says_no_groups => TroubleshootAccess::Denied,
                Access::DependsOnGroups => TroubleshootAccess::DependsOnGroups,
            },
            principal: TroubleshotPrincipal {
                belongs: Some(found.belongs),
                withheld: found.withheld,
                ..self.principal()
            },
            role_bindings: found
                .role_bindings
                .iter()
                .map(|b| self.binding(b))
                .collect(),
            truncated: found.truncated,
            deny_rules: found.deny_rules.iter().map(rule).collect(),
            roles: found.held_by,
            ..self.unreadable()
        }
    }

    /// [`binding`], but that a local user is disabled, for which a decision finds nothing that vouches for them,
    /// is told in the word that the list of the role bindings has for it, and with the name that it shows.
    fn binding(&self, found: &ExplainedBinding<'_>) -> TroubleshotRoleBinding {
        let mut told = binding(found);
        let to = found.stored.binding.as_ref().map(|b| &b.principal);
        // This very user, and nobody whom an earlier organization of the name had.
        let is_them = |user: &User| {
            user.local_uid().is_some()
                && matches!(to, Some(Grantee::User(to))
                    if to.id == user.id && to.provider_uid == Some(user.provider_uid))
        };
        if matches!(&self.who, Who::User(user) if is_them(user)) {
            let status = &mut told.role_binding.status;
            status.user_name.clone_from(&self.user_name);
            if self.is_disabled && status.reason == Some(NotApplied::ProviderGone) {
                status.reason = Some(NotApplied::UserDisabled);
            }
        }
        told
    }

    fn principal(&self) -> TroubleshotPrincipal {
        let stated = |user: &User| user.groups != Groups::NotStated;
        TroubleshotPrincipal {
            belongs: None,
            disabled: self.is_disabled,
            withheld: false,
            groups_stated: matches!(&self.who, Who::User(user) if stated(user)),
        }
    }

    /// What is told when a record that the decision needs cannot be read.
    fn unreadable(&self) -> TroubleshootPolicyResult {
        TroubleshootPolicyResult {
            access: TroubleshootAccess::Undecided,
            undecided: Some(UndecidedReason::RecordUnreadable),
            time: now(),
            principal: self.principal(),
            role_bindings: Vec::new(),
            truncated: false,
            deny_rules: Vec::new(),
            suspension: None,
            roles: Vec::new(),
            custom_roles: Vec::new(),
            not_checked: NotChecked::ALL.to_vec(),
        }
    }
}

fn reason_of(e: &Undecided) -> UndecidedReason {
    match e {
        Undecided::NoAnswer => UndecidedReason::ConditionUnanswered,
        Undecided::TooManyDenyRules | Undecided::UnreadableDenyRule => {
            UndecidedReason::DenyRulesUnreadable
        }
        Undecided::TooManyBindings(_) | Undecided::TooManyFormulas => {
            UndecidedReason::LimitExceeded
        }
        Undecided::BrokenChain | Undecided::TagsNotRead(_) | Undecided::DenyRulesNotRead => {
            UndecidedReason::RecordUnreadable
        }
    }
}

/// The tags that a condition needs and the node does not have.
fn missing(said: Said<'_>) -> Vec<Name> {
    match said {
        Said::NoTag(tags) => tags.iter().cloned().collect(),
        _ => Vec::new(),
    }
}

fn binding(found: &ExplainedBinding<'_>) -> TroubleshotRoleBinding {
    use RoleBindingEffect as E;
    let (effect, missing_tags, reason) = match found.effect {
        BindingEffect::Gives(said) => {
            let effect = match said {
                Said::Always | Said::True => E::Gives,
                Said::False => E::ConditionFalse,
                Said::NoTag(_) => E::ConditionNeedsTag,
                Said::NoAnswer => E::ConditionUnanswered,
                Said::NotNeeded => E::ConditionNotNeeded,
            };
            (effect, missing(said), None)
        }
        BindingEffect::GroupNotStated => (E::GroupNotStated, Vec::new(), None),
        BindingEffect::NotApplied(why) => (E::NotApplied, Vec::new(), Some(why)),
        BindingEffect::EarlierPrincipal => {
            let to = found.stored.binding.as_ref().map(|b| &b.principal);
            let gone = match to {
                Some(Grantee::ServiceAccount(_)) => NotApplied::AccountGone,
                _ => NotApplied::ProviderGone,
            };
            (E::EarlierPrincipal, Vec::new(), Some(gone))
        }
        BindingEffect::RoleLacksPermission => (E::RoleLacksPermission, Vec::new(), None),
    };
    TroubleshotRoleBinding {
        effect,
        missing_tags,
        role_binding: shown_with(found.stored, found.on, status_of(reason)),
    }
}

fn rule(found: &ExplainedRule<'_>) -> TroubleshotDenyRule {
    use DenyRuleEffect as E;
    TroubleshotDenyRule {
        name: found.rule.record().name.clone(),
        effect: match found.said {
            Said::Always | Said::True => E::Denies,
            Said::False => E::ConditionFalse,
            Said::NoTag(_) => E::ConditionNeedsTag,
            Said::NoAnswer => E::ConditionUnanswered,
            Said::NotNeeded => E::ConditionNotNeeded,
        },
        missing_tags: missing(found.said),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Too many of something is no damage, and is not told as such.
    #[test]
    fn what_is_too_much_has_a_reason_of_its_own() {
        use UndecidedReason as R;
        for (e, want) in [
            (
                Undecided::TooManyBindings(Node::Platform {}),
                R::LimitExceeded,
            ),
            (Undecided::TooManyFormulas, R::LimitExceeded),
            (Undecided::BrokenChain, R::RecordUnreadable),
            (Undecided::UnreadableDenyRule, R::DenyRulesUnreadable),
            (Undecided::NoAnswer, R::ConditionUnanswered),
        ] {
            assert_eq!(reason_of(&e), want, "{e}");
        }
    }
}

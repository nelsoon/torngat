//! What a decision was made from, for the people who ask why (#560): each role binding and each deny rule
//! about a principal, with what it does to one permission on one node.
//!
//! It decides nothing. The outcome is [`decide`]'s and is given to [`explain`]; whether a role binding gives
//! is [`gives`]'s word, and only the reason why one does not is found here. Nothing is told before the list
//! accounts for the outcome ([`Unexplained::Unaccounted`]).

use super::*;

/// Most role bindings that are told: those that count come first.
pub const MAX_EXPLAINED_BINDINGS: usize = 64;

/// Why a principal has a permission on a node, or does not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Explained<'a> {
    pub access: Access,
    /// Whether they belong there ([`belongs`]), or are the platform's support, which comes to each
    /// organization. Who does not has nothing there, whatever is in the list.
    pub belongs: bool,
    /// Whether they are a service account, and it is what none has ([`WITHHELD_FROM_ACCOUNTS`]).
    pub withheld: bool,
    /// What the suspensions refuse there, whether or not they refuse this.
    pub suspended: Suspended,
    /// The predefined roles that would do, as the refusal names them ([`Outcome::Deny`]): none where no role
    /// would help, or nothing is refused.
    pub held_by: Vec<RoleName>,
    /// First the one that decided, then those that give, then those of a group that was not stated, those
    /// that give nobody anything and those whose role lacks the permission; of each, from the organization
    /// down and by id. At most [`MAX_EXPLAINED_BINDINGS`].
    pub role_bindings: Vec<ExplainedBinding<'a>>,
    /// Whether there were more.
    pub truncated: bool,
    /// Those about them that deny the permission, by name. None when the rules could not be read, which the
    /// outcome says.
    pub deny_rules: Vec<ExplainedRule<'a>>,
}

/// The outcome in a word.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    Allowed,
    Denied,
    /// A suspension refuses, and nothing else.
    Suspended,
    /// Nothing was decided: the outcome says why.
    Undecided,
    /// It is refused, and might not be if the groups of the person were stated. The one word that is not the
    /// decision's. That takes a person whose groups are not stated for one who is in each group that a rule
    /// is about and in none that has a role; here it is mostly the question that left them out. It is said
    /// too when no groups would do, as when the one group that has the role is the one that a rule refuses.
    ///
    /// "Denied" is then never said where some groups would do. That rests on what a condition can read,
    /// which is the node's tags and the time: one that could read who asks would have to be asked again for
    /// other groups.
    DependsOnGroups,
}

/// A role binding that is about the principal, or that could be.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainedBinding<'a> {
    /// Where it is stored: the node asked about, or one above it.
    pub on: &'a Node,
    pub stored: &'a StoredBinding,
    pub effect: BindingEffect<'a>,
}

/// What a role binding does for the permission.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindingEffect<'a> {
    /// It gives it, when its condition is true.
    Gives(Said<'a>),
    /// It gives it to a group, and the person's groups were not stated. What its condition says was not asked.
    GroupNotStated,
    /// It gives nobody anything now. One that does not decode is told too, by its id: nobody can say whom it
    /// is about.
    NotApplied(NotApplied),
    /// It is about somebody of the same name who is another one by uid: the provider or the account was
    /// deleted and made again.
    EarlierPrincipal,
    RoleLacksPermission,
}

/// A deny rule that is about the principal and denies the permission.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExplainedRule<'a> {
    pub rule: &'a DenyRule,
    /// It refuses unless this is false. It is told also when no role binding gives the permission: a new role
    /// would not help then.
    pub said: Said<'a>,
}

/// What a condition says, for one decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Said<'a> {
    /// There is no condition.
    Always,
    True,
    False,
    /// It needs a tag that the node does not have, one of these.
    NoTag(&'a BTreeSet<Name>),
    /// It was asked, and has no answer.
    NoAnswer,
    /// It has no answer, and none was needed: it makes no difference.
    NotNeeded,
}

impl Said<'_> {
    /// Whether a role binding with this condition gives its role.
    fn gives(self) -> bool {
        matches!(self, Self::Always | Self::True)
    }

    /// Whether a deny rule with this condition refuses.
    fn refuses(self) -> bool {
        matches!(self, Self::Always | Self::True | Self::NoTag(_))
    }
}

/// Why nothing is told.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unexplained {
    /// They are a person or a service of another organization than the one asked in (owner's decision
    /// Q857 a): what they have rests on that one too, and nothing of it is told.
    #[error("the principal is of another organization")]
    FromExternal,
    /// What was found does not account for the outcome, so one of the two is wrong.
    #[error("what was found does not account for the decision")]
    Unaccounted,
}

/// What `outcome` was made from: [`decide`]'s for this question and these facts, or the error that came of
/// asking its formulas. `asked` is `who` by the names they have now, which finds the role bindings of an
/// earlier one of the same name.
///
/// For the administrator's key and a super admin the list is empty: no role binding and no rule makes
/// a difference to them. So it is when the chain is broken.
pub fn explain<'a>(
    catalogue: &Catalogue,
    facts: &'a Facts,
    who: &Who,
    asked: &Grantee,
    permission: Permission,
    scope: Scope<'_>,
    outcome: &Result<Outcome, Undecided>,
) -> Result<Explained<'a>, Unexplained> {
    let root = root(facts, scope).ok();
    // Where there is no organization, nobody is from another one.
    let is_from_outside =
        |root: &NodeFacts| root.uid().is_some() && from_outside(who, root).is_some();
    if root.is_some_and(is_from_outside) {
        return Err(Unexplained::FromExternal);
    }
    let rules = rules_about(facts, who, scope);
    let question = Question {
        catalogue,
        facts,
        who,
        permission,
        scope,
        rules: &rules,
        counts: Counts::ALL,
    };
    let unanswered = match outcome {
        Err(Undecided::NoAnswer) => {
            formulas_asked(catalogue, facts, who, permission, None, scope).unwrap_or_default()
        }
        _ => BTreeMap::new(),
    };
    let reasons = Reasons {
        question: &question,
        facts,
        asked,
        decided: match outcome {
            Ok(Outcome::Allow {
                by: By::Binding { id, .. },
            }) => Some(*id),
            _ => None,
        },
        unanswered,
    };
    let is_above = *who == Who::Key || is_super_admin(who);
    let root = root.filter(|_| !is_above);
    let is_somebody = root.is_some_and(|root| is_somebody(who, root, facts));
    // Support belongs to no organization and comes to each, where a role binding then gives.
    let has_a_place = match who {
        Who::Support => is_somebody,
        _ => belongs(facts, who, scope).unwrap_or(false),
    };
    let mut found = Explained {
        access: Access::Undecided,
        belongs: has_a_place,
        withheld: question.is_withheld(),
        suspended: question.suspended().unwrap_or(facts.suspended),
        held_by: match outcome {
            Ok(Outcome::Deny { held_by, .. }) => held_by.clone(),
            _ => Vec::new(),
        },
        role_bindings: root.map_or_else(Vec::new, |root| reasons.bindings(root)),
        truncated: false,
        deny_rules: reasons.rules(rules.as_deref().unwrap_or_default()),
    };
    if !found.accounts_for(outcome, is_above, is_somebody) {
        return Err(Unexplained::Unaccounted);
    }
    found.access = match outcome {
        Err(_) => Access::Undecided,
        Ok(Outcome::Allow { .. }) => Access::Allowed,
        Ok(Outcome::Suspended) => Access::Suspended,
        Ok(Outcome::Deny { .. }) if is_somebody && found.depends_on_groups(who) => {
            Access::DependsOnGroups
        }
        Ok(Outcome::Deny { .. }) => Access::Denied,
    };
    found.truncated = found.role_bindings.len() > MAX_EXPLAINED_BINDINGS;
    found.role_bindings.truncate(MAX_EXPLAINED_BINDINGS);
    Ok(found)
}

impl Explained<'_> {
    /// Whether some role binding gives the permission, its condition too.
    fn is_given(&self) -> bool {
        let mut effects = self.role_bindings.iter().map(|b| b.effect);
        effects.any(|e| matches!(e, BindingEffect::Gives(said) if said.gives()))
    }

    /// Whether the outcome follows from what was found. Of an error nothing is checked.
    fn accounts_for(
        &self,
        outcome: &Result<Outcome, Undecided>,
        is_above: bool,
        is_somebody: bool,
    ) -> bool {
        let Ok(outcome) = outcome else {
            return true;
        };
        let is_given = is_above || self.is_given();
        // Nothing stands before what a role binding gives but a suspension.
        let is_free = is_above
            || is_somebody && !self.withheld && !self.deny_rules.iter().any(|r| r.said.refuses());
        match outcome {
            Outcome::Allow {
                by: By::AdminKey | By::SuperAdmin,
            } => is_above,
            Outcome::Allow {
                by: By::Binding { id, .. },
            } => {
                is_free
                    && self.role_bindings.iter().any(|b| {
                        let is_it = b.stored.binding.as_ref().is_some_and(|b| b.uid == *id);
                        is_it && matches!(b.effect, BindingEffect::Gives(said) if said.gives())
                    })
            }
            // By a rule. Others can refuse too: the answer to a formula that a role binding has as well.
            Outcome::Deny { rules, .. } if !rules.is_empty() => {
                let refuses = |name: &Name| {
                    let mut told = self.deny_rules.iter();
                    told.any(|r| r.rule.record().name == *name && r.said.refuses())
                };
                is_given && rules.iter().all(refuses)
            }
            // By no role binding, which one alone does not tell of who has no place there.
            Outcome::Deny { .. } => self.withheld || !is_somebody || !is_given,
            Outcome::Suspended => is_free && is_given && self.suspended != Suspended::No,
        }
    }

    /// Whether a refusal of `who`, who belongs to the organization, could be another answer if their groups
    /// were stated: a role binding gives or could, and no rule refuses that is about them whatever their
    /// groups are.
    fn depends_on_groups(&self, who: &Who) -> bool {
        let Who::User(user) = who else {
            return false;
        };
        if user.groups != Groups::NotStated {
            return false;
        }
        let mut effects = self.role_bindings.iter().map(|b| b.effect);
        let could_have = self.is_given() || effects.any(|e| e == BindingEffect::GroupNotStated);
        // They escape the rule in the groups that it lets through and in no other, or never.
        let holds_anyway = |rule: &DenyRule| {
            let except = rule.record().spec.except.iter();
            let groups = except.filter_map(|p| match p {
                DenyPrincipal::Group(to) if to.provider_uid == Some(user.provider_uid) => {
                    Some(to.id.clone())
                }
                _ => None,
            });
            let let_through = Who::User(User {
                groups: Groups::Stated(groups.collect()),
                ..user.clone()
            });
            rule.binds(&let_through, None)
        };
        let mut refusing = self.deny_rules.iter().filter(|r| r.said.refuses());
        could_have && !refusing.any(|r| holds_anyway(r.rule))
    }
}

/// What the list is made from.
struct Reasons<'q, 'a> {
    question: &'q Question<'q>,
    /// The question's.
    facts: &'a Facts,
    /// The caller, by the names they have.
    asked: &'q Grantee,
    /// The role binding that decided.
    decided: Option<Uuid>,
    /// The formulas asked, when one had no answer.
    unanswered: BTreeMap<&'a Formula, FormulaOf>,
}

impl<'a> Reasons<'_, 'a> {
    /// What a condition says.
    fn said(&self, formula: Option<&Formula>) -> Said<'a> {
        let Some(formula) = formula else {
            return Said::Always;
        };
        match self.facts.answers.get(formula) {
            Some(Answer::True) => Said::True,
            Some(Answer::False) => Said::False,
            Some(Answer::NoTag(tags)) => Said::NoTag(tags),
            None if self.unanswered.contains_key(formula) => Said::NoAnswer,
            None => Said::NotNeeded,
        }
    }

    /// The role bindings about the caller, in the order that they are told in.
    fn bindings(&self, root: &NodeFacts) -> Vec<ExplainedBinding<'a>> {
        let mut told = Vec::new();
        for (level, on) in self.facts.chain.iter().enumerate() {
            for stored in &on.bindings {
                let Some(effect) = self.effect(root, on, stored) else {
                    continue;
                };
                let is_it = stored.binding.as_ref().map(|b| b.uid) == self.decided;
                let rank = match effect {
                    BindingEffect::Gives(_) if is_it => 0,
                    BindingEffect::Gives(said) if said.gives() => 1,
                    BindingEffect::Gives(_) => 2,
                    BindingEffect::GroupNotStated => 3,
                    BindingEffect::NotApplied(_) | BindingEffect::EarlierPrincipal => 4,
                    BindingEffect::RoleLacksPermission => 5,
                };
                let on = &on.node;
                let one = ExplainedBinding { on, stored, effect };
                told.push(((rank, level, &stored.id), one));
            }
        }
        told.sort_by_key(|(order, _)| *order);
        told.into_iter().map(|(_, one)| one).collect()
    }

    /// What `stored`, read on `on`, does for the caller; `None`: it is about somebody else.
    fn effect(
        &self,
        root: &NodeFacts,
        on: &'a NodeFacts,
        stored: &'a StoredBinding,
    ) -> Option<BindingEffect<'a>> {
        let q = self.question;
        let caller = (q.who, root);
        if let Some(b) = gives(q.catalogue, self.facts, caller, q.permission, on, stored) {
            return Some(BindingEffect::Gives(self.said(b.formula())));
        }
        let Some(binding) = &stored.binding else {
            return Some(BindingEffect::NotApplied(NotApplied::Unreadable));
        };
        let named = names_caller(&binding.principal, q.who, root);
        if named == Named::No && !is_of_the_name(&binding.principal, self.asked, q.who) {
            return None;
        }
        let (providers, outside) = (&self.facts.providers, &self.facts.outside);
        let role = q.catalogue.find(&binding.role, binding.role_owner);
        let has_it = role.is_some_and(|role| role.permissions.contains(&q.permission));
        Some(
            match standing(q.catalogue, on, providers, outside, stored) {
                // Before the reason that an earlier provider is not there any more.
                Some(NotApplied::Unreadable) => BindingEffect::NotApplied(NotApplied::Unreadable),
                _ if named == Named::No => BindingEffect::EarlierPrincipal,
                Some(why) => BindingEffect::NotApplied(why),
                None if has_it && named == Named::GroupNotStated => BindingEffect::GroupNotStated,
                None => BindingEffect::RoleLacksPermission,
            },
        )
    }

    /// Those of `rules`, which are about the caller, that deny the permission.
    fn rules(&self, rules: &[&'a DenyRule]) -> Vec<ExplainedRule<'a>> {
        let permission = self.question.permission;
        let denies = |r: &&&DenyRule| permission.deniable() && r.denies(permission);
        let mut told: Vec<_> = (rules.iter().filter(denies))
            .map(|rule| ExplainedRule {
                rule,
                said: self.said(rule.formula()),
            })
            .collect();
        told.sort_by_key(|r| &r.rule.record().name);
        told
    }
}

/// Whether `principal` has the name of `asked`, who is `who`, or of a group that they could be in: by uid it
/// is another one, when it does not name them.
fn is_of_the_name(principal: &Grantee, asked: &Grantee, who: &Who) -> bool {
    let is_of = |to: &Identity, asked: &Identity| {
        to.provider == asked.provider && to.organization == asked.organization
    };
    match (principal, asked) {
        (Grantee::User(to), Grantee::User(asked)) => is_of(to, asked) && to.id == asked.id,
        (Grantee::Group(to), Grantee::User(asked)) => {
            let is_in = |user: &User| match &user.groups {
                Groups::Stated(groups) => groups.contains(&to.id),
                Groups::NotStated => true,
            };
            is_of(to, asked) && matches!(who, Who::User(user) if is_in(user))
        }
        (Grantee::ServiceAccount(to), Grantee::ServiceAccount(asked)) => {
            to.owner == asked.owner && to.account == asked.account
        }
        // A group asks for nothing. Nor is there an earlier support.
        (
            Grantee::User(_) | Grantee::Group(_),
            Grantee::Group(_) | Grantee::ServiceAccount(_) | Grantee::PlatformSupport {},
        )
        | (
            Grantee::ServiceAccount(_),
            Grantee::User(_) | Grantee::Group(_) | Grantee::PlatformSupport {},
        )
        | (
            Grantee::PlatformSupport {},
            Grantee::User(_)
            | Grantee::Group(_)
            | Grantee::ServiceAccount(_)
            | Grantee::PlatformSupport {},
        ) => false,
    }
}

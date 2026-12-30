//! Decides, from the roles there are and the facts the gate read, whether a caller has a
//! permission on a node.
//!
//! The order never changes: what refuses everyone, the organization's deny rules, the credential's
//! own ceiling, the built-in rule of the administrator's key, role bindings; whatever none of them
//! allows is refused. The first is empty in this version, and there is one ceiling: what no service
//! account has ([`WITHHELD_FROM_ACCOUNTS`]). Last, the operator's suspension refuses what they allowed, to
//! every caller ([`Outcome::Suspended`]): it is asked after them because only someone whom it alone
//! refuses is told of it. Anyone else gets the refusal they would get without it.
//!
//! A fact that is missing where it must be or contradicts another is an error ([`Undecided`]),
//! never an allow and never left out: what was left out could be what refuses. One kind alone is
//! left out, a role binding that is damaged, or names a role that is not known or cannot be read:
//! a binding and a role only ever give, so without one nobody gets more, and the others go on.
//! Where leaving a permission of a role out would make a check easier to pass, the check fails
//! ([`Give::InactivePermission`]). A role binding with a condition gives only when its formula was
//! answered with true; where one that was not answered could have made the difference, nothing is
//! decided. A deny rule only ever takes away: one that cannot be read is an error, for all whom it
//! could be about, and one with a condition refuses unless its formula was answered with false. A
//! formula that needs a tag that the node does not have is an answer: it gives nothing, and does
//! refuse, and the refusal says which tag (owner's decision Q810).
//!
//! A person is of the organization of their provider. In another one they are nobody, unless the gate
//! read that the two agree ([`Facts::outside`]): then they are a *guest*, and have there what the role
//! bindings give that name them with their organization, as anybody has (owner's decision Q818). The
//! deny rules and the suspension hold a guest too, and so does a suspension of their own organization.
//!
//! A service account of another organization comes only as one of this one's ([`Account::acting_for`]):
//! it has what that one has, while the two organizations agree, and no role names it. The deny rules know
//! that it is from outside, and a suspension of its own organization holds it too.
//!
//! The platform's support ([`Who::Support`]) has in an organization what a role binding gives that names it,
//! which only an approval there makes, and nothing else. The suspension holds it as everybody; the organization's
//! deny rules are not about it.

mod explain;

use std::collections::{BTreeMap, BTreeSet};

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::deny::{DenyPrincipal, MAX_DENY_RULES_PER_ORGANIZATION};
use torngat_api::iam::{
    Identity, MAX_ROLE_BINDINGS_PER_NODE, Node, NodeKind, NotApplied, Origin, Principal as Grantee,
    RoleName, RoleOwner,
};
use torngat_api::identity::Groups;
use torngat_api::tenancy::{MAX_FOLDER_DEPTH, SYSTEM_ORGANIZATION, State, StateKey};
use uuid::Uuid;

pub use explain::{
    Access, BindingEffect, Explained, ExplainedBinding, ExplainedRule, MAX_EXPLAINED_BINDINGS,
    Said, Unexplained, explain,
};

use crate::custom::{IMPLIES, Implies, imply};
use crate::local::local_uid;
use crate::{
    Account, Answer, BindingRecord, Catalogue, DenyRule, Formula, FormulaOf, Gives,
    MAX_FORMULAS_ASKED, Permission, PersonOwner, Principal, Reach, Scope, StoredBinding,
    StoredDenyRule, Tags, UnderSuspension,
};

/// Who asks, as a decision sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Who {
    /// An administrator's key.
    Key,
    /// The same on the customers' API, where the key gives nothing: the platform's support. It has what a
    /// role binding gives that names it ([`Grantee::PlatformSupport`]), and belongs to no organization.
    Support,
    User(User),
    Account(Account),
}

/// A user an identity provider vouched for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct User {
    /// Whose provider it is: the user is nobody anywhere else.
    pub owner: Owner,
    /// The uid of the provider's record.
    pub provider_uid: Uuid,
    /// The user's identifier at that provider.
    pub id: String,
    /// The user's groups at that provider. Not stated gives what no group gives, nothing, and is
    /// every group that a deny rule is about.
    pub groups: Groups,
    /// Whether it is the organization's super admin ([`Person::emergency`]): it has what `admin`
    /// has, by [`By::SuperAdmin`], and no role binding, deny rule or provider makes a difference. A place
    /// that forgets to ask sees a user of a provider that is not there, who has nothing.
    pub super_admin: bool,
}

impl User {
    /// The uid of the local user that they are ([`crate::LOCAL_PROVIDER`]): what stands for their provider
    /// has the uid of their own organization, which no provider has. `None`: a provider vouched for them.
    pub fn local_uid(&self) -> Option<Uuid> {
        let is_local = !self.super_admin && self.owner == Owner::Organization(self.provider_uid);
        local_uid(&self.id).filter(|_| is_local)
    }
}

/// Who an identity provider belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Owner {
    Platform,
    /// The organization of this uid.
    Organization(Uuid),
}

impl From<&Principal> for Who {
    fn from(principal: &Principal) -> Self {
        match principal {
            Principal::AdminKey { .. } => Self::Key,
            Principal::Support { .. } => Self::Support,
            Principal::ServiceAccount { account, .. } => Self::Account(account.clone()),
            Principal::User(person) => Self::User(User {
                owner: match person.owner {
                    PersonOwner::Platform => Owner::Platform,
                    PersonOwner::Organization { uid, .. } => Owner::Organization(uid),
                },
                provider_uid: person.provider_uid,
                id: person.subject.as_str().to_owned(),
                groups: person.groups.clone(),
                super_admin: person.super_admin,
            }),
        }
    }
}

/// What the gate read for one decision, in one view of the store.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Facts {
    /// The node asked about, last, and every node above it: the organization, the folders down to
    /// it, itself; or the platform alone.
    pub chain: Vec<NodeFacts>,
    /// The identity providers of the first node of the chain, the organization or the platform.
    pub providers: Vec<Provider>,
    /// What the operator suspended of the chain.
    pub suspended: Suspended,
    /// The other organizations whose people and services may come to that one: each is there, and the
    /// administrators of both agree. Those of one that is not here are nobody, so to leave one out allows
    /// nothing.
    /// None counts for the platform and for its own organization.
    pub outside: Vec<Outside>,
    /// Every deny rule stored for that organization, those on its projects and one that does not
    /// decode too. `None`: they were not read, which is not that there are none: nobody they could
    /// be about is allowed anything.
    pub rules: Option<Vec<StoredDenyRule>>,
    /// The time the decision is made at. `None`: none was given, and what needs it must be an error,
    /// never an allow. Nothing here needs it: a formula does, and is answered elsewhere.
    pub now: Option<OffsetDateTime>,
    /// What each of the formulas that [`formulas_asked`] names says of the node asked about, with its
    /// tags and at `now`. One that is not here has no answer, which is not that it is false.
    pub answers: BTreeMap<Formula, Answer>,
}

/// Another organization whose people and services may come ([`Facts::outside`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Outside {
    pub name: Name,
    pub uid: Uuid,
    /// Its identity providers, as far as they were read: one that is not here vouches for nobody.
    pub providers: Vec<Provider>,
    /// What the operator suspended of it: its people are held to that wherever they are.
    pub suspended: Suspended,
}

/// What the suspensions on a chain refuse, by records that can be read or not: a later one refuses more.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, PartialOrd, Ord)]
pub enum Suspended {
    /// None is on it.
    #[default]
    No,
    /// Every one of them allows deletes.
    ExceptDeletes,
    /// One refuses deletes, or cannot be read.
    Whole,
}

impl Suspended {
    /// Whether it refuses `permission` to who has it otherwise.
    #[must_use]
    pub fn refuses(self, permission: Permission) -> bool {
        match (self, permission.under_a_suspension()) {
            (Self::No, _)
            | (_, UnderSuspension::Stays)
            | (Self::ExceptDeletes, UnderSuspension::RefusedUnlessDeletes) => false,
            (Self::ExceptDeletes | Self::Whole, _) => true,
        }
    }
}

/// One node of a chain.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeFacts {
    pub node: Node,
    /// The folder it is in, as its own record says.
    pub parent: Option<Name>,
    /// Which object has the name now. `None`: there is none; always so for the platform.
    pub state: Option<StateKey>,
    /// Every role binding stored under the node's name, one that does not decode too.
    pub bindings: Vec<StoredBinding>,
    /// The tags attached to the node itself ([`Facts::tags`] has the inherited ones too). `None`: they
    /// were not read, which is not that there are none. No decision reads them: a formula does (#559).
    pub tags: Option<Tags>,
}

/// An identity provider.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Provider {
    pub uid: Uuid,
    pub disabled: bool,
}

/// A decision.
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Allow {
        by: By,
    },
    /// Refused, whether or not the node exists.
    Deny {
        /// The roles with no owner that hold the permission on that kind of node: from the
        /// catalogue alone, so it can be told to the caller. The custom ones are told apart, not to
        /// everyone ([`custom_roles_for`]).
        /// Empty when a rule refuses, and for what is withheld from the caller
        /// ([`WITHHELD_FROM_ACCOUNTS`]): no role would do.
        held_by: Vec<RoleName>,
        /// The deny rules that refuse what a role binding gives, by name. Only then: whoever is
        /// refused anyway is not told of them.
        rules: Vec<Name>,
        /// The tags that the node does not have and that a condition needs: of a role binding that would
        /// have allowed it, or, when a rule refuses, of a rule that does ([`Answer::NoTag`]).
        missing_tags: BTreeSet<Name>,
    },
    /// Refused by a suspension ([`Facts::suspended`]), and by nothing else: the caller may do it again once
    /// the suspension ends.
    Suspended,
}

/// What allowed a request. For the server's log, and for the troubleshooter, whose caller holds its
/// permission on the organization. Never for a refusal: it says where a grant is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    /// The rule that an administrator's key may do everything.
    AdminKey,
    /// The rule that an organization's super admin has there what `admin` has.
    SuperAdmin,
    /// The role binding `id`. When several allow, one without a condition; of those, or without any,
    /// the one nearest the organization, and there the one with the lowest id.
    Binding {
        id: Uuid,
        node: Node,
        role: RoleName,
    },
}

/// Why nothing was decided. For the log, and for the troubleshooter as [`By`] is.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undecided {
    #[error("the nodes read are not the chain of the node asked about")]
    BrokenChain,
    #[error("more than {MAX_ROLE_BINDINGS_PER_NODE} role bindings were read on {0}")]
    TooManyBindings(Node),
    #[error("the tags of {0} were not read")]
    TagsNotRead(Node),
    #[error("the deny rules were not read")]
    DenyRulesNotRead,
    #[error("more than {MAX_DENY_RULES_PER_ORGANIZATION} deny rules were read")]
    TooManyDenyRules,
    #[error("a deny rule cannot be read")]
    UnreadableDenyRule,
    #[error("more than {MAX_FORMULAS_ASKED} conditions could make the difference")]
    TooManyFormulas,
    #[error("a condition that could make the difference has no answer")]
    NoAnswer,
}

/// Whether `who` has `permission` on `scope`. Of `facts`, only whether it is suspended is looked at for
/// an administrator's key. The formulas are asked before, by [`formulas_asked`] alone, which bounds
/// them.
pub fn decide(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permission: Permission,
    scope: Scope<'_>,
) -> Result<Outcome, Undecided> {
    ask(catalogue, facts, who, permission, scope, Counts::ALL)
}

/// Whether `who` has `permission` on `scope` to give it to others, as [`first_lacking`] asks it of each:
/// what they have under a condition does not count, but by an approval. It tells why one is lacking.
pub fn decide_for_giving(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permission: Permission,
    scope: Scope<'_>,
) -> Result<Outcome, Undecided> {
    ask(catalogue, facts, who, permission, scope, Counts::TO_GIVE)
}

fn ask(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permission: Permission,
    scope: Scope<'_>,
    counts: Counts,
) -> Result<Outcome, Undecided> {
    let rules = &rules_about(facts, who, scope);
    STEPS.decide(&Question {
        catalogue,
        facts,
        who,
        permission,
        scope,
        rules,
        counts,
    })
}

/// The formulas that [`decide`] needs answers to for the same question, in [`Facts::answers`]: those of
/// the role bindings that would give the caller the permission, unless one without a condition does;
/// and, when any would, those of the deny rules that would refuse it, unless one without does. Then
/// also those of the approvals that would give a permission that they give (`gives`), and of the rules that
/// would refuse it, for [`may_give_this`]. Each with where it is stored; one that is stored in two places,
/// with the first of them.
pub fn formulas_asked<'a>(
    catalogue: &Catalogue,
    facts: &'a Facts,
    who: &Who,
    permission: Permission,
    gives: Option<&Gives>,
    scope: Scope<'_>,
) -> Result<BTreeMap<&'a Formula, FormulaOf>, Undecided> {
    let mut formulas = BTreeMap::new();
    if *who == Who::Key {
        return Ok(formulas);
    }
    let giving = giving(catalogue, facts, who, permission, scope)?;
    if giving.is_empty() {
        return Ok(formulas);
    }
    let mut asks = |formula, of: FormulaOf| {
        let first = formulas.entry(formula).or_insert(of);
        *first = of.min(*first);
    };
    let stored_on = |binding: &BindingRecord| match &binding.node {
        Node::Platform {} | Node::Organization { .. } => FormulaOf::Root,
        // Found on the chain, below the organization.
        of @ Node::Folder { .. } => {
            let level = facts.chain.iter().position(|on| on.node == *of);
            FormulaOf::Folder(level.unwrap_or(facts.chain.len()))
        }
        Node::Project { .. } => FormulaOf::Below,
    };
    for binding in giving {
        if let Some(formula) = binding.formula() {
            asks(formula, stored_on(binding));
        }
    }
    let mut permissions = match gives {
        None | Some(Gives::Place) => BTreeSet::new(),
        Some(Gives::Permissions(given, _)) => given.clone(),
        Some(Gives::Role(role, owner, _)) => {
            let role = catalogue.find(role, *owner);
            role.map(|r| r.permissions.clone()).unwrap_or_default()
        }
    };
    imply(&mut permissions, IMPLIES);
    // Each is looked for in every role binding, so only where there is an approval's.
    let mut stored = facts.chain.iter().flat_map(|on| &on.bindings);
    if stored.any(|b| b.binding.as_ref().is_some_and(is_approval_s)) {
        for given in &permissions {
            let giving = self::giving(catalogue, facts, who, *given, scope)?;
            for binding in giving.into_iter().filter(|b| is_approval_s(b)) {
                if let Some(formula) = binding.formula() {
                    asks(formula, stored_on(binding));
                }
            }
        }
    }
    permissions.insert(permission);
    let rules = &rules_about(facts, who, scope);
    for permission in permissions {
        for formula in (denying(rules, permission)?.into_iter()).filter_map(DenyRule::formula) {
            asks(formula, FormulaOf::Rules);
        }
    }
    if formulas.len() > MAX_FORMULAS_ASKED {
        return Err(Undecided::TooManyFormulas);
    }
    Ok(formulas)
}

/// Whether `who` belongs where `scope` is, for what asks them no permission: a user of the
/// organization (or the platform) that it is or is in, through a provider that is there and is not
/// disabled, its super admin, a service account whose owner is there, or an administrator's key.
/// It says nothing of whether they have a role there. A guest does not belong there, nor does a service
/// of another organization, whichever account it acts as: what it has there is that account's roles. Nor
/// does the platform's support, whatever the organization approved for it.
pub fn belongs(facts: &Facts, who: &Who, scope: Scope<'_>) -> Result<bool, Undecided> {
    if *who == Who::Key {
        return Ok(true);
    }
    let root = root(facts, scope)?;
    let vouched_for = match who {
        Who::User(user) if !is_at_home(user, root) => false,
        // By the account's own record, which the gate looks at.
        Who::User(user) if user.super_admin => true,
        Who::User(user) => is_disabled(&facts.providers, user.provider_uid) == Some(false),
        // By its key, which the gate looked at.
        Who::Account(account) => account.acting_for.is_none(),
        Who::Support => false,
        Who::Key => true,
    };
    Ok(vouched_for && is_somebody(who, root, facts))
}

/// Whether `who` is a guest where `scope` is: a person of another organization whose people may come
/// ([`Facts::outside`]), through a provider of theirs that is there and is not disabled; or a service of
/// one, whose key the gate looked at. As [`belongs`], it says nothing of a role.
pub fn is_guest(facts: &Facts, who: &Who, scope: Scope<'_>) -> Result<bool, Undecided> {
    let root = root(facts, scope)?;
    let is_vouched_for = |o: &Outside| match who {
        Who::User(user) => is_disabled(&o.providers, user.provider_uid) == Some(false),
        Who::Key | Who::Support | Who::Account(_) => true,
    };
    Ok(is_somebody(who, root, facts) && guest_of(who, root, facts).any(is_vouched_for))
}

/// Whether someone may give a role to someone.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Give {
    Yes,
    /// There is no such role, or it is not granted on that kind of node.
    NoSuchRole,
    /// The caller lacks this permission of the role there; `None` for a role that holds nothing
    /// yet, which nobody can show they hold.
    NotHeld(Option<Permission>),
    /// The role holds a permission that is set aside ([`crate::Custom::inactive`]), so whether the
    /// caller holds all of it cannot be said: another controller may give that permission.
    InactivePermission,
    /// The caller has this permission there only by an approval, so for a time (for a move, or under another
    /// condition), and what they give can come back to them, as it says: they would keep it.
    OnlyForATime(Permission, Reach),
}

/// Whether `who` may give `role`, which has no owner, on `scope`: see [`may_give_role`].
pub fn may_give(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    role: &RoleName,
    scope: Scope<'_>,
) -> Result<Give, Undecided> {
    may_give_role(catalogue, facts, who, role, None, scope)
}

/// Whether `who` holds all of the role of this name and owner on `scope`, without which nobody
/// gives it to anyone. Not the permission to make role bindings there, which is asked beside it.
/// What someone holds under a condition does not count, whatever its answer: they would give it to
/// others without that condition. But what an approval gave them does, until its end: whoever approved it
/// knew that ([`may_give_this`] says to whom they give it).
pub fn may_give_role(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    role: &RoleName,
    owner: Option<RoleOwner>,
    scope: Scope<'_>,
) -> Result<Give, Undecided> {
    let role = catalogue.find(role, owner);
    let Some(role) = role.filter(|r| r.is_for(kind(scope)) && r.is_of(scope)) else {
        return Ok(Give::NoSuchRole);
    };
    if *who != Who::Key {
        if role.custom.as_ref().is_some_and(|c| !c.inactive.is_empty()) {
            return Ok(Give::InactivePermission);
        }
        if role.permissions.is_empty() {
            return Ok(Give::NotHeld(None));
        }
    }
    let lacking = first_lacking(catalogue, facts, who, &role.permissions, scope)?;
    Ok(lacking.map_or(Give::Yes, |p| Give::NotHeld(Some(p))))
}

/// Whether `who`, who has `permission` on `scope`, may give there what `gives` says: they hold all of it
/// ([`may_give_role`], [`first_lacking`]), and what they give by an approval cannot come back to them. That
/// is so when they hold a part of it, or `permission` itself, by nothing else. Of a move `permission` is all
/// that is looked at, and no condition counts for it: not an approval's, and not the customer's either, which
/// can end as well.
pub fn may_give_this(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permission: Permission,
    gives: &Gives,
    scope: Scope<'_>,
) -> Result<Give, Undecided> {
    let only_for_a_time = |counts| {
        let kept = ask(catalogue, facts, who, permission, scope, counts)?;
        Ok((!matches!(kept, Outcome::Allow { .. })).then_some(permission))
    };
    let (given, reach) = match gives {
        Gives::Place => {
            let only = only_for_a_time(Counts::TO_GIVE_FOR_GOOD)?;
            return Ok(only.map_or(Give::Yes, |p| Give::OnlyForATime(p, Reach::Place)));
        }
        Gives::Role(role, owner, reach) => {
            match may_give_role(catalogue, facts, who, role, *owner, scope)? {
                Give::Yes => {}
                refused => return Ok(refused),
            }
            let role = catalogue.find(role, *owner);
            (role.map(|r| &r.permissions), *reach)
        }
        Gives::Permissions(given, reach) => {
            if let Some(lacks) = first_lacking(catalogue, facts, who, given, scope)? {
                return Ok(Give::NotHeld(Some(lacks)));
            }
            (Some(given), *reach)
        }
    };
    let Some(given) = given.filter(|given| !given.is_empty() && reach != Reach::Others) else {
        return Ok(Give::Yes);
    };
    let kept = Counts::TO_GIVE_FOR_GOOD;
    let mut only = lacking_by(catalogue, facts, who, given, scope, IMPLIES, kept)?;
    if only.is_none() {
        only = only_for_a_time(Counts::FOR_GOOD)?;
    }
    Ok(only.map_or(Give::Yes, |p| Give::OnlyForATime(p, reach)))
}

/// The first of `permissions`, and of what they imply, that `who` does not hold on `scope`; `None`
/// when they hold them all, none of them under a condition but an approval's. Nobody makes a role of more than they
/// hold, nor adds more to one.
pub fn first_lacking(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permissions: &BTreeSet<Permission>,
    scope: Scope<'_>,
) -> Result<Option<Permission>, Undecided> {
    lacking_by(
        catalogue,
        facts,
        who,
        permissions,
        scope,
        IMPLIES,
        Counts::TO_GIVE,
    )
}

/// [`first_lacking`], by what `counts` of what they hold.
pub(crate) fn lacking_by(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permissions: &BTreeSet<Permission>,
    scope: Scope<'_>,
    implies: Implies,
    counts: Counts,
) -> Result<Option<Permission>, Undecided> {
    // What support has is for itself alone, whatever was approved.
    if *who == Who::Support {
        return Ok(permissions.first().copied());
    }
    let mut permissions = permissions.clone();
    imply(&mut permissions, implies);
    // Once for all of them: a user can be in many groups.
    let rules = &rules_about(facts, who, scope);
    let mut is_open = false;
    for permission in permissions {
        let question = Question {
            catalogue,
            facts,
            who,
            permission,
            scope,
            rules,
            counts,
        };
        match STEPS.decide(&question) {
            Ok(Outcome::Allow { .. }) => {}
            Ok(Outcome::Deny { .. } | Outcome::Suspended) => return Ok(Some(permission)),
            // One of the others may be lacking whatever the answer is.
            Err(Undecided::NoAnswer) => is_open = true,
            Err(e) => return Err(e),
        }
    }
    if is_open {
        return Err(Undecided::NoAnswer);
    }
    Ok(None)
}

/// The custom roles to name in a refusal of `permission` on `scope` to `who`: those that hold it,
/// told to a user of the organization (or the platform) that owns them, and to nobody else. Nothing
/// that is granted, and nothing of whether the node exists, changes them.
pub fn custom_roles_for(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permission: Permission,
    scope: Scope<'_>,
) -> Vec<RoleName> {
    let Who::User(user) = who else {
        return Vec::new();
    };
    match root(facts, scope) {
        Ok(root) if is_at_home(user, root) => catalogue.holding_custom(permission, scope),
        _ => Vec::new(),
    }
}

/// Why `stored`, read on `on`, gives nothing now; `None` when it gives its role, or does when its
/// condition is true, which is for each request to ask and not said here. `providers` are those of the
/// node's organization, or the platform's, and `outside` is as in [`Facts::outside`].
pub fn standing(
    catalogue: &Catalogue,
    on: &NodeFacts,
    providers: &[Provider],
    outside: &[Outside],
    stored: &StoredBinding,
) -> Option<NotApplied> {
    let Some(binding) = &stored.binding else {
        return Some(NotApplied::Unreadable);
    };
    let (principal_uid, is_named, from) = match &binding.principal {
        Grantee::User(who) | Grantee::Group(who) => {
            let is_named = !who.id.is_empty() && who.is_proper_in(on.node.org());
            (who.provider_uid, is_named, who.organization_uid)
        }
        Grantee::ServiceAccount(account) => (account.account_uid, true, None),
        // There is one, which has no uid of its own.
        Grantee::PlatformSupport {} => (Some(binding.uid), true, None),
    };
    let principal_uid = principal_uid.unwrap_or_default();
    // Under another id than its own, it would go on giving once the id it states is revoked.
    if stored.id != binding.uid.to_string()
        || binding.uid.is_nil()
        || binding.node != on.node
        || binding.node_uid.is_some() == (on.node == Node::Platform {})
        || binding.node_uid.is_some_and(|u| u.is_nil())
        || principal_uid.is_nil()
        || !is_named
        || binding.role_owner.is_some() != binding.role_uid.is_some()
        || binding.role_uid.is_some_and(|u| u.is_nil())
    {
        return Some(NotApplied::Unreadable);
    }
    // No binding is made on a node that is not there: one stored there is an earlier object's.
    if binding.node_uid != on.uid() {
        return Some(NotApplied::AnotherIncarnation);
    }
    let (kind, scope) = (on.node.kind(), scope_of(&on.node));
    let Some(role) = catalogue.find(&binding.role, binding.role_owner) else {
        return Some(match binding.role_owner {
            None | Some(RoleOwner::Other) => NotApplied::UnknownRole,
            Some(o) if o.check_on(&binding.role, kind).is_err() => NotApplied::MisplacedRole,
            Some(_) if catalogue.is_damaged(&binding.role, scope) => NotApplied::RoleUnreadable,
            Some(_) => NotApplied::UnknownRole,
        });
    };
    if !role.is_for(kind) || !role.is_of(scope) {
        return Some(NotApplied::MisplacedRole);
    }
    if role.custom.as_ref().map(|c| c.uid) != binding.role_uid {
        return Some(NotApplied::RoleReplaced);
    }
    if let Grantee::ServiceAccount(account) = &binding.principal {
        let granted = (account.owner.check_on(&on.node))
            .and_then(|()| (binding.role).check_to(binding.role_owner, &binding.principal));
        return granted.is_err().then_some(NotApplied::MisplacedAccount);
    }
    // No provider vouches for it.
    if binding.principal == (Grantee::PlatformSupport {}) {
        return None;
    }
    let is_disabled = match from {
        None => is_disabled(providers, principal_uid),
        Some(from) => {
            let mut theirs = outside_of(outside, on.node.org(), from).peekable();
            if theirs.peek().is_none() {
                return Some(NotApplied::ExternalNotAllowed);
            }
            let read = theirs.filter_map(|o| is_disabled(&o.providers, principal_uid));
            read.max()
        }
    };
    match is_disabled {
        None => Some(NotApplied::ProviderGone),
        Some(true) => Some(NotApplied::ProviderDisabled),
        Some(false) => None,
    }
}

/// The role bindings a decision passes over because of what is stored, each with its node, the id
/// in its key and the reason. No decision tells of them, so the server's log must. One whose custom
/// role is not there is not among them: the role was deleted, in the ordinary course of things.
pub fn damaged<'a>(
    catalogue: &Catalogue,
    facts: &'a Facts,
) -> impl Iterator<Item = (&'a Node, &'a str, NotApplied)> {
    let read = facts
        .chain
        .iter()
        .flat_map(|on| on.bindings.iter().map(move |b| (on, b)));
    read.filter_map(|(on, b)| {
        let why = standing(catalogue, on, &facts.providers, &facts.outside, b)?;
        let owner = b.binding.as_ref().and_then(|b| b.role_owner);
        let told = match why {
            NotApplied::Unreadable | NotApplied::RoleUnreadable | NotApplied::MisplacedAccount => {
                true
            }
            NotApplied::UnknownRole => matches!(owner, None | Some(RoleOwner::Other)),
            _ => false,
        };
        told.then_some((&on.node, b.id.as_str(), why))
    })
}

/// Whether the role binding `id` is the last that gives a person, or a group of them, the
/// predefined `admin` role on the organization `on`: without it, nobody could administer the
/// organization ([`has_administrator`]).
pub fn is_last_administrator(
    catalogue: &Catalogue,
    on: &NodeFacts,
    providers: &[Provider],
    signs_in: impl Fn(&Grantee) -> bool,
    id: &str,
) -> bool {
    let mut administrators = administrators(catalogue, on, providers, signs_in);
    on.node.kind() == NodeKind::Organization
        && administrators.next().is_some_and(|only| only.id == id)
        && administrators.next().is_none()
}

/// Whether a person, or a group of them, administers the organization `on`: has the predefined
/// `admin` role on it. A service account never counts: its keys end on a date. Nor does one with a
/// condition: it can stop being true, and nobody could answer it. Nor does a guest: another
/// organization can end what lets them in. A local user ([`crate::LOCAL_PROVIDER`]) counts while
/// `signs_in` says of them that they are there and not disabled, whether they ever enrolled or not,
/// and a group of them while it says that somebody in it is.
pub fn has_administrator(
    catalogue: &Catalogue,
    on: &NodeFacts,
    providers: &[Provider],
    signs_in: impl Fn(&Grantee) -> bool,
) -> bool {
    let mut administrators = administrators(catalogue, on, providers, signs_in);
    administrators.next().is_some()
}

/// Whether `b` gives a person, or a group of them, the predefined `admin` role with no condition: on an
/// organization, whoever counts of these administers it ([`has_administrator`]).
pub fn gives_admin(b: &BindingRecord) -> bool {
    b.role.as_str() == "admin"
        && b.role_owner.is_none()
        && b.condition.is_none()
        && matches!(b.principal, Grantee::User(_) | Grantee::Group(_))
}

fn administrators<'a>(
    catalogue: &'a Catalogue,
    on: &'a NodeFacts,
    providers: &'a [Provider],
    signs_in: impl Fn(&Grantee) -> bool + 'a,
) -> impl Iterator<Item = &'a StoredBinding> {
    let is_local = |who: &Identity| who.provider_uid.is_some() && who.provider_uid == on.uid();
    let counts = move |to: &Grantee| match to {
        Grantee::User(who) | Grantee::Group(who) => !is_local(who) || signs_in(to),
        Grantee::ServiceAccount(_) | Grantee::PlatformSupport {} => false,
    };
    // With no other organization to come from, a guest's role gives nothing.
    on.bindings.iter().filter(move |stored| {
        let binding = stored.binding.as_ref().filter(|b| gives_admin(b));
        binding.is_some_and(|b| counts(&b.principal))
            && standing(catalogue, on, providers, &[], stored).is_none()
    })
}

/// Whether the provider of this uid is disabled; `None`: it is not among `providers`. Read twice and
/// disabled once is disabled.
fn is_disabled(providers: &[Provider], uid: Uuid) -> Option<bool> {
    let read = providers.iter().filter(|p| p.uid == uid);
    read.map(|p| p.disabled).max()
}

impl NodeFacts {
    /// The uid of the object that has the name now. `None`: there is none, or it is the platform.
    fn uid(&self) -> Option<Uuid> {
        let there = self.state.filter(|s| !matches!(s.state, State::Gone(_)));
        there.map(|s| s.uid)
    }
}

/// The kind of node a permission is asked on.
fn kind(scope: Scope<'_>) -> NodeKind {
    match scope {
        Scope::Platform => NodeKind::Platform,
        Scope::Organization { .. } => NodeKind::Organization,
        Scope::Folder { .. } => NodeKind::Folder,
        Scope::Project { .. } => NodeKind::Project,
    }
}

/// The scope that names `node`.
fn scope_of(node: &Node) -> Scope<'_> {
    match node {
        Node::Platform {} => Scope::Platform,
        Node::Organization { org } => Scope::Organization { org: org.as_str() },
        Node::Folder { org, folder } => Scope::Folder {
            org: org.as_str(),
            folder: folder.as_str(),
        },
        Node::Project { org, project } => Scope::Project {
            org: org.as_str(),
            project: project.as_str(),
        },
    }
}

fn is_super_admin(who: &Who) -> bool {
    matches!(who, Who::User(user) if user.super_admin)
}

/// Whether `user` belongs to the organization, or the platform, that `root` is.
fn is_at_home(user: &User, root: &NodeFacts) -> bool {
    match user.owner {
        Owner::Platform => root.node == Node::Platform {},
        Owner::Organization(uid) => root.uid() == Some(uid),
    }
}

/// Those of `outside` with the uid `uid` whose people may come to the organization `to`. None may to
/// the platform or to its own organization, nor its people anywhere.
fn outside_of<'a>(
    outside: &'a [Outside],
    to: Option<&'a Name>,
    uid: Uuid,
) -> impl Iterator<Item = &'a Outside> {
    let to = to.filter(|to| to.as_str() != SYSTEM_ORGANIZATION);
    outside.iter().filter(move |o| {
        o.uid == uid && o.name.as_str() != SYSTEM_ORGANIZATION && to.is_some_and(|to| *to != o.name)
    })
}

/// The uid of the organization that `who` comes from: of a person, theirs, when it is not the one that
/// `root` is; of an account, that of the service that acts as it. It does not say whether they may come.
fn from_outside(who: &Who, root: &NodeFacts) -> Option<Uuid> {
    match who {
        Who::User(user) if !is_at_home(user, root) => match user.owner {
            Owner::Organization(uid) => Some(uid),
            Owner::Platform => None,
        },
        Who::Account(account) => account.acting_for.as_ref().map(|by| by.organization_uid),
        Who::Key | Who::Support | Who::User(_) => None,
    }
}

/// What was read of the organization that `who` comes from, if they are a guest where the first node is
/// `root`, or a service that acts as an account; of anybody else, nothing. A super admin is never a
/// guest: it is there for its own organization.
fn guest_of<'a>(
    who: &Who,
    root: &'a NodeFacts,
    facts: &'a Facts,
) -> impl Iterator<Item = &'a Outside> {
    let from = from_outside(who, root).filter(|_| !is_super_admin(who));
    let theirs = move |uid| outside_of(&facts.outside, root.node.org(), uid);
    from.into_iter().flat_map(theirs)
}

impl Account {
    /// Whether `chain` has its owner, the very object it belongs to: one made again under the name is
    /// another. A project's account is nobody where its project is not in the chain, as nothing
    /// there says whether that project is still the same.
    fn is_at_home(&self, chain: &[NodeFacts]) -> bool {
        let owner = self.owner.node();
        let is_owner = |n: &NodeFacts| n.node == owner && n.uid() == self.owner_uid;
        chain.iter().any(is_owner)
    }
}

/// Whether `who` belongs where the chain is, whose first node is `root`, or is a guest there. A service
/// that acts as an account needs both: the account's owner there, and that its own organization may come.
/// Never so the administrator's key, which needs no place.
fn is_somebody(who: &Who, root: &NodeFacts, facts: &Facts) -> bool {
    let is_let_in = || guest_of(who, root, facts).next().is_some();
    let has_a_place = match who {
        Who::Key => false,
        // It comes to every organization, and has nothing there without a role binding.
        Who::Support => root.node.kind() == NodeKind::Organization,
        Who::User(user) => is_at_home(user, root) || is_let_in(),
        Who::Account(account) => {
            account.is_at_home(&facts.chain) && (account.acting_for.is_none() || is_let_in())
        }
    };
    // Whoever is asking has nothing in an organization that is gone, or not there: a project that
    // is still there does not keep its accounts. A folder that is not there is a broken chain.
    let root_is_there = root.node == Node::Platform {} || root.uid().is_some();
    has_a_place && root_is_there
}

/// The deny rules that are about `who` on `scope`, whatever the permission: on a node of the chain,
/// the very object it was made on. None for whom no rule of an organization is about: an
/// administrator's key, support, the super admin, which is there for when the rules are wrong (owner's
/// decision Q748), whoever does not belong there (they have nothing, and are not told that a
/// rule cannot be read), and on the platform.
///
/// Every rule of the organization is looked at first: one that cannot be read could be about anyone
/// and any node. So could one on an organization of this name and another uid: the name is never used
/// again, so there was no such organization. A project's name is, and a rule on the one before holds
/// nothing.
fn rules_about<'a>(facts: &'a Facts, who: &Who, scope: Scope<'_>) -> About<'a> {
    let is_above = matches!(who, Who::Key | Who::Support) || is_super_admin(who);
    if is_above || scope == Scope::Platform {
        return Ok(Vec::new());
    }
    let (root, chain) = (root(facts, scope)?, &facts.chain);
    if !is_somebody(who, root, facts) {
        return Ok(Vec::new());
    }
    let from = from_outside(who, root);
    let stored = facts.rules.as_ref().ok_or(Undecided::DenyRulesNotRead)?;
    if stored.len() > MAX_DENY_RULES_PER_ORGANIZATION {
        return Err(Undecided::TooManyDenyRules);
    }
    let rules: Option<Vec<&DenyRule>> = stored
        .iter()
        .map(|s| s.of(&root.node, root.uid()))
        .collect();
    let mut rules = rules.ok_or(Undecided::UnreadableDenyRule)?;
    rules.retain(|r| {
        let on = Some(r.record().node_uid);
        chain.iter().any(|n| n.uid() == on) && r.binds(who, from)
    });
    Ok(rules)
}

/// Those of the rules about a caller that deny them the permission, unless their conditions are false,
/// in the order of their names. Those without a condition alone, when there are any: no other makes a
/// difference. Never an error for a permission that no rule denies: what repairs the rules must not
/// need them, nor the answer to a formula.
fn denying<'a>(about: &About<'a>, permission: Permission) -> Result<Vec<&'a DenyRule>, Undecided> {
    if !permission.deniable() {
        return Ok(Vec::new());
    }
    let about = about.as_ref().map_err(Clone::clone)?;
    let denying = about.iter().copied().filter(|r| r.denies(permission));
    let mut rules: Vec<_> = denying.collect();
    if rules.iter().any(|r| r.formula().is_none()) {
        rules.retain(|r| r.formula().is_none());
    }
    rules.sort_by_key(|r| &r.record().name);
    Ok(rules)
}

/// The deny rules that let nothing be decided ([`Undecided::UnreadableDenyRule`]), by the name in
/// their key, which deletes them. For the log.
pub fn unusable_rules(facts: &Facts) -> Vec<&str> {
    let (Some(root), Some(stored)) = (facts.chain.first(), &facts.rules) else {
        return Vec::new();
    };
    let unusable = (stored.iter()).filter(|s| s.of(&root.node, root.uid()).is_none());
    unusable.map(|s| s.name.as_str()).collect()
}

/// The rules about a caller, or why that is not known: an error only for a permission that a rule
/// could deny.
type About<'a> = Result<Vec<&'a DenyRule>, Undecided>;

/// What is asked, and what it is decided from.
struct Question<'a> {
    catalogue: &'a Catalogue,
    facts: &'a Facts,
    who: &'a Who,
    permission: Permission,
    scope: Scope<'a>,
    rules: &'a About<'a>,
    counts: Counts,
}

/// Which role bindings with a condition count for the caller, when it is true. One without always does.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Counts {
    /// One that somebody gave with a condition of the customer's.
    conditional: bool,
    /// One that an approval made, which ends.
    approved: bool,
}

impl Counts {
    const ALL: Self = Self {
        conditional: true,
        approved: true,
    };
    /// What the caller is to hold to give it to others.
    pub(crate) const TO_GIVE: Self = Self {
        conditional: false,
        approved: true,
    };
    const TO_GIVE_FOR_GOOD: Self = Self {
        conditional: false,
        approved: false,
    };
    /// What the caller may do without any approval.
    const FOR_GOOD: Self = Self {
        conditional: true,
        approved: false,
    };

    fn has(self, binding: &BindingRecord) -> bool {
        match binding.condition {
            None => true,
            Some(_) if is_approval_s(binding) => self.approved,
            Some(_) => self.conditional,
        }
    }
}

/// Whether an approval made it: its condition is then the end alone ([`BindingRecord`]).
fn is_approval_s(binding: &BindingRecord) -> bool {
    binding.origin == Origin::Approval
}

/// Whether a step refuses. One that cannot say is an error, and never passed over as a role
/// binding is: without it, someone could get more (#560).
type Refuses = fn(&Question<'_>) -> Result<bool, Undecided>;

/// What comes before anything that allows, in this order.
struct Steps {
    /// What refuses everyone, the administrator's key too. Not an organization's deny rules, which
    /// come right after and are about its own callers alone.
    deny: &'static [Refuses],
    /// What the caller's credential is limited to, whoever holds it.
    ceiling: &'static [Refuses],
}

const STEPS: Steps = Steps {
    deny: &[],
    // Facts that do not hold together are an error for this too (I12).
    ceiling: &[|q| Ok(q.is_withheld() && root(q.facts, q.scope).map(|_| true)?)],
};

/// What no service account has, whatever its role (owner's decisions Q714 a, for a key, and Q833, for a
/// trust, to be looked at again later). Whoever adds a key is that account: with a stolen key, one could
/// make itself the next, and the theft would outlast the key's end. Whoever has an account trust one of
/// another organization gives a way to be it too, which its keys do not end. So an account does not hold
/// all of a role with one of these, and gives it to nobody. To remove a key or a trust is not withheld.
pub const WITHHELD_FROM_ACCOUNTS: &[Permission] = &[
    Permission::IamServiceAccountKeysCreate,
    Permission::IamServiceAccountsTrust,
];

impl Steps {
    fn decide(&self, q: &Question<'_>) -> Result<Outcome, Undecided> {
        let refused = |by: &[Refuses]| by.iter().try_fold(false, |no, r| Ok(no || r(q)?));
        if refused(self.deny)? {
            return Ok(q.deny());
        }
        let rules = denying(q.rules, q.permission)?;
        if refused(self.ceiling)? {
            return Ok(q.deny());
        }
        let outcome = match q.who {
            Who::Key => Outcome::Allow { by: By::AdminKey },
            Who::User(user) if user.super_admin => q.by_super_admin()?,
            Who::User(_) | Who::Account(_) | Who::Support => q.by_binding()?,
        };
        if !matches!(outcome, Outcome::Allow { .. }) {
            return Ok(outcome);
        }
        if let Some(refused) = q.refused_by(&rules)? {
            return Ok(refused);
        }
        let is_refused = q.suspended()?.refuses(q.permission);
        Ok(if is_refused {
            Outcome::Suspended
        } else {
            outcome
        })
    }
}

impl Question<'_> {
    /// What the suspensions refuse the caller: those here and, of a guest or a service, those of the
    /// organization that they come from.
    fn suspended(&self) -> Result<Suspended, Undecided> {
        let here = self.facts.suspended;
        if self.facts.outside.is_empty() {
            return Ok(here);
        }
        let theirs = guest_of(self.who, root(self.facts, self.scope)?, self.facts);
        Ok(theirs.map(|o| o.suspended).fold(here, Suspended::max))
    }

    /// Whether the caller is a service account and this is what none has.
    fn is_withheld(&self) -> bool {
        matches!(self.who, Who::Account(_)) && WITHHELD_FROM_ACCOUNTS.contains(&self.permission)
    }

    fn deny(&self) -> Outcome {
        let mut held_by = if self.is_withheld() {
            Vec::new()
        } else {
            self.catalogue.holding(self.permission, kind(self.scope))
        };
        if matches!(self.who, Who::Account(_)) {
            held_by.retain(|role| role.is_for_accounts(None));
        }
        Outcome::Deny {
            held_by,
            rules: Vec::new(),
            missing_tags: BTreeSet::new(),
        }
    }

    /// The refusal by those of `rules`, which deny the caller the permission here, whose conditions are
    /// true or need a tag that the node does not have, or that have none. `None` when every one is
    /// false. An error when one has no answer and no other refuses: it is not passed over, and not told
    /// as a refusal by that rule.
    fn refused_by(&self, rules: &[&DenyRule]) -> Result<Option<Outcome>, Undecided> {
        let (mut names, mut missing_tags, mut is_open) = (Vec::new(), BTreeSet::new(), false);
        for rule in rules {
            match rule.formula().map(|f| self.facts.answers.get(f)) {
                Some(Some(Answer::False)) => continue,
                Some(None) => {
                    is_open = true;
                    continue;
                }
                Some(Some(Answer::NoTag(tags))) => missing_tags.extend(tags.iter().cloned()),
                None | Some(Some(Answer::True)) => {}
            }
            names.push(rule.record().name.clone());
        }
        if names.is_empty() {
            return if is_open {
                Err(Undecided::NoAnswer)
            } else {
                Ok(None)
            };
        }
        Ok(Some(Outcome::Deny {
            held_by: Vec::new(),
            rules: names,
            missing_tags,
        }))
    }

    /// Allows the super admin what `admin` holds on such a node of its own organization, or
    /// refuses. A role binding that names it gives nothing.
    fn by_super_admin(&self) -> Result<Outcome, Undecided> {
        let root = root(self.facts, self.scope)?;
        let holding = self.catalogue.holding(self.permission, kind(self.scope));
        let is_admin_s = holding.iter().any(|r| r.as_str() == "admin");
        let is_ours = is_somebody(self.who, root, self.facts);
        Ok(match is_admin_s && is_ours {
            true => Outcome::Allow { by: By::SuperAdmin },
            false => self.deny(),
        })
    }

    /// Allows by a role binding that names the caller on a node of the chain, or refuses. An error when
    /// only the condition of one could tell, and it has no answer.
    fn by_binding(&self) -> Result<Outcome, Undecided> {
        let giving = giving(
            self.catalogue,
            self.facts,
            self.who,
            self.permission,
            self.scope,
        )?;
        let (mut missing, mut is_open) = (BTreeSet::new(), false);
        for b in giving.into_iter().filter(|b| self.counts.has(b)) {
            match b.formula().map(|f| self.facts.answers.get(f)) {
                None | Some(Some(Answer::True)) => {
                    let by = By::Binding {
                        id: b.uid,
                        node: b.node.clone(),
                        role: b.role.clone(),
                    };
                    return Ok(Outcome::Allow { by });
                }
                Some(Some(Answer::False)) => {}
                Some(Some(Answer::NoTag(tags))) => missing.extend(tags.iter().cloned()),
                Some(None) => is_open = true,
            }
        }
        if is_open {
            return Err(Undecided::NoAnswer);
        }
        let mut refused = self.deny();
        if let Outcome::Deny { missing_tags, .. } = &mut refused {
            *missing_tags = missing;
        }
        Ok(refused)
    }
}

/// The role bindings that give the caller the permission, if their conditions are true, from the
/// organization down and by id on each node. The first without a condition alone, when there is one
/// on a node: no other makes a difference. None for the super admin.
fn giving<'a>(
    catalogue: &Catalogue,
    facts: &'a Facts,
    who: &Who,
    permission: Permission,
    scope: Scope<'_>,
) -> Result<Vec<&'a BindingRecord>, Undecided> {
    let (root, chain) = (root(facts, scope)?, &facts.chain);
    if !is_somebody(who, root, facts) || is_super_admin(who) {
        return Ok(Vec::new());
    }
    let over = |on: &&NodeFacts| on.bindings.len() > MAX_ROLE_BINDINGS_PER_NODE;
    if let Some(on) = chain.iter().find(over) {
        return Err(Undecided::TooManyBindings(on.node.clone()));
    }
    let mut giving = Vec::new();
    for on in chain {
        let mut here: Vec<_> = (on.bindings.iter())
            .filter_map(|b| gives(catalogue, facts, (who, root), permission, on, b))
            .collect();
        here.sort_by_key(|b| b.uid);
        if let Some(always) = here.iter().find(|b| b.condition.is_none()) {
            return Ok(vec![always]);
        }
        giving.append(&mut here);
    }
    Ok(giving)
}

/// The role binding `stored`, read on `on`, if it gives the caller the permission, its condition
/// aside. The caller asks where the first node is `root`.
fn gives<'a>(
    catalogue: &Catalogue,
    facts: &Facts,
    (who, root): (&Who, &NodeFacts),
    permission: Permission,
    on: &NodeFacts,
    stored: &'a StoredBinding,
) -> Option<&'a BindingRecord> {
    if standing(catalogue, on, &facts.providers, &facts.outside, stored).is_some() {
        return None;
    }
    let b = stored.binding.as_ref()?;
    let role = catalogue.find(&b.role, b.role_owner)?;
    // The caller last: a user can be in many groups.
    let gives = role.permissions.contains(&permission)
        && names_caller(&b.principal, who, root) == Named::Yes;
    gives.then_some(b)
}

/// Whether a role binding names someone.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Named {
    Yes,
    No,
    /// It names a group of their provider, and their groups are not stated: they are not named.
    GroupNotStated,
}

/// Whether `principal`, of a role binding, names `who`. The caller asks where the first node is `root`.
fn names_caller(principal: &Grantee, who: &Who, root: &NodeFacts) -> Named {
    let is_of = |to: &Identity, user: &User| {
        to.provider_uid == Some(user.provider_uid) && to.organization_uid == from_outside(who, root)
    };
    let is_named = match (principal, who) {
        (Grantee::User(to), Who::User(user)) => is_of(to, user) && to.id == user.id,
        (Grantee::Group(to), Who::User(user)) => {
            is_of(to, user)
                && match &user.groups {
                    Groups::NotStated => return Named::GroupNotStated,
                    Groups::Stated(groups) => groups.contains(&to.id),
                }
        }
        (Grantee::ServiceAccount(to), Who::Account(account)) => {
            to.account_uid == Some(account.uid) && to.owner == account.owner
        }
        (Grantee::PlatformSupport {}, Who::Support) => true,
        (Grantee::User(_) | Grantee::Group(_), Who::Key | Who::Account(_) | Who::Support)
        | (Grantee::ServiceAccount(_), Who::Key | Who::User(_) | Who::Support)
        | (Grantee::PlatformSupport {}, Who::Key | Who::User(_) | Who::Account(_)) => false,
    };
    if is_named { Named::Yes } else { Named::No }
}

/// The first node of the chain, once the chain is known to be the scope's: from the
/// organization down, each node in the one before it, to the node asked about. That last one
/// can be missing, and the organization.
fn root<'a>(facts: &'a Facts, scope: Scope<'_>) -> Result<&'a NodeFacts, Undecided> {
    let chain = &facts.chain;
    let (Some(root), Some(last)) = (chain.first(), chain.last()) else {
        return Err(Undecided::BrokenChain);
    };
    let mut folders: Vec<&Name> = Vec::new();
    let mut whole = scope_of(&last.node) == scope;
    for (i, n) in chain.iter().enumerate() {
        let (first, last) = (i == 0, i + 1 == chain.len());
        // A node that is not there is in no folder, as far as anyone knows.
        let missing = last && n.state.is_none() && n.parent.is_none();
        let below = |org: &Name| {
            matches!(&root.node, Node::Organization { org: o } if o == org)
                && (missing || n.uid().is_some())
                && n.parent.as_ref() == folders.last().copied()
        };
        whole &= n.state.is_none_or(|s| !s.uid.is_nil())
            && match &n.node {
                Node::Platform {} => first && missing,
                Node::Organization { .. } => first && n.parent.is_none(),
                Node::Folder { org, folder } => below(org) && !folders.contains(&folder),
                Node::Project { org, .. } => last && below(org),
            };
        if let Node::Folder { folder, .. } = &n.node {
            folders.push(folder);
        }
    }
    if whole && folders.len() <= MAX_FOLDER_DEPTH {
        Ok(root)
    } else {
        Err(Undecided::BrokenChain)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {

    use super::*;

    const READ: Permission = Permission::PlatformNodesGet;
    const WRITE: Permission = Permission::PlatformNodesUpdate;

    const NEVER: Refuses = |_| Ok(false);
    const ALWAYS: Refuses = |_| Ok(true);
    const FAILS: Refuses = |_| Err(Undecided::BrokenChain);
    const WRITES: Refuses = |q| Ok(!q.permission.name().ends_with(".get"));

    /// Whether a caller whom everything after these steps allows is allowed: the administrator's
    /// key, and a user with a role that holds both permissions, who must get the same answer.
    fn allowed(
        deny: &'static [Refuses],
        ceiling: &'static [Refuses],
        permission: Permission,
    ) -> Result<bool, Undecided> {
        let (id, provider_uid) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let ann = Who::User(User {
            owner: Owner::Platform,
            provider_uid,
            id: "ann".into(),
            groups: Groups::NotStated,
            super_admin: false,
        });
        let grant = BindingRecord {
            v: crate::Format,
            uid: id,
            node: Node::Platform {},
            node_uid: None,
            role: RoleName::new("platform.admin").unwrap(),
            role_owner: None,
            role_uid: None,
            principal: Grantee::User(Identity {
                organization: None,
                organization_uid: None,
                provider: Name::new("operators").unwrap(),
                provider_uid: Some(provider_uid),
                id: "ann".into(),
            }),
            create_time: OffsetDateTime::UNIX_EPOCH,
            created_by: "laptop".into(),
            origin: Origin::Direct,
            request: None,
            condition: None,
        };
        let facts = Facts {
            chain: vec![NodeFacts {
                node: Node::Platform {},
                parent: None,
                state: None,
                bindings: vec![StoredBinding {
                    id: id.to_string(),
                    binding: Some(grant),
                }],
                tags: None,
            }],
            providers: vec![Provider {
                uid: provider_uid,
                disabled: false,
            }],
            suspended: Suspended::No,
            outside: Vec::new(),
            rules: Some(Vec::new()),
            now: None,
            answers: BTreeMap::new(),
        };
        let ask = |who| {
            let outcome = Steps { deny, ceiling }.decide(&Question {
                catalogue: &Catalogue::predefined(),
                facts: &facts,
                who,
                permission,
                scope: Scope::Platform,
                rules: &Ok(Vec::new()),
                counts: Counts::ALL,
            })?;
            Ok(matches!(outcome, Outcome::Allow { .. }))
        };
        let (key, user) = (ask(&Who::Key), ask(&ann));
        assert_eq!(key, user, "the key, and a user with a grant");
        key
    }

    /// I15: a deny rule refuses what anything after it allows, the administrator's key included;
    /// one that cannot be decided allows nothing. This version has none, and one ceiling.
    #[test]
    fn a_deny_wins_over_a_grant() {
        assert_eq!(allowed(&[], &[], WRITE), Ok(true));
        assert_eq!(allowed(&[NEVER], &[], WRITE), Ok(true));
        assert_eq!(allowed(&[NEVER, ALWAYS], &[], WRITE), Ok(false));
        assert_eq!(allowed(&[WRITES], &[], WRITE), Ok(false));
        assert_eq!(allowed(&[WRITES], &[], READ), Ok(true));
        assert_eq!(allowed(&[FAILS], &[], WRITE), Err(Undecided::BrokenChain));
        assert!(STEPS.deny.is_empty() && STEPS.ceiling.len() == 1);
    }

    /// Q714 a, Q833: what no service account has. Each more is the owner's decision.
    #[test]
    fn the_permissions_withheld_from_accounts_known_answer() {
        let names: Vec<_> = WITHHELD_FROM_ACCOUNTS.iter().map(|p| p.name()).collect();
        let known = ["iam.serviceAccountKeys.create", "iam.serviceAccounts.trust"];
        assert_eq!(names, known);
    }

    /// S-R7, S-R22: an account is at home where the chain has its owner, by uid, and nowhere else. A
    /// chain without the account's project says nothing of whether that project is still there.
    #[test]
    fn an_account_is_at_home_only_with_its_owner_in_the_chain() {
        let name = |s| Name::new(s).unwrap();
        let on = |node, uid| NodeFacts {
            node,
            parent: None,
            state: Some(StateKey {
                uid: Uuid::from_u128(uid),
                state: State::Active,
            }),
            bindings: Vec::new(),
            tags: None,
        };
        let project = |p| Node::Project {
            org: name("acme"),
            project: name(p),
        };
        let acme = || on(Node::Organization { org: name("acme") }, 1);
        let dev = Account {
            owner: torngat_api::iam::AccountOwner::Project {
                org: name("acme"),
                project: name("dev"),
            },
            owner_uid: Some(Uuid::from_u128(2)),
            name: name("app"),
            uid: Uuid::from_u128(9),
            acting_for: None,
        };
        assert!(dev.is_at_home(&[acme(), on(project("dev"), 2)]));
        assert!(!dev.is_at_home(&[acme(), on(project("dev"), 3)]));
        assert!(!dev.is_at_home(&[acme(), on(project("prod"), 2)]));
        assert!(!dev.is_at_home(&[acme()]));
    }

    /// I15: what a credential is limited to holds whoever uses it, and is asked after the deny
    /// rules.
    #[test]
    fn a_ceiling_limits_whoever_uses_the_credential() {
        assert_eq!(allowed(&[], &[WRITES], WRITE), Ok(false));
        assert_eq!(allowed(&[], &[WRITES], READ), Ok(true));
        assert_eq!(
            allowed(&[NEVER], &[FAILS], READ),
            Err(Undecided::BrokenChain)
        );
        assert_eq!(allowed(&[ALWAYS], &[FAILS], READ), Ok(false));
    }

    /// The organization's rules come after what refuses everyone and before the ceiling: whoever the
    /// ceiling refuses is not told of a rule, and rules that cannot be read are an error all the same.
    #[test]
    fn a_ceiling_comes_after_the_rules_of_the_organization() {
        const CREATE: Permission = Permission::ComputeInstancesCreate;
        let (acme, corp, id) = (Uuid::from_u128(1), Uuid::from_u128(2), Uuid::from_u128(3));
        let made = format!(
            r#""v":1,"uid":"{id}","node":{{"kind":"organization","org":"acme"}},"node_uid":"{acme}","create_time":"2026-12-23T10:00:00Z","created_by":"laptop""#
        );
        let to =
            format!(r#"{{"kind":"user","provider":"corp","provider_uid":"{corp}","id":"ann"}}"#);
        let grant = format!(r#"{{{made},"origin":"direct","role":"admin","principal":{to}}}"#);
        let grant: BindingRecord = serde_json::from_str(&grant).unwrap();
        let rule = format!(
            r#"{{{made},"name":"suspension","spec":{{"principals":[{to}],"sets":["changes"]}}}}"#
        );
        let rule: crate::DenyRuleRecord = serde_json::from_str(&rule).unwrap();
        let rule = StoredDenyRule::decode("suspension", &rule.encode().unwrap());
        let facts = Facts {
            chain: vec![NodeFacts {
                node: grant.node.clone(),
                parent: None,
                state: Some(StateKey {
                    uid: acme,
                    state: State::Active,
                }),
                bindings: vec![StoredBinding {
                    id: id.to_string(),
                    binding: Some(grant),
                }],
                tags: None,
            }],
            providers: vec![Provider {
                uid: corp,
                disabled: false,
            }],
            rules: None,
            suspended: Suspended::No,
            outside: Vec::new(),
            now: None,
            answers: BTreeMap::new(),
        };
        let ann = Who::User(User {
            owner: Owner::Organization(acme),
            provider_uid: corp,
            id: "ann".into(),
            groups: Groups::NotStated,
            super_admin: false,
        });
        let ask = |deny, ceiling, rules: &About<'_>| {
            let outcome = Steps { deny, ceiling }.decide(&Question {
                catalogue: &Catalogue::predefined(),
                facts: &facts,
                who: &ann,
                permission: CREATE,
                scope: Scope::Organization { org: "acme" },
                rules,
                counts: Counts::ALL,
            })?;
            Ok(match outcome {
                Outcome::Allow { .. } => None,
                Outcome::Deny { rules, .. } => Some(rules.len()),
                // Nothing is suspended here, so no check below expects it.
                Outcome::Suspended => Some(usize::MAX),
            })
        };
        let (none, suspension) = (Ok(Vec::new()), Ok(vec![rule.rule.as_ref().unwrap()]));
        let unread = Err(Undecided::DenyRulesNotRead);
        let refused_by_none = Ok(Some(0));
        assert_eq!(ask(&[], &[], &none), Ok(None));
        assert_eq!(ask(&[], &[], &suspension), Ok(Some(1)));
        assert_eq!(ask(&[], &[ALWAYS], &suspension), refused_by_none);
        assert_eq!(ask(&[ALWAYS], &[], &suspension), refused_by_none);
        assert_eq!(ask(&[ALWAYS], &[], &unread), refused_by_none);
        let not_read = Err(Undecided::DenyRulesNotRead);
        assert_eq!(ask(&[], &[ALWAYS], &unread), not_read);
        assert_eq!(ask(&[], &[], &unread), not_read);
    }
}

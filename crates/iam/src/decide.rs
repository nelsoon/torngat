//! Decides, from the roles there are and the facts the gate read, whether a caller has a
//! permission on a node.
//!
//! The order never changes: deny rules, the credential's own ceiling, the built-in rule of the
//! administrator's key, role bindings; whatever none of them allows is refused. The first two
//! steps are empty in this version.
//!
//! A fact that is missing where it must be or contradicts another is an error ([`Undecided`]),
//! never an allow and never left out: what was left out could be what refuses. One kind alone is
//! left out, a role binding that is damaged, or names a role that is not known or cannot be read:
//! a binding and a role only ever give, so without one nobody gets more, and the others go on.
//! Where leaving a permission of a role out would make a check easier to pass, the check fails
//! ([`Give::InactivePermission`]).

use std::collections::BTreeSet;

use torngat_api::Name;
use torngat_api::iam::{
    MAX_ROLE_BINDINGS_PER_NODE, Node, NodeKind, NotApplied, Principal as Grantee, RoleBinding,
    RoleName, RoleOwner,
};
use torngat_api::identity::Groups;
use torngat_api::tenancy::{MAX_FOLDER_DEPTH, State, StateKey};
use uuid::Uuid;

use crate::custom::{IMPLIES, Implies, imply};
use crate::{Account, Catalogue, Permission, PersonOwner, Principal, Scope};

/// Who asks, as a decision sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Who {
    /// An administrator's key.
    Key,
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
    /// The identifiers of the user's groups at that provider.
    pub groups: Vec<String>,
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
            Principal::ServiceAccount { account, .. } => Self::Account(account.clone()),
            Principal::User(person) => Self::User(User {
                owner: match person.owner {
                    PersonOwner::Platform => Owner::Platform,
                    PersonOwner::Organization { uid, .. } => Owner::Organization(uid),
                },
                provider_uid: person.provider_uid,
                id: person.subject.as_str().to_owned(),
                // Not stated gives what no group gives: nothing. Only a rule that takes away has
                // to tell them apart, and there is none yet.
                groups: match &person.groups {
                    Groups::NotStated => Vec::new(),
                    Groups::Stated(groups) => groups.clone(),
                },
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
}

/// A role binding as it was read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredBinding {
    /// The id in its key, which revokes it: there also when the rest cannot be read.
    pub id: String,
    /// `None`: it does not decode.
    pub binding: Option<RoleBinding>,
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
        held_by: Vec<RoleName>,
    },
}

/// What allowed a request. For the server's log, never for an answer: it says where a grant is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum By {
    /// The rule that an administrator's key may do everything.
    AdminKey,
    /// The role binding `id`. When several allow, the one nearest the organization, and there the
    /// one with the lowest id.
    Binding {
        id: Uuid,
        node: Node,
        role: RoleName,
    },
}

/// Why nothing was decided. For the log.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Undecided {
    #[error("the nodes read are not the chain of the node asked about")]
    BrokenChain,
    #[error("more than {MAX_ROLE_BINDINGS_PER_NODE} role bindings were read on {0}")]
    TooManyBindings(Node),
}

/// Whether `who` has `permission` on `scope`. `facts` are not looked at for an administrator's key.
pub fn decide(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permission: Permission,
    scope: Scope<'_>,
) -> Result<Outcome, Undecided> {
    STEPS.decide(&Question {
        catalogue,
        facts,
        who,
        permission,
        scope,
    })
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
pub fn may_give_role(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    role: &RoleName,
    owner: Option<RoleOwner>,
    scope: Scope<'_>,
) -> Result<Give, Undecided> {
    let role = kind(scope).and_then(|k| catalogue.find(role, owner).filter(|r| r.is_for(k)));
    let Some(role) = role.filter(|r| r.is_of(scope)) else {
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

/// The first of `permissions`, and of what they imply, that `who` does not hold on `scope`; `None`
/// when they hold them all. Nobody makes a role of more than they hold, nor adds more to one.
pub fn first_lacking(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permissions: &BTreeSet<Permission>,
    scope: Scope<'_>,
) -> Result<Option<Permission>, Undecided> {
    first_lacking_implied(catalogue, facts, who, permissions, scope, IMPLIES)
}

pub(crate) fn first_lacking_implied(
    catalogue: &Catalogue,
    facts: &Facts,
    who: &Who,
    permissions: &BTreeSet<Permission>,
    scope: Scope<'_>,
    implies: Implies,
) -> Result<Option<Permission>, Undecided> {
    let mut permissions = permissions.clone();
    imply(&mut permissions, implies);
    for p in permissions {
        if let Outcome::Deny { .. } = decide(catalogue, facts, who, p, scope)? {
            return Ok(Some(p));
        }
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
    let question = Question {
        catalogue,
        facts,
        who,
        permission,
        scope,
    };
    match question.root() {
        Ok(root) if is_at_home(user, root) => catalogue.holding_custom(permission, scope),
        _ => Vec::new(),
    }
}

/// Why `stored`, read on `on`, gives nothing now; `None` when it gives its role. `providers` are
/// those of the node's organization, or the platform's.
pub fn standing(
    catalogue: &Catalogue,
    on: &NodeFacts,
    providers: &[Provider],
    stored: &StoredBinding,
) -> Option<NotApplied> {
    let Some(RoleBinding { metadata, spec, .. }) = &stored.binding else {
        return Some(NotApplied::Unreadable);
    };
    let (principal_uid, is_named) = match &spec.principal {
        Grantee::User(who) | Grantee::Group(who) => (who.provider_uid, !who.id.is_empty()),
        Grantee::ServiceAccount(account) => (account.account_uid, true),
    };
    let principal_uid = principal_uid.unwrap_or_default();
    // Under another id than its own, it would go on giving once the id it states is revoked.
    if stored.id != metadata.uid.to_string()
        || metadata.uid.is_nil()
        || metadata.node != on.node
        || metadata.node_uid.is_some() == (on.node == Node::Platform {})
        || metadata.node_uid.is_some_and(|u| u.is_nil())
        || principal_uid.is_nil()
        || !is_named
        || spec.role_owner.is_some() != spec.role_uid.is_some()
        || spec.role_uid.is_some_and(|u| u.is_nil())
    {
        return Some(NotApplied::Unreadable);
    }
    // No binding is made on a node that is not there: one stored there is an earlier object's.
    if metadata.node_uid != on.uid() {
        return Some(NotApplied::AnotherIncarnation);
    }
    let (kind, scope) = (on.node.kind(), scope_of(&on.node));
    let Some(role) = catalogue.find(&spec.role, spec.role_owner) else {
        return Some(match spec.role_owner {
            None | Some(RoleOwner::Other) => NotApplied::UnknownRole,
            Some(o) if o.check_on(&spec.role, kind).is_err() => NotApplied::MisplacedRole,
            Some(_) if catalogue.is_damaged(&spec.role, scope) => NotApplied::RoleUnreadable,
            Some(_) => NotApplied::UnknownRole,
        });
    };
    if !role.is_for(kind) || !role.is_of(scope) {
        return Some(NotApplied::MisplacedRole);
    }
    if role.custom.as_ref().map(|c| c.uid) != spec.role_uid {
        return Some(NotApplied::RoleReplaced);
    }
    if let Grantee::ServiceAccount(account) = &spec.principal {
        let refused = account.owner.check_on(&on.node).is_err();
        return refused.then_some(NotApplied::MisplacedAccount);
    }
    // Read twice and disabled once is disabled.
    let read = providers.iter().filter(|p| p.uid == principal_uid);
    match read.map(|p| p.disabled).max() {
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
        let why = standing(catalogue, on, &facts.providers, b)?;
        let owner = b.binding.as_ref().and_then(|b| b.spec.role_owner);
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
/// organization. A service account never counts: its keys end on a date.
pub fn is_last_administrator(
    catalogue: &Catalogue,
    on: &NodeFacts,
    providers: &[Provider],
    id: &str,
) -> bool {
    let administers = |stored: &&StoredBinding| {
        let spec = stored.binding.as_ref().map(|b| &b.spec);
        spec.is_some_and(|s| {
            s.role.as_str() == "admin"
                && s.role_owner.is_none()
                && matches!(s.principal, Grantee::User(_) | Grantee::Group(_))
        }) && standing(catalogue, on, providers, stored).is_none()
    };
    let mut administrators = on.bindings.iter().filter(administers).map(|b| &b.id);
    on.node.kind() == NodeKind::Organization
        && administrators.next().is_some_and(|only| only == id)
        && administrators.next().is_none()
}

impl NodeFacts {
    /// The uid of the object that has the name now. `None`: there is none, or it is the platform.
    fn uid(&self) -> Option<Uuid> {
        let there = self.state.filter(|s| !matches!(s.state, State::Gone(_)));
        there.map(|s| s.uid)
    }
}

/// The kind of node a permission is asked on; `None` for an operation, whose node is not known.
fn kind(scope: Scope<'_>) -> Option<NodeKind> {
    match scope {
        Scope::Platform => Some(NodeKind::Platform),
        Scope::Organization { .. } => Some(NodeKind::Organization),
        Scope::Folder { .. } => Some(NodeKind::Folder),
        Scope::Project { .. } => Some(NodeKind::Project),
        Scope::Operation { .. } => None,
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

/// Whether `user` belongs to the organization, or the platform, that `root` is.
fn is_at_home(user: &User, root: &NodeFacts) -> bool {
    match user.owner {
        Owner::Platform => root.node == Node::Platform {},
        Owner::Organization(uid) => root.uid() == Some(uid),
    }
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

/// What is asked, and what it is decided from.
struct Question<'a> {
    catalogue: &'a Catalogue,
    facts: &'a Facts,
    who: &'a Who,
    permission: Permission,
    scope: Scope<'a>,
}

/// Whether a rule refuses. One that cannot be read is an error, and never passed over as a role
/// binding is: without it, someone could get more (#560).
type Refuses = fn(&Question<'_>) -> Result<bool, Undecided>;

/// What comes before anything that allows, in this order.
struct Steps {
    /// Deny rules: they win over the administrator's key too.
    deny: &'static [Refuses],
    /// What the caller's credential is limited to, whoever holds it.
    ceiling: &'static [Refuses],
}

/// Neither has a rule in this version.
const STEPS: Steps = Steps {
    deny: &[],
    ceiling: &[],
};

impl Steps {
    fn decide(&self, q: &Question<'_>) -> Result<Outcome, Undecided> {
        for refuses in self.deny.iter().chain(self.ceiling) {
            if refuses(q)? {
                return Ok(q.deny());
            }
        }
        match q.who {
            Who::Key => Ok(Outcome::Allow { by: By::AdminKey }),
            Who::User(_) | Who::Account(_) => q.by_binding(),
        }
    }
}

impl Question<'_> {
    fn deny(&self) -> Outcome {
        let held_by = kind(self.scope).map(|k| self.catalogue.holding(self.permission, k));
        Outcome::Deny {
            held_by: held_by.unwrap_or_default(),
        }
    }

    /// Allows by a role binding that names the caller on a node of the chain, or refuses.
    fn by_binding(&self) -> Result<Outcome, Undecided> {
        if let Scope::Operation { .. } = self.scope {
            return Ok(self.deny());
        }
        let (root, chain) = (self.root()?, &self.facts.chain);
        let at_home = match self.who {
            Who::Key => false,
            Who::User(user) => is_at_home(user, root),
            Who::Account(account) => account.is_at_home(chain),
        };
        if !at_home {
            return Ok(self.deny());
        }
        let over = |on: &&NodeFacts| on.bindings.len() > MAX_ROLE_BINDINGS_PER_NODE;
        if let Some(on) = chain.iter().find(over) {
            return Err(Undecided::TooManyBindings(on.node.clone()));
        }
        let by = chain.iter().find_map(|on| {
            let here = on.bindings.iter().filter_map(|b| self.gives(on, b));
            here.min_by_key(|b| b.metadata.uid)
        });
        Ok(match by {
            None => self.deny(),
            Some(b) => Outcome::Allow {
                by: By::Binding {
                    id: b.metadata.uid,
                    node: b.metadata.node.clone(),
                    role: b.spec.role.clone(),
                },
            },
        })
    }

    /// The role binding `stored`, read on `on`, if it gives the caller the permission.
    fn gives<'b>(&self, on: &NodeFacts, stored: &'b StoredBinding) -> Option<&'b RoleBinding> {
        if standing(self.catalogue, on, &self.facts.providers, stored).is_some() {
            return None;
        }
        let b = stored.binding.as_ref()?;
        let role = self.catalogue.find(&b.spec.role, b.spec.role_owner)?;
        // The caller last: a user can be in many groups.
        let gives = role.permissions.contains(&self.permission)
            && match (&b.spec.principal, self.who) {
                (Grantee::User(to), Who::User(user)) => {
                    to.provider_uid == Some(user.provider_uid) && to.id == user.id
                }
                (Grantee::Group(to), Who::User(user)) => {
                    to.provider_uid == Some(user.provider_uid) && user.groups.contains(&to.id)
                }
                (Grantee::ServiceAccount(to), Who::Account(account)) => {
                    to.account_uid == Some(account.uid) && to.owner == account.owner
                }
                _ => false,
            };
        gives.then_some(b)
    }

    /// The first node of the chain, once the chain is known to be the scope's: from the
    /// organization down, each node in the one before it, to the node asked about. That last one
    /// can be missing, and the organization.
    fn root(&self) -> Result<&NodeFacts, Undecided> {
        let chain = &self.facts.chain;
        let (Some(root), Some(last)) = (chain.first(), chain.last()) else {
            return Err(Undecided::BrokenChain);
        };
        let mut folders: Vec<&Name> = Vec::new();
        let mut whole = scope_of(&last.node) == self.scope;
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
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use torngat_api::iam::{Origin, RoleBindingMeta, RoleBindingSpec, RoleBindingStatus};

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
            groups: Vec::new(),
        });
        let grant = RoleBinding {
            metadata: RoleBindingMeta {
                uid: id,
                node: Node::Platform {},
                node_uid: None,
                create_time: time::OffsetDateTime::UNIX_EPOCH,
                created_by: "laptop".into(),
                origin: Origin::Direct,
            },
            spec: RoleBindingSpec {
                role: RoleName::new("platform.admin").unwrap(),
                role_owner: None,
                role_uid: None,
                principal: Grantee::User(torngat_api::iam::Identity {
                    provider: Name::new("operators").unwrap(),
                    provider_uid: Some(provider_uid),
                    id: "ann".into(),
                }),
            },
            status: RoleBindingStatus::default(),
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
            }],
            providers: vec![Provider {
                uid: provider_uid,
                disabled: false,
            }],
        };
        let ask = |who| {
            let outcome = Steps { deny, ceiling }.decide(&Question {
                catalogue: &Catalogue::predefined(),
                facts: &facts,
                who,
                permission,
                scope: Scope::Platform,
            })?;
            Ok(matches!(outcome, Outcome::Allow { .. }))
        };
        let (key, user) = (ask(&Who::Key), ask(&ann));
        assert_eq!(key, user, "the key, and a user with a grant");
        key
    }

    /// I15: a deny rule refuses what anything after it allows, the administrator's key included;
    /// one that cannot be decided allows nothing. This version has none.
    #[test]
    fn a_deny_wins_over_a_grant() {
        assert_eq!(allowed(&[], &[], WRITE), Ok(true));
        assert_eq!(allowed(&[NEVER], &[], WRITE), Ok(true));
        assert_eq!(allowed(&[NEVER, ALWAYS], &[], WRITE), Ok(false));
        assert_eq!(allowed(&[WRITES], &[], WRITE), Ok(false));
        assert_eq!(allowed(&[WRITES], &[], READ), Ok(true));
        assert_eq!(allowed(&[FAILS], &[], WRITE), Err(Undecided::BrokenChain));
        assert!(STEPS.deny.is_empty() && STEPS.ceiling.is_empty());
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
}

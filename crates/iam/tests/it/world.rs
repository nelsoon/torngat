//! A store in memory, and what a gate would read of it for a decision.

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::iam::{AccountRef, Identity, Node, NotApplied, Origin, Principal, RoleName};
use torngat_api::identity::Groups;
use torngat_api::tenancy::{State, StateKey};
use torngat_iam::{
    Access, BindingRecord, Catalogue, Condition, Facts, Format, Formula, FormulaEnv, NodeFacts,
    Outcome, Outside, Owner, Permission, Person, PersonOwner, Principal as Caller, Provider, Scope,
    StoredBinding, StoredDenyRule, Subject, Undecided, Unexplained, User, Who, decide, explain,
};
use uuid::Uuid;

pub fn uid(n: u128) -> Uuid {
    Uuid::from_u128(n)
}

pub fn name(s: &str) -> Name {
    Name::new(s).unwrap()
}

pub fn role(s: &str) -> RoleName {
    RoleName::new(s).unwrap()
}

pub fn org(o: &str) -> Node {
    Node::Organization { org: name(o) }
}

pub fn folder(o: &str, f: &str) -> Node {
    Node::Folder {
        org: name(o),
        folder: name(f),
    }
}

pub fn project(o: &str, p: &str) -> Node {
    Node::Project {
        org: name(o),
        project: name(p),
    }
}

/// `subject` of the provider `provider` of `acme`, whose uid is 1, as who makes a request.
pub fn person(provider: u128, subject: &str, groups: Groups) -> Caller {
    person_of(of_org("acme", 1), provider, subject, groups)
}

pub fn of_org(o: &str, id: u128) -> PersonOwner {
    PersonOwner::Organization {
        name: name(o),
        uid: uid(id),
    }
}

/// `subject` of the provider `provider` of `owner`, as who makes a request.
pub fn person_of(owner: PersonOwner, provider: u128, subject: &str, groups: Groups) -> Caller {
    Caller::User(Person {
        owner,
        provider: name("corp"),
        provider_uid: uid(provider),
        subject: Subject::new(subject).unwrap(),
        groups,
        groups_are_names: false,
        until: OffsetDateTime::UNIX_EPOCH,
        super_admin: false,
    })
}

pub fn scope(node: &Node) -> Scope<'_> {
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

pub fn active(id: u128) -> Option<StateKey> {
    Some(StateKey {
        uid: uid(id),
        state: State::Active,
    })
}

/// A user, or a group (`group:<id>`), of the provider of this uid.
pub fn principal(provider: u128, who: &str) -> Principal {
    let (kind, id): (fn(Identity) -> Principal, _) = match who.strip_prefix("group:") {
        Some(group) => (Principal::Group, group),
        None => (Principal::User, who),
    };
    kind(Identity {
        organization: None,
        organization_uid: None,
        provider: name("corp"),
        provider_uid: Some(uid(provider)),
        id: id.to_owned(),
    })
}

/// The same, of the organization `from`, whose uid is `from_uid`, for a grant in another one.
pub fn outsider((from, from_uid): (&str, u128), provider: u128, who: &str) -> Principal {
    let mut to = principal(provider, who);
    if let Principal::User(who) | Principal::Group(who) = &mut to {
        who.organization = Some(name(from));
        who.organization_uid = Some(uid(from_uid));
    }
    to
}

/// `who` as a request names them where they are at home; the administrator's key as somebody there is not.
pub fn named(who: &Who) -> Principal {
    match who {
        Who::Key => principal(9_999, "nobody"),
        Who::User(user) => principal(user.provider_uid.as_u128(), &user.id),
        Who::Account(account) => Principal::ServiceAccount(AccountRef {
            owner: account.owner.clone(),
            account: account.name.clone(),
            account_uid: Some(account.uid),
        }),
        Who::Support => Principal::PlatformSupport {},
    }
}

/// Asserts what the explanation of every decision `got` has to be, whatever was asked. It accounts for the
/// decision, in the same word, but for who comes from another organization; and nobody whose groups are not
/// stated is told that they are denied, when one of these sets of groups gives another answer.
pub fn assert_explained(
    (catalogue, facts): (&Catalogue, &Facts),
    who: &Who,
    p: Permission,
    node: &Node,
    got: &Result<Outcome, Undecided>,
) {
    let told = || format!("{who:?}, {p} on {node}: {got:?}\nfrom {facts:#?}");
    let here = facts.chain.first().and_then(|n| n.state);
    let here = here.filter(|s| !matches!(s.state, State::Gone(_)));
    let is_from_outside = here.is_some_and(|here| match who {
        Who::Key | Who::Support => false,
        Who::User(user) => {
            matches!(user.owner, Owner::Organization(uid) if uid != here.uid)
        }
        Who::Account(account) => account.acting_for.is_some(),
    });
    let found = explain(catalogue, facts, who, &named(who), p, scope(node), got);
    let found = match found {
        Err(Unexplained::FromExternal) => {
            assert!(is_from_outside, "{}", told());
            return;
        }
        Err(e) => panic!("{e}: {}", told()),
        Ok(found) => found,
    };
    let is_broken = *got == Err(Undecided::BrokenChain);
    assert!(!is_from_outside || is_broken, "{}", told());
    // The roles that would do are those of the refusal, and none where nothing is refused.
    let held_by = match got {
        Ok(Outcome::Deny { held_by, .. }) => held_by.as_slice(),
        _ => &[],
    };
    assert_eq!(found.held_by, held_by, "{}", told());
    let silent = match who {
        Who::User(user) if user.groups == Groups::NotStated => Some(user),
        _ => None,
    };
    match got {
        Err(_) => assert_eq!(found.access, Access::Undecided, "{}", told()),
        Ok(Outcome::Allow { .. }) => assert_eq!(found.access, Access::Allowed, "{}", told()),
        Ok(Outcome::Suspended) => assert_eq!(found.access, Access::Suspended, "{}", told()),
        Ok(Outcome::Deny { .. }) if found.access == Access::DependsOnGroups => {
            assert!(silent.is_some(), "{}", told());
        }
        Ok(Outcome::Deny { .. }) => {
            assert_eq!(found.access, Access::Denied, "{}", told());
            for groups in [&[][..], &["staff"], &["p0"], &["p1"], &["p0", "p1"]] {
                let Some(user) = silent else { break };
                let who = Who::User(User {
                    groups: Groups::Stated(groups.iter().map(ToString::to_string).collect()),
                    ..user.clone()
                });
                let other = decide(catalogue, facts, &who, p, scope(node));
                let is_denied = matches!(other, Ok(Outcome::Deny { .. }));
                assert!(is_denied, "{groups:?}: {other:?}: {}", told());
            }
        }
    }
}

/// The condition that `text` is true.
pub fn condition(text: &str) -> Condition {
    Condition {
        title: String::new(),
        formula: Formula {
            env: FormulaEnv::Condition1,
            text: text.to_owned(),
            tags: Vec::new(),
        },
    }
}

/// A binding as it is read back.
pub fn stored(b: &BindingRecord) -> StoredBinding {
    StoredBinding {
        id: b.uid.to_string(),
        binding: Some(b.clone()),
    }
}

pub type Damage = fn(&mut StoredBinding);

fn of(stored: &mut StoredBinding) -> &mut BindingRecord {
    stored.binding.as_mut().unwrap()
}

fn identity(stored: &mut StoredBinding) -> &mut Identity {
    match &mut of(stored).principal {
        Principal::User(who) | Principal::Group(who) => who,
        Principal::ServiceAccount(_) | Principal::PlatformSupport {} => unreachable!(),
    }
}

/// What can be wrong with a stored binding, on any node, and what is said of it.
pub const DAMAGES: [(Damage, NotApplied); 11] = [
    (|s| s.binding = None, NotApplied::Unreadable),
    (|s| of(s).role = role("robot"), NotApplied::UnknownRole),
    // Another id than the one in its key.
    (|s| of(s).uid = uid(1), NotApplied::Unreadable),
    // The platform has no uid, and every other node has one.
    (
        |s| {
            let node_uid = &mut of(s).node_uid;
            *node_uid = node_uid.is_none().then(|| uid(1));
        },
        NotApplied::Unreadable,
    ),
    (|s| of(s).node_uid = Some(uid(0)), NotApplied::Unreadable),
    (
        |s| of(s).node = project("acme", "elsewhere"),
        NotApplied::Unreadable,
    ),
    (
        |s| {
            let node = &mut of(s).node;
            *node = match node {
                Node::Platform {} => org("acme"),
                _ => Node::Platform {},
            };
        },
        NotApplied::Unreadable,
    ),
    (|s| identity(s).provider_uid = None, NotApplied::Unreadable),
    (
        |s| identity(s).provider_uid = Some(uid(0)),
        NotApplied::Unreadable,
    ),
    (|s| identity(s).id.clear(), NotApplied::Unreadable),
    (
        |s| {
            s.id = uid(0).to_string();
            of(s).uid = uid(0);
        },
        NotApplied::Unreadable,
    ),
];

#[derive(Debug, Clone, Default)]
pub struct World {
    /// The objects there are, each with the folder it is in and its state key.
    pub nodes: Vec<(Node, Option<Name>, Option<StateKey>)>,
    pub bindings: Vec<BindingRecord>,
    /// The identity providers, each with the organization it belongs to, or the platform.
    pub providers: Vec<(Node, Provider)>,
    /// The deny rules of the one organization that a test has any in.
    pub rules: Vec<StoredDenyRule>,
    /// The organizations that agree, both, that people of the first come to the second.
    pub agreed: Vec<(Node, Node)>,
}

impl World {
    /// Stores a binding of `role` to `to` on `on`, as the object there is now.
    pub fn grant(&mut self, id: u128, on: &Node, r: &str, to: Principal) {
        self.bindings.push(BindingRecord {
            v: Format,
            uid: uid(id),
            node: on.clone(),
            node_uid: self.read(on).state.map(|s| s.uid),
            role: role(r),
            role_owner: None,
            role_uid: None,
            principal: to,
            create_time: OffsetDateTime::UNIX_EPOCH,
            created_by: "laptop".to_owned(),
            origin: Origin::Direct,
            request: None,
            condition: None,
        });
    }

    fn read(&self, node: &Node) -> NodeFacts {
        let object = self.nodes.iter().find(|n| n.0 == *node);
        let here = |b: &&BindingRecord| b.node == *node;
        NodeFacts {
            node: node.clone(),
            parent: object.and_then(|n| n.1.clone()),
            state: object.and_then(|n| n.2),
            bindings: self.bindings.iter().filter(here).map(stored).collect(),
            tags: None,
        }
    }

    /// What is read to decide on `node`: it, then each folder above it, then the organization.
    pub fn facts(&self, node: &Node) -> Facts {
        let mut chain = vec![self.read(node)];
        if let Node::Folder { org: o, .. } | Node::Project { org: o, .. } = node {
            while let Some(parent) = chain.last().and_then(|n| n.parent.clone()) {
                chain.push(self.read(&folder(o.as_str(), parent.as_str())));
            }
            chain.push(self.read(&org(o.as_str())));
        }
        chain.reverse();
        let of = |org: &Node| {
            let ours = self.providers.iter().filter(|p| p.0 == *org);
            ours.map(|p| p.1).collect()
        };
        let here = self.agreed.iter().filter(|a| a.1 == chain[0].node);
        let outside = here.filter_map(|(from, _)| {
            let there = |s: &StateKey| !matches!(s.state, State::Gone(_));
            Some(Outside {
                name: from.org()?.clone(),
                uid: self.read(from).state.filter(there)?.uid,
                providers: of(from),
                suspended: torngat_iam::Suspended::No,
            })
        });
        Facts {
            outside: outside.collect(),
            providers: of(&chain[0].node),
            chain,
            suspended: torngat_iam::Suspended::No,
            rules: Some(self.rules.clone()),
            now: None,
            answers: Default::default(),
        }
    }

    pub fn ask(&self, who: &Who, p: Permission, on: &Node) -> Result<Outcome, Undecided> {
        decide(&Catalogue::predefined(), &self.facts(on), who, p, scope(on))
    }

    /// Whether `who` is allowed; a decision that could not be made fails the test.
    pub fn allows(&self, who: &Who, p: Permission, on: &Node) -> bool {
        matches!(self.ask(who, p, on).unwrap(), Outcome::Allow { .. })
    }
}

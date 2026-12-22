//! A store in memory, and what a gate would read of it for a decision.

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::iam::{
    Node, Origin, Principal, PrincipalKind, RoleBinding, RoleBindingMeta, RoleBindingSpec, RoleName,
};
use torngat_api::tenancy::{State, StateKey};
use torngat_iam::{
    Catalogue, Facts, NodeFacts, Outcome, Permission, Provider, Scope, Undecided, Who, decide,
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
    let (kind, id) = match who.strip_prefix("group:") {
        Some(group) => (PrincipalKind::Group, group),
        None => (PrincipalKind::User, who),
    };
    Principal {
        kind,
        provider: name("corp"),
        provider_uid: Some(uid(provider)),
        id: id.to_owned(),
    }
}

#[derive(Debug, Clone, Default)]
pub struct World {
    /// The objects there are, each with the folder it is in and its state key.
    pub nodes: Vec<(Node, Option<Name>, Option<StateKey>)>,
    pub bindings: Vec<RoleBinding>,
    /// The identity providers, each with the organization it belongs to, or the platform.
    pub providers: Vec<(Node, Provider)>,
}

impl World {
    /// Stores a binding of `role` to `to` on `on`, as the object there is now.
    pub fn grant(&mut self, id: u128, on: &Node, r: &str, to: Principal) {
        self.bindings.push(RoleBinding {
            metadata: RoleBindingMeta {
                uid: uid(id),
                node: on.clone(),
                node_uid: self.read(on).state.map(|s| s.uid),
                create_time: OffsetDateTime::UNIX_EPOCH,
                created_by: "laptop".to_owned(),
                origin: Origin::Direct,
            },
            spec: RoleBindingSpec {
                role: role(r),
                principal: to,
            },
            status: Default::default(),
        });
    }

    fn read(&self, node: &Node) -> NodeFacts {
        let object = self.nodes.iter().find(|n| n.0 == *node);
        let here = |b: &&RoleBinding| b.metadata.node == *node;
        NodeFacts {
            node: node.clone(),
            parent: object.and_then(|n| n.1.clone()),
            state: object.and_then(|n| n.2),
            bindings: self.bindings.iter().filter(here).cloned().collect(),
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
        let ours = |p: &&(Node, Provider)| p.0 == chain[0].node;
        let providers = self.providers.iter().filter(ours).map(|p| p.1).collect();
        Facts { chain, providers }
    }

    pub fn ask(&self, who: &Who, p: Permission, on: &Node) -> Result<Outcome, Undecided> {
        decide(&Catalogue::predefined(), &self.facts(on), who, p, scope(on))
    }

    /// Whether `who` is allowed; a decision that could not be made fails the test.
    pub fn allows(&self, who: &Who, p: Permission, on: &Node) -> bool {
        matches!(self.ask(who, p, on).unwrap(), Outcome::Allow { .. })
    }
}

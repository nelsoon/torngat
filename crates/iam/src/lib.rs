//! Identity and access: who makes a request ([`Principal`]), what it needs ([`Permission`], on a
//! [`Scope`]), and who decides ([`Evaluator`]). No I/O: the API's gate gives everything a decision
//! is made from.
//!
//! In this version there is one kind of principal, the administrator's key, and the gate's one
//! evaluator is [`AllowEvery`]. The roles ([`Catalogue`]) and what decides with them ([`decide`])
//! are here, and nothing calls them yet.

#![forbid(unsafe_code)]

mod class;
mod custom;
mod decide;
mod permission;
mod role;

use std::fmt;

use torngat_api::Name;
use torngat_pki::admin::AdminFingerprint;

pub use class::Class;
pub use custom::{
    Custom, CustomOwner, DamagedRole, Format, RoleDamage, StoredRole, StoredRoles, decode_roles,
};
pub use decide::{
    By, Facts, Give, NodeFacts, Outcome, Owner, Provider, StoredBinding, Undecided, User, Who,
    custom_roles_for, damaged, decide, first_lacking, may_give, may_give_role, standing,
};
pub use permission::Permission;
pub use role::{Catalogue, CatalogueError, KEY_ONLY, Role};

/// Who makes a request, once authenticated. A new kind of caller is a new variant: every `match`
/// on it then has to say what that caller may be.
#[derive(Clone, PartialEq, Eq)]
pub enum Principal {
    /// The holder of one of the administrator keys the store keeps.
    AdminKey {
        /// The key's label, for the log. Never what identifies the key: a key removed and another
        /// added under the same name are two keys.
        name: Name,
        /// The key the connection proved.
        fingerprint: AdminFingerprint,
    },
}

impl Principal {
    /// The name the log gives this caller.
    pub fn name(&self) -> &Name {
        match self {
            Self::AdminKey { name, .. } => name,
        }
    }

    /// The administrator key this caller proved.
    pub fn fingerprint(&self) -> AdminFingerprint {
        match self {
            Self::AdminKey { fingerprint, .. } => *fingerprint,
        }
    }
}

/// Shows the fingerprint alone.
impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdminKey { fingerprint, .. } => {
                f.debug_tuple("AdminKey").field(fingerprint).finish()
            }
        }
    }
}

/// What a permission is asked on, as the request's path names it. The names are the caller's text,
/// not validated: the handler answers for one that is not a name.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scope<'a> {
    /// The platform itself.
    Platform,
    /// An organization.
    Organization { org: &'a str },
    /// A folder of an organization.
    Folder { org: &'a str, folder: &'a str },
    /// A project of an organization.
    Project { org: &'a str, project: &'a str },
    /// The scope of an operation's target, which its path does not say: only its record does.
    /// An evaluator that tells scopes apart must refuse it until the gate gives that scope (#510).
    Operation { id: &'a str },
}

impl fmt::Display for Scope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform => f.write_str("platform"),
            Self::Organization { org } => write!(f, "orgs/{org}"),
            Self::Folder { org, folder } => write!(f, "orgs/{org}/folders/{folder}"),
            Self::Project { org, project } => write!(f, "orgs/{org}/projects/{project}"),
            Self::Operation { id } => write!(f, "operations/{id}"),
        }
    }
}

/// What an evaluator decided.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Decision {
    Allow,
    Deny,
}

/// A decision that could not be made: never an allow.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("the permission cannot be evaluated: {0}")]
pub struct EvaluationError(pub String);

/// Decides whether `principal` has `permission` on `scope`. Only `Ok(Decision::Allow)` lets a
/// request go on.
pub trait Evaluator: fmt::Debug + Send + Sync {
    fn decide(
        &self,
        principal: &Principal,
        permission: Permission,
        scope: Scope<'_>,
    ) -> Result<Decision, EvaluationError>;
}

/// The evaluator until roles exist: every principal may do everything, as the administrator's
/// key, the only one, always could.
#[derive(Debug, Clone, Copy, Default)]
pub struct AllowEvery;

impl Evaluator for AllowEvery {
    fn decide(
        &self,
        principal: &Principal,
        _: Permission,
        _: Scope<'_>,
    ) -> Result<Decision, EvaluationError> {
        // A match, so that a new kind of principal is not allowed everything by default.
        match principal {
            Principal::AdminKey { .. } => Ok(Decision::Allow),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PROJECT: Scope<'_> = Scope::Project {
        org: "acme",
        project: "web",
    };

    const FOLDER: Scope<'_> = Scope::Folder {
        org: "acme",
        folder: "eng",
    };

    fn admin() -> Principal {
        Principal::AdminKey {
            name: Name::new("laptop").unwrap_or_else(|e| unreachable!("{e}")),
            fingerprint: AdminFingerprint([7; 32]),
        }
    }

    /// The administrator's key has every permission on every scope.
    #[test]
    fn the_administrator_key_may_do_everything() {
        for p in Permission::ALL {
            for scope in [
                Scope::Platform,
                Scope::Organization { org: "acme" },
                FOLDER,
                PROJECT,
                Scope::Operation { id: "1" },
            ] {
                assert_eq!(AllowEvery.decide(&admin(), *p, scope), Ok(Decision::Allow));
            }
        }
    }

    /// `Debug` shows what the connection's key shows, the fingerprint, and nothing more.
    #[test]
    fn a_principal_s_debug_shows_the_fingerprint_alone() {
        let fp = AdminFingerprint([7; 32]);
        assert_eq!(format!("{:?}", admin()), format!("AdminKey({fp:?})"));
    }

    #[test]
    fn a_scope_reads_as_its_path() {
        assert_eq!(PROJECT.to_string(), "orgs/acme/projects/web");
        assert_eq!(Scope::Platform.to_string(), "platform");
        assert_eq!(Scope::Organization { org: "acme" }.to_string(), "orgs/acme");
        assert_eq!(FOLDER.to_string(), "orgs/acme/folders/eng");
        assert_eq!(Scope::Operation { id: "7" }.to_string(), "operations/7");
    }
}

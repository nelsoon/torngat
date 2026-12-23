//! Identity and access: who makes a request ([`Principal`]), what it needs ([`Permission`], on a
//! [`Scope`]), and who decides ([`Evaluator`]). No I/O: the API's gate gives everything a decision
//! is made from.
//!
//! In this version the gate knows one kind of principal, the administrator's key, and its one
//! evaluator is [`AllowEvery`]. Service accounts ([`Account`]), the roles ([`Catalogue`]) and what decides with them ([`decide`])
//! are here, and nothing calls them yet.

#![forbid(unsafe_code)]

mod class;
mod custom;
mod decide;
mod permission;
mod role;

use std::fmt;

use torngat_api::Name;
use torngat_api::iam::AccountOwner;
use torngat_pki::admin::AdminFingerprint;
use uuid::Uuid;

pub use class::Class;
pub use custom::{
    Custom, CustomOwner, DamagedRole, Format, RoleDamage, StoredRole, StoredRoles, decode_roles,
};
pub use decide::{
    By, Facts, Give, NodeFacts, Outcome, Owner, Provider, StoredBinding, Undecided, User, Who,
    custom_roles_for, damaged, decide, first_lacking, is_last_administrator, may_give,
    may_give_role, standing,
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
    /// A program that proved a key of a service account.
    ServiceAccount {
        account: Account,
        /// The name of the key, for the log.
        key: Name,
    },
}

/// A service account: its owner and its uid. Its name never identifies it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Account {
    pub owner: AccountOwner,
    /// The uid of the organization or the project that owns it; `None` for the platform alone. An
    /// account of another owner that has none here is allowed nothing.
    pub owner_uid: Option<Uuid>,
    pub name: Name,
    pub uid: Uuid,
}

impl Principal {
    /// What the log calls this caller.
    pub fn name(&self) -> Label<'_> {
        Label(self)
    }

    /// Who made something, as its record keeps it: the label, and an account's uid.
    pub fn author(&self) -> String {
        match self {
            Self::AdminKey { .. } => self.name().to_string(),
            Self::ServiceAccount { account, .. } => format!("{} ({})", self.name(), account.uid),
        }
    }

    /// The administrator key this caller proved, its name and itself. `None` for anyone else: a
    /// service account's key is no administrator's.
    pub fn admin_key(&self) -> Option<(&Name, AdminFingerprint)> {
        match self {
            Self::AdminKey { name, fingerprint } => Some((name, *fingerprint)),
            Self::ServiceAccount { .. } => None,
        }
    }
}

/// A caller's name for people: an administrator key's name, or `serviceAccount:` and the account's
/// full name, its owner in it. No key's name has a `:`, so none passes for an account.
#[derive(Debug)]
pub struct Label<'a>(&'a Principal);

impl fmt::Display for Label<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Principal::AdminKey { name, .. } => name.fmt(f),
            Principal::ServiceAccount { account, .. } => {
                let full_name = account.owner.full_name(&account.name);
                write!(f, "serviceAccount:{full_name}")
            }
        }
    }
}

/// Only an administrator key is called by a name alone.
impl PartialEq<&Name> for Label<'_> {
    fn eq(&self, name: &&Name) -> bool {
        self.0.admin_key().is_some_and(|(own, _)| own == *name)
    }
}

/// Shows the fingerprint alone, or the account and the name of its key.
impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdminKey { fingerprint, .. } => {
                f.debug_tuple("AdminKey").field(fingerprint).finish()
            }
            Self::ServiceAccount { account, key } => f
                .debug_struct("ServiceAccount")
                .field("account", account)
                .field("key", key)
                .finish(),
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
            Principal::ServiceAccount { .. } => Ok(Decision::Deny),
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

    fn account(owner: AccountOwner, uid: u128) -> Principal {
        let name = |s| Name::new(s).unwrap_or_else(|e| unreachable!("{e}"));
        Principal::ServiceAccount {
            account: Account {
                owner,
                owner_uid: None,
                name: name("app"),
                uid: Uuid::from_u128(uid),
            },
            key: name("laptop"),
        }
    }

    /// Until the gate decides by roles, an account may do nothing.
    #[test]
    fn a_service_account_is_not_allowed_everything() {
        let app = account(AccountOwner::Platform {}, 1);
        for p in Permission::ALL {
            for scope in [Scope::Platform, PROJECT] {
                assert_eq!(AllowEvery.decide(&app, *p, scope), Ok(Decision::Deny));
            }
        }
    }

    /// S-R23: accounts of one name, and an administrator key named as they are, have a label each,
    /// and no account passes for an administrator's key.
    #[test]
    fn three_accounts_of_one_name_are_never_confused() {
        let name = |s| Name::new(s).unwrap_or_else(|e| unreachable!("{e}"));
        let org = name("acme");
        let project = name("dev");
        let owners = [
            AccountOwner::Platform {},
            AccountOwner::Organization { org: org.clone() },
            AccountOwner::Project { org, project },
        ];
        let known = [
            "serviceAccount:platform/serviceAccounts/app",
            "serviceAccount:orgs/acme/serviceAccounts/app",
            "serviceAccount:orgs/acme/projects/dev/serviceAccounts/app",
        ];
        for (owner, known) in owners.into_iter().zip(known) {
            let (first, again) = (account(owner.clone(), 1), account(owner, 2));
            assert_eq!(first.name().to_string(), known);
            // One made again under the name has the same label, and is told apart by its uid.
            let author = format!("{known} (00000000-0000-0000-0000-000000000001)");
            assert_eq!(first.author(), author);
            assert_ne!(first.author(), again.author());
            assert_ne!(first, again);
            assert_eq!(first.admin_key(), None);
            assert_ne!(first.name(), &name("app"));
            assert_ne!(first.name(), &name("laptop"));
        }
        let key = admin();
        assert_eq!(key.name(), &name("laptop"));
        assert_ne!(key.name(), &name("app"));
        assert_eq!(
            (key.name().to_string(), key.author()),
            ("laptop".into(), "laptop".into())
        );
        let proved = AdminFingerprint([7; 32]);
        assert_eq!(key.admin_key(), Some((&name("laptop"), proved)));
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

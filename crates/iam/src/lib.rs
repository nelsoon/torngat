//! Identity and access: who makes a request ([`Principal`]), what it needs ([`Permission`], on a
//! [`Scope`]), and who decides ([`Evaluator`]). No I/O: the API's gate gives everything a decision
//! is made from.
//!
//! The gate's evaluator is [`Roles`]: the roles there are ([`Catalogue`]) and what decides with them
//! ([`decide`]). A key of a service account ([`Account`]), a session ([`StoredSession`]) and a
//! person's token ([`Person`]) are checked only where the program gives the gate the keys to check a
//! token with: the customers' program does, on its listener on the network.

#![forbid(unsafe_code)]

mod access;
mod account;
mod agreement;
mod allowed;
mod bound;
mod class;
mod condition;
mod custom;
mod decide;
mod deny;
mod grant;
mod local;
mod permission;
mod person;
mod reach;
mod record;
mod role;
mod session;
mod super_admin;
mod suspension;
mod tag;
mod tree;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use torngat_api::Name;
use torngat_api::iam::{AccountOwner, Node, NotApplied, Principal as Grantee, RoleName, RoleOwner};
use torngat_pki::admin::AdminFingerprint;
use uuid::Uuid;

pub use access::{
    AccessDamage, AccessRequestRecord, EligibilityRecord, MAX_ACCESS_AUTHOR_LEN,
    MAX_ACCESS_REQUEST_RECORD_LEN, MAX_ELIGIBILITY_RECORD_LEN, actor,
};
pub use account::{
    AccountKey, AccountKeyCount, AccountKeyRecord, AccountRecord, KeyOwner, StoredTrust,
};
pub use agreement::{AgreementDamage, MAX_AGREEMENT_RECORD_LEN, StoredAgreement};
pub use allowed::{MAX_ALLOWED_RECORD_LEN, StoredAllowed};
pub use bound::BoundBrowser;
pub use class::Class;
pub use condition::{
    Answer, Condition, ConditionBound, Formula, FormulaEnv, FormulaOf,
    MAX_CONDITION_BYTES_PER_NODE, MAX_CONDITION_LEN, MAX_CONDITIONS_PER_NODE, MAX_FORMULA_LEN,
    MAX_FORMULAS_ASKED, NamedTag, NamedValue, room_for,
};
pub use custom::{
    Custom, CustomOwner, DamagedRole, Format, RoleDamage, StoredRole, StoredRoles, decode_roles,
};
pub use decide::{
    Access, BindingEffect, By, Explained, ExplainedBinding, ExplainedRule, Facts, Give,
    MAX_EXPLAINED_BINDINGS, NodeFacts, Outcome, Outside, Owner, Provider, Said, Suspended,
    Undecided, Unexplained, User, WITHHELD_FROM_ACCOUNTS, Who, belongs, custom_roles_for, damaged,
    decide, decide_for_giving, explain, first_lacking, formulas_asked, gives_admin,
    has_administrator, is_guest, is_last_administrator, may_give, may_give_role, may_give_this,
    standing, unusable_rules,
};
pub use deny::{
    DenyRule, DenyRuleDamage, DenyRuleRecord, MAX_DENY_RULE_RECORD_LEN, StoredDenyRule,
};
pub use grant::{BindingRecord, StoredBinding};
pub use local::{
    LOCAL_PROVIDER, local_account_path, local_code_path, local_group_name_path, local_group_path,
    local_uid, local_user_name_path, local_user_path,
};
pub use permission::Permission;
pub use person::{BadSubject, Person, PersonOwner, Subject};
pub use reach::Reach;
pub use record::Misread;
pub use role::{Catalogue, CatalogueError, KEY_ONLY, Role};
pub use session::{
    Impersonation, MAX_SESSION_LIFE, MAX_SESSION_RECORD_LEN, NewSessionError, NotRenewed,
    PLATFORM_SESSION_COUNT_PATH, SERVICE_SESSION_LIFE, SUPER_ADMIN_SESSION_LIFE, SessionCount,
    SessionDamage, SignIn, StoredSession, platform_session_path, session_count_path, session_path,
    switch_count_path, switch_path,
};
pub use super_admin::{
    SUPER_ADMIN_PROVIDER, super_admin_code_path, super_admin_path, super_admin_session_path,
    super_admin_use_path,
};
pub use suspension::UnderSuspension;
pub use tag::{
    MAX_NODE_TAGS_RECORD_LEN, MAX_TAG_KEY_RECORD_LEN, StoredTagKey, StoredTagValue, TagDamage,
    Tags, decode_node_tags, decode_tags, encode_tags,
};
pub use tree::{BadTree, FolderTree, MAX_FOLDER_TREE_LEN, folder_tree_path};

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
    /// The holder of an administrator key on the customers' API: the platform's support, who has in an
    /// organization what a support access that it approved gives, and nothing by the key.
    Support {
        name: Name,
        fingerprint: AdminFingerprint,
    },
    /// A program that proved a key of a service account.
    ServiceAccount {
        account: Account,
        /// The name of the key, for the log.
        key: Name,
    },
    /// A person who signed in.
    User(Person),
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
    /// The service of another organization that acts as this account. It has the account's roles; to a deny
    /// rule, a suspension and a record of who made something it is not the organization's own program.
    pub acting_for: Option<ActingFor>,
}

/// A service account of another organization, which acts as one here ([`Account::acting_for`]). Its uids
/// identify it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActingFor {
    pub organization: Name,
    pub organization_uid: Uuid,
    pub account: Name,
    pub account_uid: Uuid,
}

impl ActingFor {
    fn full_name(&self) -> String {
        let org = self.organization.clone();
        AccountOwner::Organization { org }.full_name(&self.account)
    }
}

impl Principal {
    /// What the log calls this caller.
    pub fn name(&self) -> Label<'_> {
        Label(self)
    }

    /// Who made something, as its record keeps it: the label, and the uid of an account or of a
    /// person's provider. A person's label has their identifier in it, which can be an e-mail
    /// address: it is then in every such record. Of an account as which a service of another organization
    /// acts, that one too, with its uid.
    pub fn author(&self) -> String {
        match self {
            Self::AdminKey { .. } | Self::Support { .. } => self.name().to_string(),
            Self::ServiceAccount { account, .. } => {
                let its = account.owner.full_name(&account.name);
                let own = format!("serviceAccount:{its} ({})", account.uid);
                match &account.acting_for {
                    None => own,
                    Some(by) => format!("{own} for {} ({})", by.full_name(), by.account_uid),
                }
            }
            Self::User(person) => format!("{person} ({})", person.provider_uid),
        }
    }

    /// The administrator key this caller proved, its name and itself. `None` for anyone else: a
    /// service account's key is no administrator's, and a person proved none; and for support, whom the
    /// key gives nothing.
    pub fn admin_key(&self) -> Option<(&Name, AdminFingerprint)> {
        match self {
            Self::AdminKey { name, fingerprint } => Some((name, *fingerprint)),
            Self::Support { .. } | Self::ServiceAccount { .. } | Self::User(_) => None,
        }
    }

    /// Whether it is the super admin of an organization. Which one's is not said: a request that
    /// was let in is on its own, as it has nothing elsewhere.
    pub fn is_super_admin(&self) -> bool {
        matches!(self, Self::User(person) if person.super_admin)
    }
}

/// A caller's name for people: an administrator key's name, with `support ` before it where the caller is
/// support, or `serviceAccount:` and the account's full name, its owner in it, with ` for ` and that of the
/// service of another organization that acts as it, or what a [`Person`] is shown as. No key's name has a `:` or a space, so none passes for another.
#[derive(Debug)]
pub struct Label<'a>(&'a Principal);

impl fmt::Display for Label<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Principal::AdminKey { name, .. } => name.fmt(f),
            Principal::Support { name, .. } => write!(f, "support {name}"),
            Principal::ServiceAccount { account, .. } => {
                let full_name = account.owner.full_name(&account.name);
                write!(f, "serviceAccount:{full_name}")?;
                match &account.acting_for {
                    None => Ok(()),
                    Some(by) => write!(f, " for {}", by.full_name()),
                }
            }
            Principal::User(person) => person.fmt(f),
        }
    }
}

/// Only an administrator key is called by a name alone.
impl PartialEq<&Name> for Label<'_> {
    fn eq(&self, name: &&Name) -> bool {
        self.0.admin_key().is_some_and(|(own, _)| own == *name)
    }
}

/// Shows the fingerprint alone, the account and the name of its key, or the person's label.
impl fmt::Debug for Principal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::AdminKey { fingerprint, .. } => {
                f.debug_tuple("AdminKey").field(fingerprint).finish()
            }
            Self::Support { fingerprint, .. } => {
                f.debug_tuple("Support").field(fingerprint).finish()
            }
            Self::ServiceAccount { account, key } => f
                .debug_struct("ServiceAccount")
                .field("account", account)
                .field("key", key)
                .finish(),
            Self::User(person) => f.debug_tuple("User").field(person).finish(),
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
}

impl<'a> From<&'a Node> for Scope<'a> {
    fn from(node: &'a Node) -> Self {
        match node {
            Node::Platform {} => Self::Platform,
            Node::Organization { org } => Self::Organization { org: org.as_str() },
            Node::Folder { org, folder } => Self::Folder {
                org: org.as_str(),
                folder: folder.as_str(),
            },
            Node::Project { org, project } => Self::Project {
                org: org.as_str(),
                project: project.as_str(),
            },
        }
    }
}

impl fmt::Display for Scope<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform => f.write_str("platform"),
            Self::Organization { org } => write!(f, "orgs/{org}"),
            Self::Folder { org, folder } => write!(f, "orgs/{org}/folders/{folder}"),
            Self::Project { org, project } => write!(f, "orgs/{org}/projects/{project}"),
        }
    }
}

/// What a request gives of what its caller holds themselves.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Gives {
    /// A role, and its owner, to someone.
    Role(RoleName, Option<RoleOwner>, Reach),
    /// Permissions, to a role that is made or changed.
    Permissions(BTreeSet<Permission>, Reach),
    /// What is moved, to those who have a role where it goes.
    Place,
}

/// Decides whether a caller has a permission. Only `Ok(Outcome::Allow { .. })` lets a request go on.
/// The gate's is [`Roles`]; a trait for the gate's own tests.
pub trait Evaluator: fmt::Debug + Send + Sync {
    /// Who `principal` is to a decision, which says what is read for it.
    fn who(&self, principal: &Principal) -> Who {
        principal.into()
    }

    /// This evaluator with the custom roles read for one decision, which is then made with it.
    /// `None`: it decides without any.
    fn with_stored(&self, _: StoredRoles) -> Result<Option<Arc<dyn Evaluator>>, CatalogueError> {
        Ok(None)
    }

    /// Whether `who` has `permission` on `scope`, from what was read for it.
    fn decide(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: Scope<'_>,
    ) -> Result<Outcome, Undecided>;

    /// Whether `who`, who has `permission` on `scope`, may give there what `gives` says
    /// ([`may_give_this`]). By an evaluator that does not say, nobody gives anything.
    fn may_give(
        &self,
        _facts: &Facts,
        _who: &Who,
        _permission: Permission,
        _gives: &Gives,
        _scope: Scope<'_>,
    ) -> Result<Give, Undecided> {
        Ok(Give::NotHeld(None))
    }

    /// Whether `who` has `permission` on `scope` to give it to others ([`decide_for_giving`]). By an
    /// evaluator that does not say, nobody has any.
    fn decide_for_giving(
        &self,
        _facts: &Facts,
        _who: &Who,
        _permission: Permission,
        _scope: Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        Ok(Outcome::Deny {
            held_by: Vec::new(),
            rules: Vec::new(),
            missing_tags: BTreeSet::new(),
        })
    }

    /// The formulas whose answers the questions above need ([`formulas_asked`]). An evaluator that does
    /// not say is given none.
    fn formulas_asked<'a>(
        &self,
        _facts: &'a Facts,
        _who: &Who,
        _permission: Permission,
        _gives: Option<&Gives>,
        _scope: Scope<'_>,
    ) -> Result<BTreeMap<&'a Formula, FormulaOf>, Undecided> {
        Ok(BTreeMap::new())
    }

    /// What `outcome` was made from ([`explain`]). An evaluator that does not say accounts for nothing.
    fn explain<'a>(
        &self,
        _facts: &'a Facts,
        _who: &Who,
        _asked: &Grantee,
        _permission: Permission,
        _scope: Scope<'_>,
        _outcome: &Result<Outcome, Undecided>,
    ) -> Result<Explained<'a>, Unexplained> {
        Err(Unexplained::Unaccounted)
    }

    /// The custom roles to name to `who` in a refusal of `permission` ([`custom_roles_for`]).
    fn custom_roles(&self, _: &Facts, _: &Who, _: Permission, _: Scope<'_>) -> Vec<RoleName> {
        Vec::new()
    }

    /// The role bindings a decision from `facts` passes over ([`damaged`]).
    fn damaged<'a>(&self, _: &'a Facts) -> Vec<(&'a Node, &'a str, NotApplied)> {
        Vec::new()
    }
}

/// Decides by the roles of a catalogue ([`decide`]).
#[derive(Debug, Clone)]
pub struct Roles(pub Catalogue);

impl Default for Roles {
    /// The roles every platform has.
    fn default() -> Self {
        Self(Catalogue::predefined())
    }
}

impl Roles {
    /// These roles and the custom ones that are stored for one owner.
    pub fn with(&self, stored: StoredRoles) -> Result<Self, CatalogueError> {
        self.0.clone().with_stored(stored).map(Self)
    }
}

impl Evaluator for Roles {
    fn with_stored(
        &self,
        stored: StoredRoles,
    ) -> Result<Option<Arc<dyn Evaluator>>, CatalogueError> {
        Ok(Some(Arc::new(self.with(stored)?)))
    }

    fn decide(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        decide(&self.0, facts, who, permission, scope)
    }

    fn may_give(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        gives: &Gives,
        scope: Scope<'_>,
    ) -> Result<Give, Undecided> {
        may_give_this(&self.0, facts, who, permission, gives, scope)
    }

    fn decide_for_giving(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        decide_for_giving(&self.0, facts, who, permission, scope)
    }

    fn formulas_asked<'a>(
        &self,
        facts: &'a Facts,
        who: &Who,
        permission: Permission,
        gives: Option<&Gives>,
        scope: Scope<'_>,
    ) -> Result<BTreeMap<&'a Formula, FormulaOf>, Undecided> {
        formulas_asked(&self.0, facts, who, permission, gives, scope)
    }

    fn explain<'a>(
        &self,
        facts: &'a Facts,
        who: &Who,
        asked: &Grantee,
        permission: Permission,
        scope: Scope<'_>,
        outcome: &Result<Outcome, Undecided>,
    ) -> Result<Explained<'a>, Unexplained> {
        explain(&self.0, facts, who, asked, permission, scope, outcome)
    }

    fn custom_roles(
        &self,
        facts: &Facts,
        who: &Who,
        permission: Permission,
        scope: Scope<'_>,
    ) -> Vec<RoleName> {
        custom_roles_for(&self.0, facts, who, permission, scope)
    }

    fn damaged<'a>(&self, facts: &'a Facts) -> Vec<(&'a Node, &'a str, NotApplied)> {
        damaged(&self.0, facts).collect()
    }
}

#[cfg(test)]
mod tests {
    use torngat_api::identity::Groups;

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

    /// The administrator's key has every permission on every scope, whatever was read.
    #[test]
    fn the_administrator_key_may_do_everything() {
        let (roles, facts) = (Roles::default(), Facts::default());
        let who = roles.who(&admin());
        let by = By::AdminKey;
        for p in Permission::ALL {
            for scope in [
                Scope::Platform,
                Scope::Organization { org: "acme" },
                FOLDER,
                PROJECT,
            ] {
                let decided = roles.decide(&facts, &who, *p, scope);
                assert_eq!(decided, Ok(Outcome::Allow { by: by.clone() }));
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
                acting_for: None,
            },
            key: name("laptop"),
        }
    }

    /// An account has nothing by default: nothing is decided for it where nothing was read, and it
    /// is refused where no grant was found.
    #[test]
    fn a_service_account_is_not_allowed_everything() {
        let (roles, facts) = (Roles::default(), Facts::default());
        let platform = NodeFacts {
            node: Node::Platform {},
            parent: None,
            state: None,
            bindings: Vec::new(),
            tags: None,
        };
        let no_grant = Facts {
            chain: vec![platform],
            ..Facts::default()
        };
        let who = roles.who(&account(AccountOwner::Platform {}, 1));
        for p in Permission::ALL {
            for scope in [Scope::Platform, PROJECT] {
                let decided = roles.decide(&facts, &who, *p, scope);
                assert_eq!(decided, Err(Undecided::BrokenChain));
            }
            let decided = roles.decide(&no_grant, &who, *p, Scope::Platform);
            assert!(matches!(decided, Ok(Outcome::Deny { .. })), "{decided:?}");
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

    /// What a service of another organization does as an account is never told as the account's own doing:
    /// the label has both names, and the author both uids too.
    #[test]
    fn a_service_that_acts_as_an_account_is_named_beside_it() {
        let name = |s| Name::new(s).unwrap_or_else(|e| unreachable!("{e}"));
        let org = name("acme");
        let own = account(AccountOwner::Organization { org }, 1);
        let by = |uid| {
            let mut by = own.clone();
            if let Principal::ServiceAccount { account, .. } = &mut by {
                account.acting_for = Some(ActingFor {
                    organization: name("partner"),
                    organization_uid: Uuid::from_u128(2),
                    account: name("prog"),
                    account_uid: Uuid::from_u128(uid),
                });
            }
            by
        };
        assert_eq!(
            by(7).name().to_string(),
            "serviceAccount:orgs/acme/serviceAccounts/app for orgs/partner/serviceAccounts/prog"
        );
        assert_eq!(
            by(7).author(),
            "serviceAccount:orgs/acme/serviceAccounts/app (00000000-0000-0000-0000-000000000001) \
             for orgs/partner/serviceAccounts/prog (00000000-0000-0000-0000-000000000007)"
        );
        assert_ne!(by(7).author(), by(8).author());
        assert_ne!(by(7).author(), own.author());
    }

    /// `subject` of the provider number `provider` of `acme`, in the group `secret-group`.
    fn person(provider: u128, subject: &str) -> Principal {
        let name = Name::new("acme").unwrap_or_else(|e| unreachable!("{e}"));
        let uid = Uuid::from_u128(1);
        person_of(PersonOwner::Organization { name, uid }, provider, subject)
    }

    fn person_of(owner: PersonOwner, provider: u128, subject: &str) -> Principal {
        let name = |s| Name::new(s).unwrap_or_else(|e| unreachable!("{e}"));
        Principal::User(Person {
            owner,
            provider: name("corp"),
            provider_uid: Uuid::from_u128(provider),
            subject: Subject::new(subject).unwrap_or_else(|e| unreachable!("{e}")),
            groups: Groups::Stated(vec!["secret-group".into()]),
            groups_are_names: false,
            until: time::OffsetDateTime::UNIX_EPOCH,
            super_admin: false,
        })
    }

    /// Whatever their identifier, a person proves no administrator's key.
    #[test]
    fn a_user_proves_no_administrator_key() {
        for subject in ["laptop", &AdminFingerprint([7; 32]).to_string()] {
            assert_eq!(person(7, subject).admin_key(), None);
        }
    }

    /// A person's label is never a key's name or an account's, and what their provider wrote in
    /// the identifier ends inside its quotes. A record adds the provider's uid.
    #[test]
    fn a_user_s_label_is_never_a_key_s_name() {
        let laptop = Name::new("laptop").unwrap_or_else(|e| unreachable!("{e}"));
        assert_ne!(person(7, "laptop").name(), &laptop);
        let uid = Uuid::from_u128(7);
        for (subject, shown) in [
            ("laptop", r#""laptop""#),
            ("ann@example.com", r#""ann@example.com""#),
            (r#"x" (0), laptop (1): 9"#, r#""x\" (0), laptop (1): 9""#),
            (r"x\", r#""x\\""#),
            // Written as it is, whatever a toolchain's `Debug` makes of it.
            ("\u{301}é\u{e000}'", "\"\u{301}é\u{e000}'\""),
            (
                "serviceAccount:platform/serviceAccounts/app",
                r#""serviceAccount:platform/serviceAccounts/app""#,
            ),
        ] {
            let who = person(7, subject);
            let label = format!("user:orgs/acme/corp/{shown}");
            assert_eq!(who.name().to_string(), label);
            assert_eq!(who.author(), format!("{label} ({uid})"));
            assert_ne!(who.author(), person(8, subject).author());
        }
    }

    /// A person of the platform is told from one of an organization by the label too, whatever the
    /// provider and the organization are called.
    #[test]
    fn a_platform_person_s_label_names_the_platform() {
        let operator = person_of(PersonOwner::Platform, 7, "ann");
        let label = r#"user:platform/corp/"ann""#;
        assert_eq!(operator.name().to_string(), label);
        assert_eq!(format!("{operator:?}"), format!("User({label})"));
        let author = format!("{label} (00000000-0000-0000-0000-000000000007)");
        assert_eq!(operator.author(), author);
        assert_eq!(operator.admin_key(), None);
        let platform = Name::new("platform").unwrap_or_else(|e| unreachable!("{e}"));
        let of_that_name = PersonOwner::Organization {
            name: platform,
            uid: Uuid::from_u128(1),
        };
        let customer = person_of(of_that_name, 7, "ann");
        assert_eq!(
            customer.name().to_string(),
            r#"user:orgs/platform/corp/"ann""#
        );
        assert_ne!(customer, operator);
    }

    #[test]
    fn the_debug_of_a_user_shows_no_group() {
        let who = person(7, "ann");
        let shown = r#"User(user:orgs/acme/corp/"ann")"#;
        assert_eq!(format!("{who:?}"), shown);
        assert_eq!(format!("{:?}", who.name()), format!("Label({shown})"));
        assert!(!format!("{who:#?}").contains("secret-group"));
    }

    /// The identifier is text from outside: bounded, and with nothing hidden in it.
    #[test]
    fn a_user_s_identifier_is_bounded_and_hides_nothing() {
        for good in ["a", "ann@example.com", "a b", &"a".repeat(255)] {
            assert_eq!(Subject::new(good).map(|s| s.as_str() == good), Ok(true));
        }
        let long = "a".repeat(256);
        for bad in ["", &long, "a\nb", "a\u{1b}[2J", "a\u{202e}b", "a\u{200b}"] {
            assert_eq!(Subject::new(bad), Err(BadSubject), "{bad:?}");
        }
    }

    #[test]
    fn a_scope_reads_as_its_path() {
        assert_eq!(PROJECT.to_string(), "orgs/acme/projects/web");
        assert_eq!(Scope::Platform.to_string(), "platform");
        assert_eq!(Scope::Organization { org: "acme" }.to_string(), "orgs/acme");
        assert_eq!(FOLDER.to_string(), "orgs/acme/folders/eng");
    }
}

//! Custom roles, those an organization or the platform's operators make: whose they are, how one
//! is stored, and what becomes of one that cannot be read or holds a permission not known here.
//!
//! A role only ever gives. So one that cannot be read, and a permission that is not known, give
//! nothing and are passed over alone: nobody gets more without them, and every other role goes on.
//! What denies or narrows is never a field of a role.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::iam::{
    MAX_ROLE_RECORD_LEN, RoleError, RoleName, RoleOwner, validate_role_permissions,
    validate_role_texts,
};
use uuid::Uuid;

use crate::{CatalogueError, Class, Permission, Role, Scope};

/// What each permission that was split gives beside itself: a permission's meaning never narrows,
/// so a role stored before the split goes on giving what it gave, and a deny rule denying what it
/// denied. In the order of the splits. Whoever splits off a part that is a `get` or a `list` decides
/// whether the set `changes` of a deny rule is to deny that read: with the part here, it does.
pub(crate) type Implies = &'static [(Permission, &'static [Permission])];
pub(crate) const IMPLIES: Implies = &[];

/// The names of permissions there were. None is ever used again: a role stored with one loses that
/// permission and nothing else. (A stored deny rule with one cannot be read: `deny.rs`.)
pub(crate) const RETIRED: &[&str] = &[
    // `iam.identityProviders.*` since (#557).
    "iam.providers.list",
    "iam.providers.create",
    "iam.providers.get",
    "iam.providers.update",
    "iam.providers.delete",
    // Renamed to standard terms: a stored role that names one loses that permission.
    "tenancy.freezes.list",
    "platform.freezes.list",
    "platform.freezes.create",
    "platform.freezes.get",
    "platform.freezes.update",
    "platform.freezes.lift",
    "iam.outsideOrganizations.list",
    "iam.outsideOrganizations.get",
    "iam.outsideOrganizations.set",
    "iam.outsideOrganizations.delete",
    "iam.serviceAccounts.allowOutside",
    "platform.members.forget",
    "platform.nodes.withdrawForce",
    "platform.newNodesSettings.get",
    "platform.newNodesSettings.update",
    "iam.emergency.get",
    "iam.emergency.removePasskey",
    "platform.organizations.getEmergencyAccount",
    "platform.organizations.recoverEmergencyAccount",
];

/// Adds what `permissions` imply.
pub(crate) fn imply(permissions: &mut BTreeSet<Permission>, implies: Implies) {
    for (split, parts) in implies {
        if permissions.contains(split) {
            permissions.extend(*parts);
        }
    }
}

/// Who a custom role belongs to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustomOwner {
    Platform,
    /// The organization of this name: no other ever gets the name.
    Organization(Name),
}

impl CustomOwner {
    /// How a role binding names it.
    pub fn kind(&self) -> RoleOwner {
        match self {
            Self::Platform => RoleOwner::Platform,
            Self::Organization(_) => RoleOwner::Organization,
        }
    }

    /// Whether `scope` is this owner, or in it.
    pub(crate) fn has(&self, scope: Scope<'_>) -> bool {
        match (self, scope) {
            (Self::Platform, Scope::Platform) => true,
            (
                Self::Organization(name),
                Scope::Organization { org }
                | Scope::Folder { org, .. }
                | Scope::Project { org, .. },
            ) => name.as_str() == org,
            _ => false,
        }
    }
}

/// What a custom role has and a predefined one has not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Custom {
    pub owner: CustomOwner,
    /// A role made again under its name has another uid.
    pub uid: Uuid,
    /// The permissions it was stored with that are set aside: those this version does not know,
    /// unless they were retired, and those that only predefined roles hold, which a release can
    /// come to say of one that was open. They give nothing here.
    pub inactive: BTreeSet<String>,
}

/// The version of a stored record's format ([`StoredRole`], [`crate::BindingRecord`],
/// [`crate::StoredTagKey`], [`crate::encode_tags`], [`crate::StoredSession`],
/// [`crate::SessionCount`]): `1`, and no other is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "u32", into = "u32")]
pub struct Format;

impl From<Format> for u32 {
    fn from(_: Format) -> Self {
        1
    }
}

impl TryFrom<u32> for Format {
    type Error = &'static str;

    fn try_from(v: u32) -> Result<Self, Self::Error> {
        if v == 1 {
            Ok(Self)
        } else {
            Err("another version")
        }
    }
}

/// A custom role as stored, at-rest format version 1: JSON with these fields and no other. Its key
/// says whose it is.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredRole {
    pub v: Format,
    pub uid: Uuid,
    /// The name in its key.
    pub name: RoleName,
    pub title: String,
    pub description: String,
    /// The names of its permissions, as text: one that this version does not know stays. One that
    /// is there twice is read once.
    pub permissions: BTreeSet<String>,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub update_time: OffsetDateTime,
    pub updated_by: String,
}

/// Why a stored role cannot be used. For the log: it repeats nothing of what is stored but the
/// role's name and a permission's.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RoleDamage {
    #[error("it is longer than {MAX_ROLE_RECORD_LEN} bytes")]
    TooLong,
    #[error("it is of another version, or does not decode")]
    Unreadable,
    #[error("it has no uid")]
    NoUid,
    #[error("it states another name than its key's")]
    AnotherName,
    #[error(transparent)]
    OutOfBounds(#[from] RoleError),
    /// It holds a permission of the key's alone or of the other side, or is named as a role of the
    /// platform.
    #[error(transparent)]
    Refused(#[from] CatalogueError),
}

impl StoredRole {
    /// The role stored under `name`.
    pub fn decode(name: &str, value: &[u8]) -> Result<Self, RoleDamage> {
        if value.len() > MAX_ROLE_RECORD_LEN {
            return Err(RoleDamage::TooLong);
        }
        // serde would read an array too, as the fields in their order.
        if !value.starts_with(b"{") {
            return Err(RoleDamage::Unreadable);
        }
        let role: Self = serde_json::from_slice(value).map_err(|_| RoleDamage::Unreadable)?;
        if role.uid.is_nil() {
            return Err(RoleDamage::NoUid);
        }
        if role.name.as_str() != name {
            return Err(RoleDamage::AnotherName);
        }
        validate_role_permissions(role.permissions.iter())?;
        Ok(role)
    }

    /// As stored; `None` when that would be longer than a role is read.
    pub fn encode(&self) -> Result<Option<Vec<u8>>, serde_json::Error> {
        let value = serde_json::to_vec(self)?;
        Ok((value.len() <= MAX_ROLE_RECORD_LEN).then_some(value))
    }

    /// As a decision and an answer read it. A title or a description that no request could have is
    /// left blank, and takes nothing from the role's holders: a release can come to refuse a
    /// character that was accepted.
    fn role(mut self, owner: CustomOwner, retired: &[&str]) -> Role {
        let (mut permissions, mut inactive) = (BTreeSet::new(), BTreeSet::new());
        let on_platform = owner == CustomOwner::Platform;
        if validate_role_texts(&self.title, "").is_err() {
            self.title.clear();
        }
        if validate_role_texts("", &self.description).is_err() {
            self.description.clear();
        }
        for name in self.permissions {
            match Permission::from_name(&name) {
                // One of the other side was never open to this owner: the role is refused for it.
                Some(p) if p.class() == Class::PredefinedOnly && p.is_platform() == on_platform => {
                    inactive.insert(name);
                }
                Some(p) => {
                    permissions.insert(p);
                }
                None if retired.contains(&name.as_str()) => {}
                None => {
                    inactive.insert(name);
                }
            }
        }
        Role {
            name: self.name,
            title: self.title,
            description: self.description,
            permissions,
            custom: Some(Custom {
                owner,
                uid: self.uid,
                inactive,
            }),
        }
    }
}

/// A stored role that is passed over.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DamagedRole {
    pub owner: CustomOwner,
    /// The name in its key.
    pub name: String,
    pub why: RoleDamage,
}

/// The custom roles of one owner, as read.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct StoredRoles {
    pub roles: Vec<Role>,
    /// Those that cannot be used: they stop no other. The server's log must tell of them.
    pub damaged: Vec<DamagedRole>,
}

/// The roles of `owner` from its rows, each the name in the key and the value.
pub fn decode_roles<'a>(
    owner: &CustomOwner,
    rows: impl IntoIterator<Item = (&'a str, &'a [u8])>,
) -> StoredRoles {
    decode_with(owner, rows, RETIRED)
}

fn decode_with<'a>(
    owner: &CustomOwner,
    rows: impl IntoIterator<Item = (&'a str, &'a [u8])>,
    retired: &[&str],
) -> StoredRoles {
    let mut read = StoredRoles::default();
    for (name, value) in rows {
        let role = StoredRole::decode(name, value).and_then(|stored| {
            let role = stored.role(owner.clone(), retired);
            role.check()?;
            Ok(role)
        });
        match role {
            Ok(role) => read.roles.push(role),
            Err(why) => read.damaged.push(DamagedRole {
                owner: owner.clone(),
                name: name.to_owned(),
                why,
            }),
        }
    }
    read
}

/// What tables of splits and of retired names do, with some of a test: the real table of splits is
/// empty.
#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use torngat_api::iam::NodeKind;
    use torngat_api::tenancy::{State, StateKey};

    use super::*;
    use crate::decide::{Counts, lacking_by};
    use crate::{
        BindingRecord, Catalogue, Class, Facts, Give, NodeFacts, Outcome, Owner, Provider,
        StoredBinding, User, Who, decide, may_give_role,
    };

    const SPLIT: Permission = Permission::ComputeInstancesUpdate;
    const PART: Permission = Permission::ComputeInstancesOpenConsole;
    const TEST_IMPLIES: Implies = &[(SPLIT, &[PART])];

    const ACME: Scope<'_> = Scope::Organization { org: "acme" };

    fn owner() -> CustomOwner {
        CustomOwner::Organization(Name::new("acme").unwrap())
    }

    fn value(permissions: &str) -> String {
        format!(
            r#"{{"v":1,"uid":"{}","name":"ops","title":"","description":"","permissions":{permissions},"create_time":"2026-12-22T10:00:00Z","created_by":"laptop","update_time":"2026-12-22T10:00:00Z","updated_by":"laptop"}}"#,
            Uuid::from_u128(7)
        )
    }

    /// Ann of `acme`, who holds the custom role `ops` on it, and what is read for her.
    fn ann() -> (Who, Facts) {
        let (acme, corp) = (Uuid::from_u128(1), Uuid::from_u128(2));
        let id = Uuid::from_u128(3);
        let grant = format!(
            r#"{{"v":1,"uid":"{id}","node":{{"kind":"organization","org":"acme"}},"node_uid":"{acme}","create_time":"2026-12-22T10:00:00Z","created_by":"laptop","origin":"direct","role":"ops","role_owner":"organization","role_uid":"{}","principal":{{"kind":"user","provider":"corp","provider_uid":"{corp}","id":"ann"}}}}"#,
            Uuid::from_u128(7)
        );
        let grant: BindingRecord = serde_json::from_str(&grant).unwrap();
        let facts = Facts {
            outside: Vec::new(),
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
            suspended: crate::Suspended::No,
            rules: Some(Vec::new()),
            now: None,
            answers: Default::default(),
        };
        let who = Who::User(User {
            owner: Owner::Organization(acme),
            provider_uid: corp,
            id: "ann".into(),
            groups: torngat_api::identity::Groups::NotStated,
            super_admin: false,
        });
        (who, facts)
    }

    /// X27: a role stored with a permission that was split since gives the parts, wherever its list
    /// is read: a decision, who may give it, and the roles that a refusal names.
    #[test]
    fn a_permission_that_was_split_still_gives_its_parts() {
        let value = value(&format!("[\"{SPLIT}\"]"));
        let stored = || decode_roles(&owner(), [("ops", value.as_bytes())]).roles;
        let (who, facts) = ann();
        for (implies, holds) in [(TEST_IMPLIES, true), (IMPLIES, false)] {
            let catalogue = Catalogue::default().with_implied(stored(), implies);
            let catalogue = catalogue.unwrap();
            let allowed = decide(&catalogue, &facts, &who, PART, ACME).unwrap();
            assert_eq!(matches!(allowed, Outcome::Allow { .. }), holds);
            let named = catalogue.holding_custom(PART, ACME);
            assert_eq!(named.len(), usize::from(holds));
        }

        // Who holds the split one alone, by a role that was read without the table, lacks the part:
        // to make a role of the split one, and to give a role that has it.
        let narrow = Catalogue::default().with(stored()).unwrap();
        for (implies, lacking) in [(TEST_IMPLIES, Some(PART)), (IMPLIES, None)] {
            let split = [SPLIT].into();
            let got = lacking_by(
                &narrow,
                &facts,
                &who,
                &split,
                ACME,
                implies,
                Counts::TO_GIVE,
            );
            assert_eq!(got, Ok(lacking));
        }
        let mut other = stored().remove(0);
        other.name = RoleName::new("other").unwrap();
        let catalogue = narrow.with_implied([other.clone()], TEST_IMPLIES).unwrap();
        let owner = Some(RoleOwner::Organization);
        let give = may_give_role(&catalogue, &facts, &who, &other.name, owner, ACME);
        assert_eq!(give, Ok(Give::NotHeld(Some(PART))));
    }

    /// X28, and what the two tables must keep to: a retired name is never a permission again, and
    /// what a split gives is on the same side and no more closed than what was split.
    #[test]
    fn a_retired_permission_name_is_never_used_again() {
        for name in RETIRED {
            assert_eq!(Permission::from_name(name), None, "{name}");
        }
        for p in Permission::ALL {
            assert_eq!(Permission::from_name(p.name()), Some(*p));
        }
        for (split, parts) in IMPLIES.iter().chain(TEST_IMPLIES) {
            for part in *parts {
                assert_eq!(part.is_platform(), split.is_platform(), "{split}: {part}");
                // Or a rule that denies the split one would let its part through.
                assert!(part.deniable() || !split.deniable(), "{split}: {part}");
                assert!(
                    split.class() != Class::Open || part.class() == Class::Open,
                    "{split}: {part}"
                );
            }
        }
    }

    /// X39: a retired name gives nothing anywhere, so it does not stop who holds the rest from
    /// giving the role. A role of retired names alone holds nothing, and is the key's to give.
    #[test]
    fn a_role_with_a_retired_permission_is_still_given() {
        let retired = "compute.instances.dance";
        let (who, facts) = ann();
        let give = |permissions: &str, retired: &[&str], who: &Who| {
            let value = value(permissions);
            let read = decode_with(&owner(), [("ops", value.as_bytes())], retired);
            let catalogue = Catalogue::default().with_stored(read).unwrap();
            let (name, owner) = (RoleName::new("ops").unwrap(), RoleOwner::Organization);
            assert!(
                catalogue
                    .find(&name, Some(owner))
                    .unwrap()
                    .is_for(NodeKind::Folder)
            );
            may_give_role(&catalogue, &facts, who, &name, Some(owner), ACME).unwrap()
        };
        let both = format!("[\"{SPLIT}\",\"{retired}\"]");
        assert_eq!(give(&both, &[retired], &who), Give::Yes);
        assert_eq!(give(&both, &[], &who), Give::InactivePermission);
        let alone = format!("[\"{retired}\"]");
        assert_eq!(give(&alone, &[retired], &who), Give::NotHeld(None));
        assert_eq!(give(&alone, &[retired], &Who::Key), Give::Yes);
    }
}

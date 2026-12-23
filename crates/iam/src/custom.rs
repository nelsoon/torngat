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
use torngat_api::iam::{MAX_ROLE_RECORD_LEN, RoleName, RoleOwner};
use uuid::Uuid;

use crate::{CatalogueError, Permission, Role, Scope};

/// What each permission that was split gives beside itself: a permission's meaning never narrows,
/// so a role stored before the split goes on giving what it gave. In the order of the splits.
pub(crate) type Implies = &'static [(Permission, &'static [Permission])];
pub(crate) const IMPLIES: Implies = &[];

/// The names of permissions there were. None is ever used again: a role stored with one loses that
/// permission and nothing else.
pub(crate) const RETIRED: &[&str] = &[];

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
    /// The permissions it was stored with that this version does not know, and that were never
    /// retired. They give nothing here.
    pub unknown: BTreeSet<String>,
}

/// The version of [`StoredRole`]'s format: `1`, and no other is read.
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
    /// The names of its permissions, as text: one that this version does not know stays.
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
    #[error("it has no permission")]
    NoPermission,
    /// It says what no custom role is made with.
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
        if role.permissions.is_empty() {
            return Err(RoleDamage::NoPermission);
        }
        Ok(role)
    }

    /// As stored; `None` when that would be longer than a role is read.
    pub fn encode(&self) -> Result<Option<Vec<u8>>, serde_json::Error> {
        let value = serde_json::to_vec(self)?;
        Ok((value.len() <= MAX_ROLE_RECORD_LEN).then_some(value))
    }

    /// As a decision reads it.
    fn role(self, owner: CustomOwner, retired: &[&str]) -> Role {
        let (mut permissions, mut unknown) = (BTreeSet::new(), BTreeSet::new());
        for name in self.permissions {
            match Permission::from_name(&name) {
                Some(p) => {
                    permissions.insert(p);
                }
                None if retired.contains(&name.as_str()) => {}
                None => {
                    unknown.insert(name);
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
                unknown,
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

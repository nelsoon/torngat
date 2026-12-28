//! The folders of an organization, as they are in each other (#559): one record for each organization
//! that has any. A decision about a project in a folder takes from it which folders are above; the
//! `parent` in a folder's own record is for people.
//!
//! Whatever is read or written here is a forest whose every chain ends at the organization: a tree that
//! is not one is damaged, and no change makes one.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_api::tenancy::MAX_FOLDER_DEPTH;
use uuid::Uuid;

use crate::Format;
use crate::record::{Misread, exactly, written};

/// Most folders of an organization.
pub const MAX_FOLDERS_PER_ORGANIZATION: usize = 256;
/// Longest tree as stored, in bytes: that many folders fit, each with the longest names.
pub const MAX_FOLDER_TREE_LEN: usize = 50 << 10;

/// Where the tree of `org` is stored, from the keyspace on.
pub fn folder_tree_path(org: &Name) -> (&'static str, [&str; 3]) {
    ("tenancy", ["orgs", org.as_str(), "tree"])
}

/// The folders of an organization, by their names. None at all is stored as no record.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FolderTree(BTreeMap<Name, Placed>);

/// A tree as stored, at-rest format version 1: JSON with these fields and no other, each there, in this
/// order, and the folders in the order of their names.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Record<Folders> {
    v: Format,
    folders: Folders,
}

/// Where a folder is, and which folder of that name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Placed {
    /// `null`: directly under the organization.
    parent: Option<Name>,
    uid: Uuid,
}

/// Why a tree is not read, or a change of one is refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum BadTree {
    #[error(transparent)]
    Misread(#[from] Misread),
    #[error("a folder is in one that is not there")]
    UnknownParent,
    #[error("a folder is in itself, or in one below it")]
    Loop,
    #[error("folders are more than {MAX_FOLDER_DEPTH} deep")]
    TooDeep,
    #[error("there are more than {MAX_FOLDERS_PER_ORGANIZATION} folders")]
    TooMany,
    #[error("two folders have one uid, or one has none")]
    BadUid,
    #[error("there is a folder of that name already")]
    Taken,
    #[error("there is no such folder")]
    NoFolder,
    #[error("there are folders in it")]
    NotEmpty,
}

impl FolderTree {
    /// The tree in `value`, if it is one that [`Self::encode`] writes, to the byte: so a name that is
    /// there twice is not passed over.
    pub fn decode(value: &[u8]) -> Result<Self, BadTree> {
        let read: Record<BTreeMap<Name, Placed>> = exactly(value, MAX_FOLDER_TREE_LEN)?;
        let tree = Self(read.folders);
        tree.holds_together()?;
        if tree.encode()?.as_deref() != Some(value) {
            return Err(Misread::Unreadable.into());
        }
        Ok(tree)
    }

    /// As stored; `None` when there is no folder, and so no record.
    pub fn encode(&self) -> Result<Option<Vec<u8>>, Misread> {
        if self.0.is_empty() {
            return Ok(None);
        }
        let record = Record {
            v: Format,
            folders: &self.0,
        };
        written(&record, MAX_FOLDER_TREE_LEN).map(Some)
    }

    /// The folders from the top down to `folder`, itself the last, each with its uid; `None` when it is
    /// not there.
    pub fn down_to(&self, folder: &Name) -> Option<Vec<(&Name, Uuid)>> {
        let mut chain = self.up_from(folder).ok()?;
        chain.reverse();
        Some(chain)
    }

    /// The folders directly in `parent`, or directly under the organization.
    pub fn children<'a>(&'a self, parent: Option<&'a Name>) -> impl Iterator<Item = &'a Name> {
        let all = self.0.iter();
        all.filter_map(move |(name, at)| (at.parent.as_ref() == parent).then_some(name))
    }

    /// Adds a folder in `parent`, or directly under the organization.
    pub fn add(&mut self, folder: Name, uid: Uuid, parent: Option<Name>) -> Result<(), BadTree> {
        if self.0.contains_key(&folder) {
            return Err(BadTree::Taken);
        }
        self.change(|folders| {
            folders.insert(folder, Placed { parent, uid });
        })
    }

    /// Puts `folder`, with all below it, in `parent`, or directly under the organization.
    pub fn move_to(&mut self, folder: &Name, parent: Option<Name>) -> Result<(), BadTree> {
        if !self.0.contains_key(folder) {
            return Err(BadTree::NoFolder);
        }
        self.change(|folders| {
            if let Some(at) = folders.get_mut(folder) {
                at.parent = parent;
            }
        })
    }

    /// Takes away `folder`, which has no other in it.
    pub fn remove(&mut self, folder: &Name) -> Result<(), BadTree> {
        if self.children(Some(folder)).next().is_some() {
            return Err(BadTree::NotEmpty);
        }
        self.0.remove(folder).map(drop).ok_or(BadTree::NoFolder)
    }

    /// Makes the change if the tree is still one after it, else leaves it as it was.
    fn change(&mut self, make: impl FnOnce(&mut BTreeMap<Name, Placed>)) -> Result<(), BadTree> {
        let mut changed = self.clone();
        make(&mut changed.0);
        changed.holds_together()?;
        *self = changed;
        Ok(())
    }

    fn holds_together(&self) -> Result<(), BadTree> {
        if self.0.len() > MAX_FOLDERS_PER_ORGANIZATION {
            return Err(BadTree::TooMany);
        }
        let mut uids = BTreeSet::new();
        let mut placed = self.0.values();
        if !placed.all(|at| !at.uid.is_nil() && uids.insert(at.uid)) {
            return Err(BadTree::BadUid);
        }
        for folder in self.0.keys() {
            if self.up_from(folder)?.len() > MAX_FOLDER_DEPTH {
                return Err(BadTree::TooDeep);
            }
        }
        Ok(())
    }

    /// `folder` and those that it is in, from it up.
    fn up_from(&self, folder: &Name) -> Result<Vec<(&Name, Uuid)>, BadTree> {
        let mut chain = Vec::new();
        let mut next = self.0.get_key_value(folder);
        while let Some((name, at)) = next {
            // As many as there are folders, and one more: one of them came again.
            if chain.len() == self.0.len() {
                return Err(BadTree::Loop);
            }
            chain.push((name, at.uid));
            next = match &at.parent {
                None => return Ok(chain),
                Some(parent) => self.0.get_key_value(parent),
            };
        }
        Err(BadTree::UnknownParent)
    }
}

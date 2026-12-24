//! Who asked for an administrator's act, as the record of a removal keeps it ([`crate::cleared`],
//! [`crate::removal`]).
//!
//! An administrator key is stored as its fingerprint, a text, in the format version each record
//! has had since #141. A person who signed in (#557) is stored as what they are called and the
//! uid of their identity provider,
//! `"by":{"label":"user:platform/corp/\"ann\"","provider_uid":"<uuid>"}`, in a version of its
//! own: a release that knows keys alone refuses such a record by its version, and never reads its
//! author as a key or as nobody. A service account is the author of no record.

use std::fmt;

use serde::{Deserialize, Serialize};
use torngat_pki::admin::AdminFingerprint;
use uuid::Uuid;

use crate::FormatError;

/// Longest label, in bytes: over the longest there is, of a person whose identifier has 255
/// characters to escape.
const MAX_LABEL_LEN: usize = 1024;

/// Who asked for an administrator's act. Shown as the fingerprint, or as the label and the uid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Author {
    /// An administrator key.
    Key(AdminFingerprint),
    Person(Person),
}

/// A person, by what the log calls them and the uid of their identity provider, which tells two
/// of one label apart. Made by [`Author::person`] alone, which checks both.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Person {
    label: String,
    provider_uid: Uuid,
}

impl Person {
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn provider_uid(&self) -> Uuid {
        self.provider_uid
    }
}

impl Author {
    /// A person. Refused: a label that is not a person's, too long or with control or hidden
    /// characters, and a nil uid.
    pub fn person(label: String, provider_uid: Uuid) -> Result<Self, FormatError> {
        let good = label.starts_with("user:")
            && label.len() <= MAX_LABEL_LEN
            && !label.contains(torngat_api::is_hidden)
            && !provider_uid.is_nil();
        let person = Person {
            label,
            provider_uid,
        };
        good.then_some(Self::Person(person)).ok_or(FormatError)
    }

    pub(crate) fn is_person(&self) -> bool {
        matches!(self, Self::Person(_))
    }
}

impl From<AdminFingerprint> for Author {
    fn from(key: AdminFingerprint) -> Self {
        Self::Key(key)
    }
}

impl fmt::Display for Author {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Key(key) => key.fmt(f),
            Self::Person(p) => write!(f, "{} ({})", p.label, p.provider_uid),
        }
    }
}

/// The stored form of an [`Author`]: which of the two a record's version allows is the record's to
/// check.
#[derive(Serialize, Deserialize)]
#[serde(untagged, deny_unknown_fields)]
pub(crate) enum Stored {
    /// `torngatk1-sha256:<64 lowercase hex>`.
    Key(String),
    /// Read from an object only, never from its two values in a list: a variant with its fields
    /// here, not a type of its own.
    Person { label: String, provider_uid: Uuid },
}

impl From<&Author> for Stored {
    fn from(by: &Author) -> Self {
        match by {
            Author::Key(key) => Self::Key(key.to_string()),
            Author::Person(p) => Self::Person {
                label: p.label.clone(),
                provider_uid: p.provider_uid,
            },
        }
    }
}

impl TryFrom<Stored> for Author {
    type Error = FormatError;
    fn try_from(by: Stored) -> Result<Self, FormatError> {
        match by {
            Stored::Key(key) => AdminFingerprint::parse(&key)
                .map(Self::Key)
                .map_err(|_| FormatError),
            Stored::Person {
                label,
                provider_uid,
            } => Self::person(label, provider_uid),
        }
    }
}

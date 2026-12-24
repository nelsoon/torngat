//! Tags, as they are stored and as a decision is to read them. Nothing decides on one yet (#559).
//!
//! A tag is known by the uids of its key and its value: one deleted and made again under its name is
//! another. What is stored of a node's tags is read whole or not at all: a rule that refuses could be
//! about the one left out, so a caller must refuse where they cannot be read, never take them for
//! none.

use std::collections::{BTreeMap, BTreeSet};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::tag::{MAX_TAGS_PER_NODE, TagError, validate_tag_description, validate_tag_key};
use uuid::Uuid;

use crate::{Facts, Format, Undecided};

/// Longest record of a tag key as stored, in bytes: every key that a request can ask for fits.
pub const MAX_TAG_KEY_RECORD_LEN: usize = 16 * 1024;
/// Longest record of a node's tags as stored, in bytes: as many as a node can have fit, by whoever has
/// the longest name.
pub const MAX_NODE_TAGS_RECORD_LEN: usize = 4 * 1024;

/// The tags of a node: for the uid of each key, the uid of its value.
pub type Tags = BTreeMap<Uuid, Uuid>;

impl Facts {
    /// The tags of the node asked about: its own, and for a key it has none of, that of the nearest
    /// node above it. Only for a chain that is known to be the whole one of the node, as
    /// [`crate::decide`] checks it. An error when those of a node were not read, or no node was.
    pub fn tags(&self) -> Result<Tags, Undecided> {
        if self.chain.is_empty() {
            return Err(Undecided::BrokenChain);
        }
        let mut tags = Tags::new();
        for on in &self.chain {
            let own = on.tags.as_ref();
            tags.extend(own.ok_or_else(|| Undecided::TagsNotRead(on.node.clone()))?);
        }
        Ok(tags)
    }
}

/// Why what is stored of tags is not read. For the log: it repeats nothing of what is stored.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TagDamage {
    #[error("it is longer than its bound")]
    TooLong,
    #[error("it is of another version, or not the JSON value that is written")]
    Unreadable,
    #[error("a uid is missing, or is there twice")]
    Uid,
    #[error("it states another name than its key's")]
    AnotherName,
    #[error("it has more than {MAX_TAGS_PER_NODE} tags")]
    TooMany,
    #[error(transparent)]
    OutOfBounds(#[from] TagError),
}

/// A tag key with its values as stored, at-rest format version 1: JSON with these fields and no
/// other.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredTagKey {
    pub v: Format,
    pub uid: Uuid,
    /// The name in its key too.
    pub name: Name,
    pub description: String,
    pub values: Vec<StoredTagValue>,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StoredTagValue {
    pub uid: Uuid,
    pub name: Name,
    pub description: String,
}

impl StoredTagKey {
    /// The tag key stored under `name`. A description that no request could have is left blank, and
    /// takes nothing from the key: a release can come to refuse a character that was accepted.
    pub fn decode(name: &str, value: &[u8]) -> Result<Self, TagDamage> {
        let mut key: Self = exactly(value, MAX_TAG_KEY_RECORD_LEN)?;
        let of_values = key.values.iter_mut().map(|v| &mut v.description);
        for text in of_values.chain([&mut key.description]) {
            if validate_tag_description(text).is_err() {
                text.clear();
            }
        }
        if key.name.as_str() != name {
            return Err(TagDamage::AnotherName);
        }
        key.check()?;
        Ok(key)
    }

    /// As stored; an error when it would not be read again.
    pub fn encode(&self) -> Result<Vec<u8>, TagDamage> {
        self.check()?;
        written(self, MAX_TAG_KEY_RECORD_LEN)
    }

    fn check(&self) -> Result<(), TagDamage> {
        let values = self.values.iter();
        validate_tag_key(
            &self.description,
            values.clone().map(|v| (&v.name, v.description.as_str())),
        )?;
        one_of_each([self.uid].into_iter().chain(values.map(|v| v.uid)))
    }
}

/// The tags attached to one node as stored, at-rest format version 1.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTags {
    v: Format,
    /// The uid of the object that had the node's name.
    node_uid: Uuid,
    tags: Vec<StoredTag>,
    /// Who changed the record last, and when: any tag of it.
    #[serde(with = "time::serde::rfc3339")]
    update_time: OffsetDateTime,
    updated_by: String,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredTag {
    key: Uuid,
    value: Uuid,
}

/// The tags in a record, and the uid of the node that they were attached to: that of an earlier
/// object of the name when it is not the uid of the one there now.
pub fn decode_node_tags(value: &[u8]) -> Result<(Uuid, Tags), TagDamage> {
    let stored: StoredTags = exactly(value, MAX_NODE_TAGS_RECORD_LEN)?;
    let tags = stored.tags.iter().map(|t| (t.key, t.value));
    check_tags(stored.node_uid, tags.clone())?;
    Ok((stored.node_uid, tags.collect()))
}

/// The tags of the node `node_uid` from the record under its name. One of an earlier object of the
/// name says nothing of this one: it has no tag.
pub fn decode_tags(node_uid: Uuid, value: &[u8]) -> Result<Tags, TagDamage> {
    let (of, tags) = decode_node_tags(value)?;
    Ok(if of == node_uid { tags } else { Tags::new() })
}

/// The record of the tags of the node `node_uid`, as `by` leaves them at `at`; an error when it would
/// not be read again.
pub fn encode_tags(
    node_uid: Uuid,
    tags: &Tags,
    by: &str,
    at: OffsetDateTime,
) -> Result<Vec<u8>, TagDamage> {
    let tags = tags.iter().map(|(key, value)| (*key, *value));
    check_tags(node_uid, tags.clone())?;
    let stored = StoredTags {
        v: Format,
        node_uid,
        tags: tags.map(|(key, value)| StoredTag { key, value }).collect(),
        update_time: at,
        updated_by: by.to_owned(),
    };
    written(&stored, MAX_NODE_TAGS_RECORD_LEN)
}

/// A key that is there twice would have two values, and the order of the record would say which
/// counts.
fn check_tags(
    node_uid: Uuid,
    tags: impl ExactSizeIterator<Item = (Uuid, Uuid)>,
) -> Result<(), TagDamage> {
    if tags.len() > MAX_TAGS_PER_NODE {
        return Err(TagDamage::TooMany);
    }
    let uids = tags.flat_map(|(key, value)| [key, value]);
    one_of_each([node_uid].into_iter().chain(uids))
}

/// No uid is nil, and none is there twice.
fn one_of_each(uids: impl Iterator<Item = Uuid>) -> Result<(), TagDamage> {
    let mut seen = BTreeSet::new();
    for uid in uids {
        if uid.is_nil() || !seen.insert(uid) {
            return Err(TagDamage::Uid);
        }
    }
    Ok(())
}

/// The record in `value`, of at most `max` bytes, if it is the JSON value that is written for it:
/// serde alone takes other forms too, such as an array of the fields in their order.
fn exactly<T: Serialize + DeserializeOwned>(value: &[u8], max: usize) -> Result<T, TagDamage> {
    if value.len() > max {
        return Err(TagDamage::TooLong);
    }
    let read = || {
        let record: T = serde_json::from_slice(value).ok()?;
        let stored: Value = serde_json::from_slice(value).ok()?;
        (serde_json::to_value(&record).ok()? == stored).then_some(record)
    };
    read().ok_or(TagDamage::Unreadable)
}

fn written(record: &impl Serialize, max: usize) -> Result<Vec<u8>, TagDamage> {
    let value = serde_json::to_vec(record).map_err(|_| TagDamage::Unreadable)?;
    if value.len() > max {
        return Err(TagDamage::TooLong);
    }
    Ok(value)
}

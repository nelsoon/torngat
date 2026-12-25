//! Tags: what an organization's administrator says of the organization and its projects, for the
//! rules of who may do what to read.
//!
//! A tag is a key and one of the values that the key has (`env` and `prod`). Keys and their values
//! are defined on an organization; a value is attached to the organization or to one of its
//! projects, never to a resource. A project has its organization's tags and its own, and for a key
//! that both have, its own value.
//!
//! Not the labels of an object ([`crate::ObjectMeta::labels`]), which whoever may change the object
//! may change: no rule reads those.
//!
//! This module has the requests, their bounds, and a key and a tag as they are answered.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::iam::{Node, NodeKind};
use crate::tenancy::{MAX_DESCRIPTION_LEN, validate_texts};
use crate::{Etag, Name};

/// Most tag keys of an organization.
pub const MAX_TAG_KEYS_PER_ORGANIZATION: usize = 16;
/// Most values of a tag key.
pub const MAX_TAG_VALUES_PER_KEY: usize = 16;
/// Most tags attached to one node (those it inherits are not counted).
pub const MAX_TAGS_PER_NODE: usize = 16;

/// What is wrong with a tag. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TagError {
    #[error(
        "description is longer than {MAX_DESCRIPTION_LEN} bytes or has control or hidden characters"
    )]
    Description,
    #[error("a tag key has at most {MAX_TAG_VALUES_PER_KEY} values")]
    ValueCount,
    #[error("a value is there twice")]
    ValueTwice,
    #[error("a tag is attached to an organization or a project only")]
    Node,
}

/// A value of a tag key, in a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "CreateTagValueRequest"))]
#[serde(deny_unknown_fields)]
pub struct NewTagValue {
    pub name: Name,
    #[serde(default)]
    pub description: String,
}

impl NewTagValue {
    pub fn validate(&self) -> Result<(), TagError> {
        validate_tag_description(&self.description)
    }
}

/// The body that makes a tag key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateTagKeyRequest {
    pub name: Name,
    #[serde(default)]
    pub description: String,
    /// The values it begins with, if any.
    #[serde(default)]
    pub values: Vec<NewTagValue>,
}

impl CreateTagKeyRequest {
    /// Whether the name is free, only the server knows.
    pub fn validate(&self) -> Result<(), TagError> {
        let values = self.values.iter();
        validate_tag_key(
            &self.description,
            values.map(|v| (&v.name, v.description.as_str())),
        )
    }
}

/// A tag key as it is answered, with its values in the order in which they were added.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TagKey {
    pub name: Name,
    /// Absent of one that is `unreadable`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    /// Of the key with all its values: it changes when one is added or deleted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub values: Vec<TagValue>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    /// What is stored of it cannot be read: it is not changed, and a delete is refused while
    /// something may have it attached.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// A value of a tag key as it is answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TagValue {
    pub name: Name,
    pub uid: Uuid,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
}

/// A tag that counts on an organization or a project, as it is answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TagBinding {
    /// What it is attached to: of a tag of a project that it has from its organization, that one.
    pub node: Node,
    /// Absent when no key of this uid can be read.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key: Option<Name>,
    pub key_uid: Uuid,
    /// Absent when the key has no value of this uid.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<Name>,
    pub value_uid: Uuid,
}

/// The body that attaches a value to an organization or a project, in place of the one it has of
/// that key.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateTagBindingRequest {
    pub key: Name,
    pub value: Name,
}

impl CreateTagBindingRequest {
    /// Whether `node` can have a tag of its own. Whether there is such a key, with such a value, only
    /// the server knows.
    pub fn validate_on(&self, node: &Node) -> Result<(), TagError> {
        match node.kind() {
            NodeKind::Organization | NodeKind::Project => Ok(()),
            NodeKind::Platform | NodeKind::Folder => Err(TagError::Node),
        }
    }
}

/// Checks the description of a tag key or of a value.
pub fn validate_tag_description(description: &str) -> Result<(), TagError> {
    validate_texts("", description).map_err(|_| TagError::Description)
}

/// Checks a tag key: its description, and its values, each a name and a description.
pub fn validate_tag_key<'a>(
    description: &str,
    values: impl ExactSizeIterator<Item = (&'a Name, &'a str)>,
) -> Result<(), TagError> {
    validate_tag_description(description)?;
    if values.len() > MAX_TAG_VALUES_PER_KEY {
        return Err(TagError::ValueCount);
    }
    let mut seen = BTreeSet::new();
    for (name, description) in values {
        validate_tag_description(description)?;
        if !seen.insert(name) {
            return Err(TagError::ValueTwice);
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn key(values: &[(&str, &str)], description: &str) -> CreateTagKeyRequest {
        let values: Vec<_> = values
            .iter()
            .map(|(name, d)| json!({"name": name, "description": d}))
            .collect();
        let request = json!({"name": "env", "description": description, "values": values});
        serde_json::from_value(request).unwrap()
    }

    /// Each bound is taken, and one more is refused.
    #[test]
    fn a_tag_key_is_bounded() {
        let names: Vec<String> = (0..17).map(|i| format!("v{i}")).collect();
        let values: Vec<_> = names.iter().map(|n| (n.as_str(), "")).collect();
        let (fits, over) = ("é".repeat(128), "a".repeat(257));
        assert_eq!(key(&[], "").validate(), Ok(()));
        assert_eq!(key(&values[..16], &fits).validate(), Ok(()));
        assert_eq!(key(&values, "").validate(), Err(TagError::ValueCount));
        let twice = [("prod", ""), ("dev", ""), ("prod", "again")];
        assert_eq!(key(&twice, "").validate(), Err(TagError::ValueTwice));
        for bad in [&over, "a\nb", "a\u{202E}b"] {
            assert_eq!(key(&[], bad).validate(), Err(TagError::Description));
            let of_a_value = key(&[("dev", ""), ("prod", bad)], "");
            assert_eq!(of_a_value.validate(), Err(TagError::Description));
            assert_eq!(of_a_value.values[0].validate(), Ok(()));
            let added = of_a_value.values[1].validate();
            assert_eq!(added, Err(TagError::Description));
        }
    }

    /// Owner's decision Q728 a: tags sit on organizations and projects.
    #[test]
    fn a_tag_is_attached_to_an_organization_or_a_project() {
        let request = json!({"key": "env", "value": "prod"});
        let request: CreateTagBindingRequest = serde_json::from_value(request).unwrap();
        for (node, answer) in [
            (json!({"kind": "platform"}), Err(TagError::Node)),
            (json!({"kind": "organization", "org": "acme"}), Ok(())),
            (
                json!({"kind": "folder", "org": "acme", "folder": "eng"}),
                Err(TagError::Node),
            ),
            (
                json!({"kind": "project", "org": "acme", "project": "web"}),
                Ok(()),
            ),
        ] {
            let node: Node = serde_json::from_value(node).unwrap();
            assert_eq!(request.validate_on(&node), answer, "{node}");
        }
    }

    /// A uid is the server's to give, and a misspelt field is not passed over.
    #[test]
    fn a_tag_request_refuses_a_field_it_does_not_know() {
        fn takes<T: serde::de::DeserializeOwned>(known: &serde_json::Value, more: &str) -> bool {
            let mut other = known.clone();
            other[more] = json!("0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b");
            assert!(serde_json::from_value::<T>(known.clone()).is_ok());
            serde_json::from_value::<T>(other).is_ok()
        }
        let (named, binding) = (
            json!({"name": "env"}),
            json!({"key": "env", "value": "dev"}),
        );
        assert!(!takes::<CreateTagKeyRequest>(&named, "uid"));
        assert!(!takes::<NewTagValue>(&named, "uid"));
        assert!(!takes::<CreateTagBindingRequest>(&binding, "value_uid"));
    }
}

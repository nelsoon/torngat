//! The condition of a role binding or a deny rule, as it is stored: a formula that a binding needs to be
//! true to give its role (#559; owner's decision Q727 b), and that a rule needs to be false not to refuse
//! (#560). Nothing here runs one: whoever makes a decision asks
//! the formulas that [`crate::formulas_asked`] names of the program that does, and puts its answers
//! into [`crate::Facts::answers`].

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use torngat_api::Name;
use torngat_api::condition::{self, ConditionTag, ConditionTagValue};
use torngat_api::deny::MAX_DENY_RULES_PER_ORGANIZATION;
use torngat_api::iam::validate_role_texts;
use torngat_api::tag::{MAX_TAG_KEYS_PER_ORGANIZATION, MAX_TAG_VALUES_PER_KEY};
use torngat_api::tenancy::MAX_FOLDER_DEPTH;
use uuid::Uuid;

use crate::StoredBinding;

/// Longest formula, in bytes.
pub const MAX_FORMULA_LEN: usize = 1024;
/// Most role bindings with a condition on one node.
pub const MAX_CONDITIONS_PER_NODE: usize = 32;
/// Most bytes that the conditions of the role bindings of one node take as stored.
pub const MAX_CONDITION_BYTES_PER_NODE: usize = 16 * 1024;
/// Most bytes that one condition adds to a record: a formula at its longest with every character
/// escaped, and its title so, leave 5 KiB for the tags that it names. One with more is not stored.
pub const MAX_CONDITION_LEN: usize = 8 * 1024;
/// Most formulas that one decision asks: every one that can be stored on an organization, on a
/// project of it, on the folders between them and in the organization's deny rules, so that no request
/// has more than are asked.
pub const MAX_FORMULAS_ASKED: usize =
    (2 + MAX_FOLDER_DEPTH) * MAX_CONDITIONS_PER_NODE + MAX_DENY_RULES_PER_ORGANIZATION;

/// What a formula may read and which part of the language it may use. Another meaning for a formula
/// that is stored is another word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum FormulaEnv {
    #[serde(rename = "condition/1")]
    Condition1,
}

/// A formula, with all that its answer rests on but the node's tags and the time: two that are equal
/// have the same answer in one decision.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Formula {
    pub env: FormulaEnv,
    pub text: String,
    /// The tags that it names, with the uids that their names had when it was saved: a tag deleted and
    /// made again under its name is another.
    pub tags: Vec<NamedTag>,
}

/// What [`Formula::until`] has around the end.
const UNTIL: [&str; 2] = ["request.time < timestamp('", "')"];

impl Formula {
    /// That it is before `end`, the condition of a role binding that an approval makes. `None`: `end` has
    /// no form as text.
    pub fn until(end: OffsetDateTime) -> Option<Self> {
        let end = end.format(&Rfc3339).ok()?;
        Some(Self {
            env: FormulaEnv::Condition1,
            text: UNTIL.join(&end),
            tags: Vec::new(),
        })
    }

    /// The end, when it is a formula that [`Self::until`] makes and says nothing else.
    pub fn end(&self) -> Option<OffsetDateTime> {
        let text = self.text.strip_prefix(UNTIL[0])?;
        let end = OffsetDateTime::parse(text.strip_suffix(UNTIL[1])?, &Rfc3339).ok()?;
        (Self::until(end).as_ref() == Some(self)).then_some(end)
    }
}

/// What a formula says of the node asked about, once it was asked. One without an answer has none of
/// these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    True,
    False,
    /// It needs the value of a tag that the node does not have, one of these: it says the same to
    /// every request until the node has it.
    NoTag(BTreeSet<Name>),
}

impl From<bool> for Answer {
    fn from(is_true: bool) -> Self {
        if is_true { Self::True } else { Self::False }
    }
}

/// Where a formula that a decision asks is stored, in the order that they are asked in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum FormulaOf {
    /// In a role binding on the organization, or on the platform.
    Root,
    /// In one of the organization's deny rules, on whichever node.
    Rules,
    /// In a role binding on the folder at this level below the organization, the upper ones first: who
    /// administers a folder or the project alone has no say in whether those above are answered.
    Folder(usize),
    /// In a role binding on the project, which whoever administers it can make.
    Below,
}

/// A tag key that a formula names, and those of its values that it names.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedTag {
    pub key: Name,
    pub key_uid: Uuid,
    pub values: Vec<NamedValue>,
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedValue {
    pub name: Name,
    pub uid: Uuid,
}

/// The condition of a role binding or a deny rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// For whoever reads it: it decides nothing.
    pub title: String,
    pub formula: Formula,
}

impl Condition {
    /// The bytes that it adds to a record, if it can be stored: with a text and tags that a request
    /// could have saved. Whether the formula is one that runs, only the program that runs it knows.
    pub(crate) fn stored_len(&self) -> Option<usize> {
        let formula = &self.formula;
        let text = &formula.text;
        let is_text =
            (1..=MAX_FORMULA_LEN).contains(&text.len()) && !text.contains(torngat_api::is_hidden);
        let is_sound = is_text
            && one_of_each(
                MAX_TAG_KEYS_PER_ORGANIZATION,
                formula.tags.iter().map(|t| (&t.key, t.key_uid)),
            )
            && (formula.tags.iter()).all(|t| {
                let values = t.values.iter().map(|v| (&v.name, v.uid));
                one_of_each(MAX_TAG_VALUES_PER_KEY, values)
            });
        let len = serde_json::to_vec(self).ok().filter(|_| is_sound)?.len();
        let len = len + r#","condition":"#.len();
        (len <= MAX_CONDITION_LEN).then_some(len)
    }

    pub(crate) fn has_title(&self) -> bool {
        validate_role_texts(&self.title, "").is_ok()
    }

    /// As an answer shows it: all of it but the environment, which is not said while there is one
    /// alone. Every field is named, for a new one, or a second environment, to be decided here.
    pub fn shown(self) -> condition::Condition {
        let Self { title, formula } = self;
        let Formula {
            env: FormulaEnv::Condition1,
            text,
            tags,
        } = formula;
        let value = |NamedValue { name, uid }| ConditionTagValue { name, uid };
        let tag = |t| {
            let NamedTag {
                key,
                key_uid,
                values,
            } = t;
            let values = values.into_iter().map(value).collect();
            ConditionTag {
                key,
                key_uid,
                values,
            }
        };
        condition::Condition {
            title,
            formula: text,
            tags: tags.into_iter().map(tag).collect(),
        }
    }
}

/// Whether there are at most `max` and each name, and each uid, is there once.
fn one_of_each<'a>(max: usize, named: impl Iterator<Item = (&'a Name, Uuid)>) -> bool {
    let named: Vec<_> = named.collect();
    let is_twice = |(i, (name, uid)): (usize, &(&Name, Uuid))| {
        named[..i].iter().any(|(n, u)| n == name || u == uid)
    };
    named.len() <= max
        && named.iter().all(|(_, uid)| !uid.is_nil())
        && !named.iter().enumerate().any(is_twice)
}

/// Why a role binding with a condition is not added to those of a node.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConditionBound {
    /// Of what a request can have saved, only its size is left to be wrong.
    #[error(
        "condition.formula names too many tag values: with them the condition takes more than \
         {MAX_CONDITION_LEN} bytes"
    )]
    Unfit,
    #[error("there are {MAX_CONDITIONS_PER_NODE} role bindings with a condition")]
    Count,
    #[error("the conditions would take more than {MAX_CONDITION_BYTES_PER_NODE} bytes")]
    Bytes,
}

/// Whether there is room for one more role binding with `new` beside `bindings`, all those of a node.
/// Whoever stores one asks this first, on the revision that they were read at: what a decision reads,
/// and how much it asks, is bounded by it.
pub fn room_for(bindings: &[StoredBinding], new: &Condition) -> Result<(), ConditionBound> {
    let stored = bindings.iter().filter_map(|b| b.binding.as_ref());
    let there: Vec<_> = stored.filter_map(|b| b.condition.as_ref()).collect();
    if there.len() >= MAX_CONDITIONS_PER_NODE {
        return Err(ConditionBound::Count);
    }
    let lens = there.into_iter().chain([new]).map(Condition::stored_len);
    let bytes: usize = lens.sum::<Option<_>>().ok_or(ConditionBound::Unfit)?;
    if bytes > MAX_CONDITION_BYTES_PER_NODE {
        return Err(ConditionBound::Bytes);
    }
    Ok(())
}

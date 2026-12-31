//! The messages, version 1. A change of one raises [`PROTOCOL`], from the first release on.

use std::collections::BTreeSet;

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::value::RawValue;
use torngat_api::custom_constraint::views::declaration;
use torngat_api::custom_constraint::{ConstrainedKind, MAX_PER_KIND};

use crate::condition;

/// The version this release speaks, and the only one it takes.
pub const PROTOCOL: u32 = 1;
/// Most formulas of one request on a limit.
pub const MAX_FORMULAS: usize = MAX_PER_KIND;
/// Most formulas of one request on conditions. A decision can need more, `MAX_FORMULAS_ASKED` of
/// `crates/iam`: they are then asked in several.
pub const MAX_CONDITIONS: usize = 96;
/// Most formulas of one check of conditions: as many as a node can have. The answer has the values that
/// they name, and that of more could pass a frame.
pub const MAX_CONDITIONS_CHECKED: usize = 32;
/// Largest input of a request, as JSON, in bytes.
pub const MAX_INPUT: usize = 128 * 1024;
/// Longest name that a program gives itself.
const MAX_IMPLEMENTATION_LEN: usize = 64;

/// What a formula is written for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum View {
    Limit(ConstrainedKind),
    Condition,
}

impl View {
    pub fn name(self) -> &'static str {
        match self {
            Self::Limit(kind) => kind.view(),
            Self::Condition => condition::VIEW,
        }
    }

    pub fn max_formulas(self, op: Op) -> usize {
        match (self, op) {
            (Self::Limit(_), _) => MAX_FORMULAS,
            (Self::Condition, Op::Check) => MAX_CONDITIONS_CHECKED,
            (Self::Condition, Op::Evaluate) => MAX_CONDITIONS,
        }
    }

    fn names(self) -> BTreeSet<String> {
        match self {
            Self::Limit(kind) => names(kind),
            Self::Condition => names_in(&condition::declaration()),
        }
    }
}

/// The first message of each side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub protocol: u32,
    /// The views it knows (`limit/instance/1`), or asks about.
    pub views: Vec<String>,
    /// Which program and version it is: what a formula was checked with. For the operator, never for
    /// a customer.
    pub implementation: String,
}

impl Hello {
    /// Whether formulas on each of `views` can be asked of the program that says this.
    pub(crate) fn serves_all(&self, views: &[String]) -> bool {
        let name = &self.implementation;
        self.protocol == PROTOCOL
            && views.iter().all(|v| self.views.contains(v))
            && (1..=MAX_IMPLEMENTATION_LEN).contains(&name.len())
            && name.bytes().all(|b| b == b' ' || b.is_ascii_graphic())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Op {
    /// Parse, check the types against the view and the allowed part of the language. Runs nothing.
    Check,
    /// Run on an input.
    Evaluate,
}

#[derive(Debug, Serialize)]
pub struct Request<'a> {
    pub id: u64,
    pub op: Op,
    /// The view that the formulas are written for.
    pub env: &'a str,
    pub formulas: &'a [&'a str],
    /// For [`Op::Evaluate`] alone.
    #[serde(flatten)]
    pub run: Option<Run<'a>>,
}

/// How formulas are run.
#[derive(Debug, Clone, Copy, Serialize)]
pub struct Run<'a> {
    /// Whether they will be asked again: the program keeps them then, in place of the ones that were
    /// not asked for the longest time.
    pub keep: bool,
    pub input: &'a RawValue,
}

/// One result for each formula, in their order.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Answer<T> {
    pub id: u64,
    pub results: Vec<T>,
}

/// Why a formula has no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    /// It is no CEL.
    Syntax,
    /// It names something that its view does not have.
    UnknownName,
    /// Two types that do not go together, or its result is not true or false.
    Type,
    /// A part of CEL that is not allowed here.
    NotAllowed,
    /// Too deep or too long once parsed, or its run costs too much: the same each time.
    TooComplex,
    /// It read a key that the map does not have.
    MissingKey,
    /// An overflow, or a division by zero.
    Arithmetic,
    /// It had no time left, before its turn or within it: another time it may have an answer.
    TooSlow,
    /// Another error when it ran.
    Other,
}

/// A formula without an answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Failed {
    #[serde(rename = "failed")]
    pub reason: Reason,
    /// Where in the formula, in characters from its start, when it is known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub at: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Truth {
    pub value: bool,
}

/// What a formula gave.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Evaluated {
    Truth(Truth),
    Failed(Failed),
}

impl Evaluated {
    /// Only a clear `true`.
    pub fn passes(&self) -> bool {
        matches!(self, Self::Truth(Truth { value: true }))
    }
}

/// What a formula that can be kept is like.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Measured {
    /// The fields it reads ([`names`]).
    pub names: Vec<String>,
    /// Of the parsed formula.
    pub depth: u32,
    pub nodes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Checked {
    Measured(Measured),
    Failed(Failed),
}

/// The key of a tag that a formula names, with the values that it compares it with. They are as the
/// formula has them: none need be the name of a tag.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NamedTag {
    pub key: String,
    pub values: Vec<String>,
}

/// What the formula of a condition that can be kept is like.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MeasuredCondition {
    /// The fields it reads.
    pub names: Vec<String>,
    /// Every tag that its answer can rest on, in the order of their keys, each once with its values
    /// in their order, each once.
    pub tags: Vec<NamedTag>,
    /// Of the parsed formula.
    pub depth: u32,
    pub nodes: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum CheckedCondition {
    Measured(MeasuredCondition),
    Failed(Failed),
}

/// A result, against the formula it is said to be of, on `view`.
pub(crate) trait Of {
    fn can_be_of(&self, formula: &str, view: View) -> bool;
}

impl Of for Failed {
    fn can_be_of(&self, formula: &str, _: View) -> bool {
        self.at
            .is_none_or(|at| at as usize <= formula.chars().count())
    }
}

impl Of for Evaluated {
    fn can_be_of(&self, formula: &str, view: View) -> bool {
        match self {
            Self::Truth(_) => true,
            Self::Failed(f) => f.can_be_of(formula, view),
        }
    }
}

impl Of for Checked {
    fn can_be_of(&self, formula: &str, view: View) -> bool {
        match self {
            Self::Measured(m) => are_of(&m.names, view),
            Self::Failed(f) => f.can_be_of(formula, view),
        }
    }
}

impl Of for CheckedCondition {
    /// And every tag is in the formula, as far as that is seen without reading it: a text that it had
    /// to write with an escape is not looked for. Those are the five that `scan` lets through; a
    /// formula with another was not sent. None is named without the field, nor the field
    /// without one.
    fn can_be_of(&self, formula: &str, view: View) -> bool {
        let is_there = |text: &String| {
            formula.contains(text.as_str()) || text.contains(['\\', '\'', '"', '\n', '\t'])
        };
        match self {
            Self::Measured(m) => {
                are_of(&m.names, view)
                    && m.tags.is_empty() != m.names.iter().any(|n| n == "resource.tags")
                    && m.tags.is_sorted_by(|a, b| a.key < b.key)
                    && m.tags.iter().all(|t| {
                        t.values.is_sorted_by(|a, b| a < b)
                            && t.values.iter().chain([&t.key]).all(is_there)
                    })
            }
            Self::Failed(f) => f.can_be_of(formula, view),
        }
    }
}

/// Whether every name is of a field of the view, once.
fn are_of(names: &[String], view: View) -> bool {
    let mut fields = view.names();
    names.iter().all(|n| fields.remove(n))
}

/// The names that a formula on `kind` can be said to read: every field of the view and every object
/// in it (`resource`, `resource.spec`, `resource.spec.disks`). What is in a list or a map goes by
/// the name of the list or the map.
pub fn names(kind: ConstrainedKind) -> BTreeSet<String> {
    names_in(&declaration(kind))
}

fn names_in(declaration: &Value) -> BTreeSet<String> {
    fn under(fields: &Value, at: &str, all: &mut BTreeSet<String>) {
        for (name, declared) in fields.as_object().into_iter().flatten() {
            let name = format!("{at}{name}");
            under(&declared["object"], &format!("{name}."), all);
            all.insert(name);
        }
    }
    let mut all = BTreeSet::new();
    under(&declaration["fields"], "", &mut all);
    all
}

/// A message, only as this version writes it: no other field, none left out or twice, no part as an
/// array of its fields. The error is not kept, as it can repeat what was sent.
pub(crate) fn decode<T: DeserializeOwned + Serialize>(body: &[u8]) -> Option<T> {
    let read: T = serde_json::from_slice(body).ok()?;
    let as_is: Value = serde_json::from_slice(body).ok()?;
    (serde_json::to_value(&read).ok()? == as_is).then_some(read)
}

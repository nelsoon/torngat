//! The messages, version 1. A change of one raises [`PROTOCOL`].

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use torngat_api::custom_limit::MAX_PER_KIND;

/// The version this release speaks, and the only one it takes.
pub const PROTOCOL: u32 = 1;
/// Most formulas of one request.
pub const MAX_FORMULAS: usize = MAX_PER_KIND;
/// Largest input of a request, as JSON, in bytes.
pub const MAX_INPUT: usize = 128 * 1024;
/// Longest name that a program gives itself.
const MAX_IMPLEMENTATION_LEN: usize = 64;

/// The first message of each side.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub protocol: u32,
    /// The views it knows (`limit/instance/1`).
    pub views: Vec<String>,
    /// Which program and version it is: what a formula was checked with.
    pub implementation: String,
}

impl Hello {
    /// Whether formulas on all of `views` can be asked of the program that says this.
    pub(crate) fn serves(&self, views: &[String]) -> bool {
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub input: Option<&'a RawValue>,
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
    /// Too deep or too long once parsed.
    TooComplex,
    /// It read a key that the map does not have.
    MissingKey,
    /// An overflow, or a division by zero.
    Arithmetic,
    /// It passed the bound of its cost or its time.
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
    /// The fields it reads (`resource.spec.vcpus`).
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

/// A result, against the formula it is said to be of.
pub(crate) trait Of {
    fn can_be_of(&self, formula: &str) -> bool;
}

impl Of for Failed {
    fn can_be_of(&self, formula: &str) -> bool {
        self.at
            .is_none_or(|at| at as usize <= formula.chars().count())
    }
}

impl Of for Evaluated {
    fn can_be_of(&self, formula: &str) -> bool {
        match self {
            Self::Truth(_) => true,
            Self::Failed(f) => f.can_be_of(formula),
        }
    }
}

impl Of for Checked {
    /// What it reads is written in it: no name is longer, nor are there more.
    fn can_be_of(&self, formula: &str) -> bool {
        let most = formula.len();
        match self {
            Self::Measured(m) => {
                let name = |n: &String| n.len() <= most && n.bytes().all(|b| b.is_ascii_graphic());
                m.names.len() <= most && m.names.iter().all(name)
            }
            Self::Failed(f) => f.can_be_of(formula),
        }
    }
}

/// A message, only as this version writes it: no other field, none left out or twice, no part as an
/// array of its fields. The error is not kept, as it can repeat what was sent.
pub(crate) fn decode<T: DeserializeOwned + Serialize>(body: &[u8]) -> Option<T> {
    let read: T = serde_json::from_slice(body).ok()?;
    let as_is: serde_json::Value = serde_json::from_slice(body).ok()?;
    (serde_json::to_value(&read).ok()? == as_is).then_some(read)
}

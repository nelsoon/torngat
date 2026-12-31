//! Custom constraints (#561): limits that an organization's administrator writes, each a formula in CEL
//! that must be true for an object of one kind to be made or changed.
//!
//! They stand beside the fixed limits of [`crate::constraints`] and are refused in the same way
//! ([`Violation`]). What a formula can read is in [`views`].
//!
//! Nothing here reads a formula as CEL: that is done in a program of its own. [`scan`] only bounds
//! the text before any parser gets it.
//!
//! They are written at `/v1/orgs/{org}/constraints/custom`, and stored together, in one record
//! ([`CustomConstraintsRecord`]). A create or a change that one is on passes when it is clearly true:
//! refused with [`Violation`]s when one is false, and with [`ConstraintFailed`] when none is and one
//! has no answer.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::constraints::Violation;
use crate::iam::present;
use crate::{Etag, Name};

mod record;
mod trial;
pub mod views;

pub use record::{
    CustomConstraintsRecord, LANGUAGE, MAX_RECORD_LEN, StoredCustomConstraint, Unwritable,
};
pub use trial::{
    ExistingObject, FormulaResult, Sample, SampleObject, SampleProject,
    TestCustomConstraintRequest, TestCustomConstraintResult, TrialError,
};

/// Longest formula, in bytes.
pub const MAX_EXPRESSION_LEN: usize = 1024;
/// Longest message, in characters.
pub const MAX_MESSAGE_CHARS: usize = 256;
/// Deepest nesting of brackets in a formula.
pub const MAX_NESTING: usize = 24;
/// Most operators, separators and opened brackets in a formula.
pub const MAX_OPERATORS: usize = 128;
/// Deepest and largest formula once parsed, as the formula program counts, which has the same bounds
/// (`formulas/internal/formula/language.go`).
pub const MAX_DEPTH: u32 = 32;
pub const MAX_NODES: u32 = 256;
/// Most custom constraints of an organization on one kind: all of them are looked at for one request.
pub const MAX_PER_KIND: usize = 8;
/// Most custom constraints of an organization.
pub const MAX_PER_ORGANIZATION: usize = 32;

/// What a custom constraint is on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConstrainedKind {
    Instance,
    Volume,
    /// An image of a project. The platform's are not concerned.
    Image,
    Network,
}

impl ConstrainedKind {
    pub const ALL: [Self; 4] = [Self::Instance, Self::Volume, Self::Image, Self::Network];
}

/// When a custom constraint is looked at.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ConstrainedMethod {
    Create,
    Update,
}

/// A custom constraint, as it is written. It is changed in one step ([`UpdateCustomConstraintRequest`]), so
/// that there is no moment without it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CustomConstraint {
    pub name: Name,
    pub kind: ConstrainedKind,
    pub on: BTreeSet<ConstrainedMethod>,
    /// The formula. The request passes when it is true.
    pub expression: String,
    /// What the person whose request is refused reads.
    pub message: String,
}

/// The body that makes a custom constraint. Its name is in the address. It is on what is made or changed
/// from then on: what exists stays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateCustomConstraintRequest {
    pub kind: ConstrainedKind,
    pub on: BTreeSet<ConstrainedMethod>,
    /// The formula, in CEL. The request passes when it is true.
    pub expression: String,
    /// What the person whose request is refused reads.
    pub message: String,
}

impl CreateCustomConstraintRequest {
    /// The limit it makes under `name`.
    pub fn named(self, name: Name) -> CustomConstraint {
        CustomConstraint {
            name,
            kind: self.kind,
            on: self.on,
            expression: self.expression,
            message: self.message,
        }
    }
}

/// The body that changes a custom constraint. What is left out stays as it is; `null` is refused. The
/// limit is there all along: as it was until the change is made, and as it is from then on. Its
/// `kind` does not change. The other fields may be sent as the limit has them: they change nothing,
/// and refuse the change if they are not.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct UpdateCustomConstraintRequest {
    /// The whole new list.
    #[cfg_attr(feature = "schema", schemars(with = "BTreeSet<ConstrainedMethod>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub on: Option<BTreeSet<ConstrainedMethod>>,
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub expression: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "String"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub message: Option<String>,
    /// Refuses the change when a custom constraint of the organization changed since this etag was read.
    #[cfg_attr(feature = "schema", schemars(with = "Etag"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub etag: Option<Etag>,
}

impl UpdateCustomConstraintRequest {
    /// As [`CustomConstraint::validate`], of what is there.
    pub fn validate(&self) -> Result<(), CustomConstraintError> {
        self.on.as_ref().map_or(Ok(()), check_on)?;
        self.expression.as_deref().map_or(Ok(()), scan)?;
        self.message.as_deref().map_or(Ok(()), check_message)
    }

    /// `limit` as it is after the change.
    pub fn applied_to(&self, limit: &CustomConstraint) -> CustomConstraint {
        let mut limit = limit.clone();
        if let Some(on) = &self.on {
            limit.on.clone_from(on);
        }
        if let Some(expression) = &self.expression {
            limit.expression.clone_from(expression);
        }
        if let Some(message) = &self.message {
            limit.message.clone_from(message);
        }
        limit
    }
}

/// A custom constraint, as it is answered. Who made or changed it is in the record alone: every member
/// reads this answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CustomConstraintView {
    pub name: Name,
    pub kind: ConstrainedKind,
    pub on: BTreeSet<ConstrainedMethod>,
    /// The formula, in CEL. The request passes when it is true.
    pub expression: String,
    /// What the person whose request is refused reads.
    pub message: String,
    /// Of all the custom constraints of the organization together: a change of another one makes it old.
    pub etag: Etag,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub update_time: OffsetDateTime,
}

/// What is wrong with a custom constraint. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum CustomConstraintError {
    #[error("on must name create, update or both")]
    On,
    #[error("expression must have between 1 and {MAX_EXPRESSION_LEN} bytes")]
    ExpressionLength,
    #[error(
        "expression has a character that is not allowed: outside a text one that no operator has \
         (a single = & or | too), or a control or hidden one other than a new line or a tab"
    )]
    ExpressionCharacter,
    #[error(
        "expression has a number that a letter touches: numbers are whole, in digits, with a \
         space before a word"
    )]
    ExpressionNumber,
    #[error(
        "expression has a text that is not closed on its line, or that a letter, a digit or \
         another quote touches, or with an escape other than \\\\ \\' \\\" \\n \\t: a text is \
         written '...' or \"...\""
    )]
    ExpressionText,
    #[error("expression has a bracket that is not opened or not closed")]
    ExpressionBrackets,
    #[error("expression has brackets nested more than {MAX_NESTING} deep")]
    ExpressionNesting,
    #[error("expression has more than {MAX_OPERATORS} operators, separators and opened brackets")]
    ExpressionOperators,
    #[error(
        "message must have between 1 and {MAX_MESSAGE_CHARS} characters, without control or \
         hidden ones"
    )]
    Message,
    #[error("an organization has at most {MAX_PER_KIND} custom constraints on one kind")]
    PerKind,
    #[error("two custom constraints have the same name")]
    NameTwice,
}

impl CustomConstraint {
    /// All that can be said of it without reading its formula as CEL.
    pub fn validate(&self) -> Result<(), CustomConstraintError> {
        check_on(&self.on)?;
        scan(&self.expression)?;
        check_message(&self.message)
    }

    /// The refusal of a request for which the formula is false.
    pub fn violation(&self, org: &Name) -> Violation {
        Violation {
            constraint: custom(&self.name),
            field: None,
            limit: None,
            message: Some(self.message.clone()),
            set_on: format!("orgs/{org}"),
        }
    }
}

fn check_on(on: &BTreeSet<ConstrainedMethod>) -> Result<(), CustomConstraintError> {
    if on.is_empty() {
        return Err(CustomConstraintError::On);
    }
    Ok(())
}

fn check_message(message: &str) -> Result<(), CustomConstraintError> {
    let fits = !message.trim().is_empty() && message.chars().count() <= MAX_MESSAGE_CHARS;
    if !fits || message.chars().any(crate::is_hidden) {
        return Err(CustomConstraintError::Message);
    }
    Ok(())
}

/// The name of a custom constraint in a refusal, which no fixed limit can have.
fn custom(name: &Name) -> String {
    format!("custom/{name}")
}

/// Checks all the custom constraints of an organization, each and together.
pub fn validate_all<'a>(
    limits: impl IntoIterator<Item = &'a CustomConstraint>,
) -> Result<(), CustomConstraintError> {
    // So many on each kind is never more than an organization may have in all.
    const { assert!(MAX_PER_KIND * ConstrainedKind::ALL.len() <= MAX_PER_ORGANIZATION) };
    let mut names = BTreeSet::new();
    let mut of_kind = BTreeMap::new();
    for limit in limits {
        limit.validate()?;
        if !names.insert(&limit.name) {
            return Err(CustomConstraintError::NameTwice);
        }
        let count = of_kind.entry(limit.kind).or_insert(0);
        *count += 1;
        if *count > MAX_PER_KIND {
            return Err(CustomConstraintError::PerKind);
        }
    }
    Ok(())
}

/// The `details` of a `400 CONSTRAINT_FAILED`: the custom constraints that gave no answer for the
/// request, which is refused for it. An administrator of the organization can delete them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConstraintFailed {
    pub failures: Vec<Failure>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Failure {
    /// The limit's name, as a violation gives it: `custom/<name>`.
    pub constraint: String,
    /// Where it is set: `orgs/<org>`.
    pub set_on: String,
}

impl Failure {
    /// Of the custom constraint `name` of `org`.
    pub fn new(name: &Name, org: &Name) -> Self {
        Self {
            constraint: custom(name),
            set_on: format!("orgs/{org}"),
        }
    }
}

/// Bounds a formula before any parser gets it: its length, how deep its brackets nest, and its
/// count of operators, separators and opened brackets, each of which a parser may answer with one
/// more call or allocation. What is in a text or a comment is not counted.
///
/// The count is worth something only if a parser finds the same texts and words. So what CEL reads
/// in a way of its own is refused here, though it is CEL: texts with a prefix (`r'..'`, `b'..'`) or
/// in triple quotes, escapes other than `\\ \' \" \n \t`, names in backticks, and numbers that a
/// letter follows (`0x1f`, `1u`, `1e5`). So is, outside a text or a comment, any character that CEL
/// does not have there, as its reader goes on after it: `$`, a letter that is not ASCII, a single
/// `=`, `&` or `|`.
///
/// A formula that passes may still be no CEL.
pub fn scan(expression: &str) -> Result<(), CustomConstraintError> {
    if expression.trim().is_empty() || expression.len() > MAX_EXPRESSION_LEN {
        return Err(CustomConstraintError::ExpressionLength);
    }
    let shown = |c| matches!(c, '\n' | '\t') || !crate::is_hidden(c);
    if !expression.chars().all(shown) {
        return Err(CustomConstraintError::ExpressionCharacter);
    }
    let (mut depth, mut operators) = (0, 0);
    let mut before = ' ';
    let mut rest = expression.chars().peekable();
    while let Some(c) = rest.next() {
        let next = rest.peek().copied();
        match c {
            '\'' | '"' => {
                let closed = !is_word(before) && skip_text(&mut rest, c);
                if !closed || matches!(rest.peek(), Some('\'' | '"')) {
                    return Err(CustomConstraintError::ExpressionText);
                }
            }
            '0'..='9' if !is_word(before) => {
                while rest.next_if(char::is_ascii_digit).is_some() {}
                if rest.peek().copied().is_some_and(is_word) {
                    return Err(CustomConstraintError::ExpressionNumber);
                }
            }
            '/' if next == Some('/') => {
                rest.by_ref().find(|&c| c == '\n');
            }
            '(' | '[' | '{' => {
                depth += 1;
                operators += 1;
            }
            ')' | ']' | '}' => {
                if depth == 0 {
                    return Err(CustomConstraintError::ExpressionBrackets);
                }
                depth -= 1;
            }
            // `in`, if it is the whole word.
            'i' if !is_word(before) && next == Some('n') => {
                let after = rest.clone().nth(1);
                operators += usize::from(!after.is_some_and(is_word));
            }
            // An operator of two characters is one.
            '=' | '!' | '<' | '>' if next == Some('=') => {
                rest.next();
                operators += 1;
            }
            '&' | '|' if next == Some(c) => {
                rest.next();
                operators += 1;
            }
            '!' | '<' | '>' | '+' | '-' | '*' | '/' | '%' | '.' | ',' | ':' | '?' => operators += 1,
            c if is_word(c) || matches!(c, ' ' | '\n' | '\t') => {}
            // No CEL. Its reader goes on after such a character, and may skip the next one too, which
            // can be the quote that opens a text.
            _ => return Err(CustomConstraintError::ExpressionCharacter),
        }
        if depth > MAX_NESTING {
            return Err(CustomConstraintError::ExpressionNesting);
        }
        if operators > MAX_OPERATORS {
            return Err(CustomConstraintError::ExpressionOperators);
        }
        before = c;
    }
    if depth != 0 {
        return Err(CustomConstraintError::ExpressionBrackets);
    }
    Ok(())
}

fn is_word(c: char) -> bool {
    c.is_ascii_alphanumeric() || c == '_'
}

/// Goes past the text that `quote` opened; `false` if it is not closed on its line.
fn skip_text(rest: &mut impl Iterator<Item = char>, quote: char) -> bool {
    while let Some(c) = rest.next() {
        match c {
            '\n' => return false,
            '\\' if !matches!(rest.next(), Some('\\' | '\'' | '"' | 'n' | 't')) => return false,
            c if c == quote => return true,
            _ => {}
        }
    }
    false
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn limit(name: &str, kind: ConstrainedKind) -> CustomConstraint {
        CustomConstraint {
            name: Name::new(name).unwrap(),
            kind,
            on: BTreeSet::from([ConstrainedMethod::Create, ConstrainedMethod::Update]),
            expression: "resource.spec.vcpus <= 8".into(),
            message: "At most 8 vCPUs.".into(),
        }
    }

    #[test]
    fn a_custom_constraint_known_answer() {
        let known = json!({
            "name": "prod-size",
            "kind": "instance",
            "on": ["create", "update"],
            "expression": "resource.spec.vcpus <= 8",
            "message": "At most 8 vCPUs.",
        });
        let prod = limit("prod-size", ConstrainedKind::Instance);
        assert_eq!(serde_json::to_value(&prod).unwrap(), known);
        let read = |v| serde_json::from_value::<CustomConstraint>(v);
        assert_eq!(read(known.clone()).unwrap(), prod);
        assert_eq!(prod.validate(), Ok(()));
        for (field, bad) in [
            ("more", json!(1)),
            ("kind", json!("node")),
            ("on", json!(["delete"])),
            ("name", json!("Prod")),
        ] {
            let mut v = known.clone();
            v[field] = bad;
            assert!(read(v).is_err(), "{field}");
        }
        for field in ["name", "kind", "on", "expression", "message"] {
            let mut v = known.clone();
            v.as_object_mut().unwrap().remove(field);
            assert!(read(v).is_err(), "{field}");
        }
        let kinds = serde_json::to_value(ConstrainedKind::ALL).unwrap();
        assert_eq!(kinds, json!(["instance", "volume", "image", "network"]));
    }

    /// The details of the two refusals, as clients parse them.
    #[test]
    fn a_custom_constraint_s_refusals_known_answer() {
        let acme = Name::new("acme").unwrap();
        let prod = limit("prod-size", ConstrainedKind::Instance);
        assert_eq!(
            serde_json::to_value(prod.violation(&acme)).unwrap(),
            json!({
                "constraint": "custom/prod-size",
                "message": "At most 8 vCPUs.",
                "set_on": "orgs/acme",
            })
        );
        let failed = ConstraintFailed {
            failures: vec![Failure::new(&prod.name, &acme)],
        };
        assert_eq!(
            serde_json::to_value(failed).unwrap(),
            json!({"failures": [{"constraint": "custom/prod-size", "set_on": "orgs/acme"}]})
        );
    }

    #[test]
    fn a_message_is_plain_text_within_its_bound() {
        let said = |message: String| {
            let limit = CustomConstraint {
                message,
                ..limit("a", ConstrainedKind::Volume)
            };
            limit.validate()
        };
        // Characters, not bytes.
        assert_eq!(said("é".repeat(MAX_MESSAGE_CHARS)), Ok(()));
        for bad in [
            "é".repeat(MAX_MESSAGE_CHARS + 1),
            String::new(),
            "  ".into(),
            "two\nlines".into(),
            "turned \u{202E}round".into(),
        ] {
            assert_eq!(
                said(bad.clone()),
                Err(CustomConstraintError::Message),
                "{bad:?}"
            );
        }
        let never = CustomConstraint {
            on: BTreeSet::new(),
            ..limit("a", ConstrainedKind::Volume)
        };
        assert_eq!(never.validate(), Err(CustomConstraintError::On));
    }

    /// What makes a limit is the whole of it but its name, which the request's address has; what
    /// changes one says only what changes, and never its kind.
    #[test]
    fn the_requests_for_a_custom_constraint_known_answer() {
        let prod = limit("prod-size", ConstrainedKind::Instance);
        let mut body = serde_json::to_value(&prod).unwrap();
        body.as_object_mut().unwrap().remove("name");
        let make = |v| serde_json::from_value::<CreateCustomConstraintRequest>(v);
        assert_eq!(make(body.clone()).unwrap().named(prod.name.clone()), prod);
        body["name"] = json!("other");
        assert!(make(body).is_err());

        let change = |v| serde_json::from_value::<UpdateCustomConstraintRequest>(v);
        let nothing = change(json!({})).unwrap();
        assert_eq!(
            (nothing.validate(), nothing.applied_to(&prod)),
            (Ok(()), prod.clone())
        );
        let every = json!({"on": ["update"], "expression": "false", "message": "No.", "etag": "a"});
        let every = change(every).unwrap();
        assert_eq!(every.validate(), Ok(()));
        let changed = CustomConstraint {
            on: BTreeSet::from([ConstrainedMethod::Update]),
            expression: "false".into(),
            message: "No.".into(),
            ..prod.clone()
        };
        assert_eq!(every.applied_to(&prod), changed);
        for (field, bad, refused) in [
            ("on", json!([]), CustomConstraintError::On),
            (
                "expression",
                json!("("),
                CustomConstraintError::ExpressionBrackets,
            ),
            ("message", json!(" "), CustomConstraintError::Message),
        ] {
            let asked = change(json!({ field: bad })).unwrap();
            assert_eq!(asked.validate(), Err(refused));
            assert_eq!(asked.applied_to(&prod).validate(), Err(refused));
            assert!(change(json!({ field: null })).is_err(), "{field}");
        }
        for field in ["kind", "name", "language"] {
            assert!(change(json!({ field: "instance" })).is_err(), "{field}");
        }
    }

    /// The program that runs the formulas has the bounds in its own words.
    #[test]
    fn the_formula_program_has_the_same_bounds() {
        let language = include_str!("../../formulas/internal/formula/language.go");
        for (name, bound) in [
            ("MaxBytes", MAX_EXPRESSION_LEN),
            ("MaxDepth", MAX_DEPTH as usize),
            ("MaxNodes", MAX_NODES as usize),
        ] {
            let line = format!("\t{name} = {bound}");
            assert!(language.lines().any(|l| l == line), "{line}");
        }
    }

    #[test]
    fn an_organization_has_so_many_custom_constraints() {
        let mut all = Vec::new();
        for kind in ConstrainedKind::ALL {
            for i in 0..MAX_PER_KIND {
                all.push(limit(&format!("{kind:?}{i}").to_lowercase(), kind));
            }
        }
        assert_eq!(all.len(), MAX_PER_ORGANIZATION);
        assert_eq!(validate_all(&all), Ok(()));
        all.push(limit("more", ConstrainedKind::Image));
        assert_eq!(validate_all(&all), Err(CustomConstraintError::PerKind));
        let twice = [
            limit("a", ConstrainedKind::Image),
            limit("a", ConstrainedKind::Volume),
        ];
        assert_eq!(validate_all(&twice), Err(CustomConstraintError::NameTwice));
        let mut bad = limit("a", ConstrainedKind::Image);
        bad.expression = "(".into();
        assert_eq!(
            validate_all(&[bad]),
            Err(CustomConstraintError::ExpressionBrackets)
        );
    }

    #[test]
    fn formulas_that_people_write_pass_the_scan() {
        for good in [
            "!('env' in project.tags && project.tags['env'] == 'prod') || resource.spec.vcpus <= 8",
            "resource.spec.vcpus <= old.spec.vcpus || resource.spec.vcpus <= 8",
            "resource.spec.source.host in ['images.example', \"mirror.example\"]",
            "resource.labels['team'] != '' // (((( it's said here\n\t&& true",
            r"resource.name != 'it\'s ((((' ",
            r#"'\\ \' \" \n \t é' != "" // é `r'' 0x1f"#,
            "size(resource.spec.disks) <= 2 && a1b in [10, 200]",
            "!a||b!=c ? 1>=2 : {'k': -1 + 2 * 3 / 4 % 5}['k'] < 6 && 7 > .5 && d_e == null",
            "resource.spec.disks.all(d, d.volume.startsWith('data-'))",
        ] {
            assert_eq!(scan(good), Ok(()), "{good}");
        }
    }

    /// Every bound at its value and one past it.
    #[test]
    fn a_formula_past_a_bound_is_refused_before_any_parser() {
        use CustomConstraintError::{ExpressionLength, ExpressionNesting, ExpressionOperators};
        type Make = fn(usize) -> String;
        let cases: [(Make, usize, CustomConstraintError); 8] = [
            (
                |n| format!("'{}'", "a".repeat(n - 2)),
                MAX_EXPRESSION_LEN,
                ExpressionLength,
            ),
            // Bytes, not characters: 511 of two bytes and the quotes are at the bound.
            (|n| format!("'{}'", "é".repeat(n)), 511, ExpressionLength),
            (
                |n| format!("{}1{}", "(".repeat(n), ")".repeat(n)),
                MAX_NESTING,
                ExpressionNesting,
            ),
            (
                |n| format!("1{}", "+1".repeat(n)),
                MAX_OPERATORS,
                ExpressionOperators,
            ),
            (
                |n| format!("1{}", " in 1".repeat(n)),
                MAX_OPERATORS,
                ExpressionOperators,
            ),
            (
                |n| format!("a{}", "&&a".repeat(n)),
                MAX_OPERATORS,
                ExpressionOperators,
            ),
            (
                |n| format!("{}a", "!".repeat(n)),
                MAX_OPERATORS,
                ExpressionOperators,
            ),
            // Brackets one after the other do not nest, and count.
            (
                |n| format!("a{}", "[0]".repeat(n)),
                MAX_OPERATORS,
                ExpressionOperators,
            ),
        ];
        for (make, bound, refused) in cases {
            assert_eq!(scan(&make(bound)), Ok(()), "{}", make(bound));
            assert_eq!(scan(&make(bound + 1)), Err(refused), "{}", make(bound + 1));
        }
        for empty in ["", " \n"] {
            assert_eq!(scan(empty), Err(ExpressionLength));
        }
    }

    /// Text cannot hide brackets, nor close some that it did not open.
    #[test]
    fn a_formula_cannot_hide_its_brackets_from_the_scan() {
        let half = "(".repeat(MAX_NESTING - 1);
        for closes in ["'))))'", "\"))))\"", r"'\'))))'", "// ))))\n1"] {
            let e = format!("{half}{closes} + {half}1");
            assert_eq!(
                scan(&e),
                Err(CustomConstraintError::ExpressionNesting),
                "{e}"
            );
        }
        for (bad, refused) in [
            ("x(1,", CustomConstraintError::ExpressionBrackets),
            ("1)", CustomConstraintError::ExpressionBrackets),
            (r"r'\' == '('", CustomConstraintError::ExpressionText),
            ("b'a'", CustomConstraintError::ExpressionText),
            ("'''a'''", CustomConstraintError::ExpressionText),
            (r#""""a""""#, CustomConstraintError::ExpressionText),
            ("'a", CustomConstraintError::ExpressionText),
            ("'a\nb'", CustomConstraintError::ExpressionText),
            ("'a\\\nb'", CustomConstraintError::ExpressionText),
            (r"'a\'", CustomConstraintError::ExpressionText),
            (r"'\x28'", CustomConstraintError::ExpressionText),
            ("0x1f", CustomConstraintError::ExpressionNumber),
            ("1u", CustomConstraintError::ExpressionNumber),
            ("1e5", CustomConstraintError::ExpressionNumber),
            ("1_0", CustomConstraintError::ExpressionNumber),
            ("a.`b`", CustomConstraintError::ExpressionCharacter),
            ("a = 1", CustomConstraintError::ExpressionCharacter),
            ("a === 1", CustomConstraintError::ExpressionCharacter),
            ("a & b", CustomConstraintError::ExpressionCharacter),
            ("a | b", CustomConstraintError::ExpressionCharacter),
            ("a &&& b", CustomConstraintError::ExpressionCharacter),
            ("$a", CustomConstraintError::ExpressionCharacter),
            (r"a\b", CustomConstraintError::ExpressionCharacter),
            ("a;b", CustomConstraintError::ExpressionCharacter),
            ("1\u{a0}< 2", CustomConstraintError::ExpressionCharacter),
            ("1 // a\rb", CustomConstraintError::ExpressionCharacter),
            ("'\u{202E}'", CustomConstraintError::ExpressionCharacter),
        ] {
            assert_eq!(scan(bad), Err(refused), "{bad:?}");
        }
    }

    /// Texts within the length in which CEL's own lexer finds hundreds of brackets, `+` or `in`,
    /// where a scan that reads escapes, backticks, numbers or other letters otherwise finds few.
    /// CEL's reader goes on after a character that it has no word for, so all of them are refused:
    /// what is not in the lists here is.
    #[test]
    fn a_character_that_cel_does_not_have_is_refused() {
        let ascii = (0..=127_u8).map(char::from);
        for c in ascii.chain(['\u{e9}', '\u{3b1}', '\u{ff08}', '\u{a0}', '\u{1f600}']) {
            let taken = c.is_ascii_alphanumeric() || "_ \n\t!<>+-*/%.,:?".contains(c);
            assert_eq!(scan(&format!("a {c} b")).is_ok(), taken, "{c:?}");
            if !taken {
                let hidden = format!("{c}//{}1{}", "(".repeat(40), ")".repeat(40));
                assert!(scan(&hidden).is_err(), "{c:?}");
            }
        }
        for whole in ["==", "!=", "<=", ">=", "&&", "||"] {
            assert_eq!(scan(&format!("a {whole} b")), Ok(()), "{whole}");
        }
    }

    #[test]
    fn a_formula_that_cel_reads_otherwise_is_refused() {
        use CustomConstraintError::{ExpressionCharacter, ExpressionNumber, ExpressionText};
        let nested = |n| format!("{}1{}", "(".repeat(n), ")".repeat(n));
        for (bad, refused) in [
            (format!(r"'\q{}'", "(".repeat(1000)), ExpressionText),
            (format!(r"'\q{} // '", nested(400)), ExpressionText),
            (format!(r"'\q 1{} // '", "+1".repeat(500)), ExpressionText),
            (format!("m.`//`{}", "+1".repeat(508)), ExpressionCharacter),
            (format!("m.`//`+{}", nested(240)), ExpressionCharacter),
            (format!("1{}", "in 1".repeat(255)), ExpressionNumber),
            (format!("0x1in 1{}", "in 1".repeat(200)), ExpressionNumber),
            (format!("1.0in 1{}", "in 1".repeat(200)), ExpressionNumber),
            (format!("1{}", " éin 1".repeat(140)), ExpressionCharacter),
            (format!("=//{}", nested(40)), ExpressionCharacter),
            (
                format!("&//null{}", " in 1".repeat(129)),
                ExpressionCharacter,
            ),
            (format!("=!=//=a{}", "&&a".repeat(141)), ExpressionCharacter),
            (format!("|'{} // '", nested(40)), ExpressionCharacter),
        ] {
            assert!(bad.len() <= MAX_EXPRESSION_LEN, "{}", bad.len());
            assert_eq!(scan(&bad), Err(refused), "{bad}");
        }
    }
}

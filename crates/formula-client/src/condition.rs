//! What the formula of a condition can read: the view `condition/1`, the tags of the node that is asked
//! about and the time. The view of a limit is in `torngat_api::custom_constraint::views`.
//!
//! A formula can compare a tag with exact values only, and ask whether it is there, so the program tells
//! every key and value that it names ([`crate::MeasuredCondition::tags`]). Whoever asks for answers
//! gives the values of those keys alone, and for a value that is no longer the one that the formula
//! means, a text that no tag can have.
//!
//! The program knows the view from `formulas/conditions/views/`, whose file is [`declaration`]; a test
//! fails when it is stale.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_api::Name;

/// The name of the view: `FormulaEnv::Condition1` of `crates/iam`.
pub(crate) const VIEW: &str = "condition/1";

pub(crate) fn declaration() -> Value {
    json!({"view": VIEW, "fields": {
        "resource": {"object": {"tags": "tags"}},
        "request": {"object": {"time": "time"}},
    }})
}

#[derive(Serialize)]
struct Resource<'a> {
    tags: &'a BTreeMap<Name, String>,
}

#[derive(Serialize)]
struct Asked {
    #[serde(with = "time::serde::rfc3339")]
    time: OffsetDateTime,
}

/// The input of a request, in the fields of [`declaration`].
#[derive(Serialize)]
pub(crate) struct Input<'a> {
    resource: Resource<'a>,
    request: Asked,
}

impl<'a> Input<'a> {
    pub fn new(tags: &'a BTreeMap<Name, String>, time: OffsetDateTime) -> Self {
        Self {
            resource: Resource { tags },
            request: Asked { time },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A condition cannot read who asks. That a person is never told "denied" when some groups of theirs would
    /// be allowed rests on it (`Access::DependsOnGroups` of `crates/iam`): whoever adds a field about the
    /// caller here looks at that first.
    #[test]
    fn a_condition_reads_the_tags_and_the_time_alone() {
        let fields = json!({
            "resource": {"object": {"tags": "tags"}},
            "request": {"object": {"time": "time"}},
        });
        assert_eq!(declaration()["fields"], fields);
    }

    #[test]
    fn the_file_of_the_view_of_conditions_is_not_stale() {
        let file = include_str!("../../../formulas/conditions/views/condition-1.json");
        assert_eq!(file, format!("{:#}\n", declaration()));
    }
}

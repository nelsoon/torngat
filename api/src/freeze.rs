//! The operator's freeze of an organization or a project (`/v1/platform/freezes`), and what is asked
//! to make and to lift one. While a freeze is on it, the instances in it are stopped and none
//! starts; nothing is deleted, and what the customer asked for is not changed.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Name;

/// Longest reason, and longest note, in bytes.
pub const MAX_REASON_BYTES: usize = 500;

/// What a freeze does now.
pub const ENFORCED: [&str; 1] = ["nodes are told to stop its instances, and none starts"];

/// What a freeze does not refuse yet: the customer can still do it.
pub const NOT_ENFORCED_YET: [&str; 2] = ["changes", "deletes"];

/// How far a freeze goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreezeLevel {
    /// The instances are stopped, and none starts.
    Stopped,
}

/// Whether the customer may delete what is in what is frozen. Not refused yet
/// ([`NOT_ENFORCED_YET`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreezeDeletes {
    #[default]
    Refused,
}

/// Body of `POST /v1/platform/freezes`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewFreeze {
    pub organization: Name,
    /// A project of it; without one, the whole organization is frozen.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    pub level: FreezeLevel,
    /// Nothing refuses a delete yet: [`NOT_ENFORCED_YET`].
    #[serde(default)]
    pub deletes: FreezeDeletes,
    /// Why. The customer reads it.
    pub reason: String,
    /// For the operator alone, a ticket's number for example. The customer never reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Body of `POST /v1/platform/freezes/{id}:lift`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiftFreeze {
    /// Why. For the operator.
    pub reason: String,
}

/// Body of `POST /v1/platform/freezes:lift`: the freeze on an organization, or on a project, whose
/// record cannot be read, so that it has no id to name it by. One that can be read is refused: a
/// lift sent again must not end a later freeze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LiftFreezeOf {
    pub organization: Name,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    /// Why. For the operator.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error(
    "{0} must be 1 to {MAX_REASON_BYTES} bytes, not blank, without control or hidden characters"
)]
pub struct FreezeError(&'static str);

fn validate_text(what: &'static str, text: &str) -> Result<(), FreezeError> {
    let ok = !text.trim().is_empty()
        && text.len() <= MAX_REASON_BYTES
        && !text.chars().any(crate::is_hidden);
    ok.then_some(()).ok_or(FreezeError(what))
}

impl NewFreeze {
    pub fn validate(&self) -> Result<(), FreezeError> {
        validate_text("reason", &self.reason)?;
        self.note
            .as_ref()
            .map_or(Ok(()), |n| validate_text("note", n))
    }
}

impl LiftFreeze {
    pub fn validate(&self) -> Result<(), FreezeError> {
        validate_text("reason", &self.reason)
    }
}

impl LiftFreezeOf {
    pub fn validate(&self) -> Result<(), FreezeError> {
        validate_text("reason", &self.reason)
    }
}

/// A freeze, as the operator reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Freeze {
    pub organization: Name,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    /// The freeze's own id. Absent when its record cannot be read, as every other optional field
    /// is then: it freezes all the same, and is lifted by the names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    /// The `metadata.uid` of the organization or project it was made for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_uid: Option<Uuid>,
    pub level: FreezeLevel,
    /// What was asked for, not what is refused: that is in `not_enforced_yet`.
    pub deletes: FreezeDeletes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who froze it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub time: Option<OffsetDateTime>,
    /// Absent while it is in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifted: Option<Lifted>,
    /// [`ENFORCED`].
    pub enforced: Vec<String>,
    /// [`NOT_ENFORCED_YET`].
    pub not_enforced_yet: Vec<String>,
    /// Where its instances are. Not in a list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instances: Option<FrozenInstances>,
}

/// The end of a freeze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Lifted {
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub reason: String,
}

/// The instances under a freeze, as their nodes last reported them. A node cut off from the
/// controllers, or with an agent of an earlier version, keeps running them and reports nothing: only
/// `not_reported_stopped` says that it may.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FrozenInstances {
    pub total: u64,
    /// On no node: none starts.
    pub not_placed: u64,
    /// On a node that last reported them stopped.
    pub reported_stopped: u64,
    /// On a node that has not reported them stopped: they may still run.
    pub not_reported_stopped: u64,
    /// The nodes of those, by name.
    pub nodes: Vec<Name>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use serde_json::{Value, json};

    use super::*;

    fn new(change: impl FnOnce(&mut Value)) -> Result<NewFreeze, serde_json::Error> {
        let mut v = json!({"organization": "acme", "project": "web", "level": "stopped",
            "reason": "unpaid", "note": "T-1"});
        change(&mut v);
        serde_json::from_value(v)
    }

    /// Only a freeze that stops, and refuses deletes, can be asked for; nothing unknown is taken.
    #[test]
    fn only_what_a_freeze_does_can_be_asked_for() {
        assert!(new(|_| {}).unwrap().validate().is_ok());
        assert!(new(|v| v["deletes"] = json!("refused")).is_ok());
        for (field, value) in [
            ("level", json!("network")),
            ("level", json!("changes")),
            ("level", Value::Null),
            ("deletes", json!("allowed")),
            ("project", json!("../x")),
            ("more", json!(1)),
        ] {
            assert!(
                new(|v| v[field] = value.clone()).is_err(),
                "{field}: {value}"
            );
        }
    }

    /// The customer reads the reason: a text of its length and nothing hidden in it.
    #[test]
    fn a_reason_is_a_text_that_can_be_shown() {
        let long = "x".repeat(MAX_REASON_BYTES);
        let lift = |reason: &str| {
            let reason = reason.to_owned();
            LiftFreeze { reason }.validate()
        };
        assert!(lift(&long).is_ok());
        for bad in ["", "  ", "a\nb", "a\u{202e}b", &format!("{long}x")] {
            assert!(lift(bad).is_err(), "{bad:?}");
            for field in ["reason", "note"] {
                let asked = new(|v| v[field] = json!(bad)).unwrap();
                assert!(asked.validate().is_err(), "{field} {bad:?}");
            }
        }
    }
}

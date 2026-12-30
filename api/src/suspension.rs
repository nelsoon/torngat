//! The operator's suspension of an organization or a project (`/v1/platform/suspensions`), and what is asked
//! to make, change and resume one. While a suspension is on it, the customer changes nothing in it, and, at
//! the level `stopped`, the instances in it are stopped and none starts. A suspension deletes nothing, and
//! what the customer asked for is not changed.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::iam::present;
use crate::{Etag, Name};

/// Longest reason, and longest note, in bytes.
pub const MAX_REASON_BYTES: usize = 500;

/// Most times that one suspension is changed.
pub const MAX_CHANGES: usize = 16;

/// What a suspension that stops does while it refuses deletes.
pub const ENFORCED: [&str; 3] = [
    "nodes are told to stop its instances, and none starts",
    "changes and deletes are refused; an identity provider and a service account can still be \
     disabled, and a key of a service account removed",
    "an instance that was being deleted stays until the suspension ends or allows deletes",
];

/// What a suspension that stops does while it allows deletes.
pub const ENFORCED_BUT_DELETES: [&str; 3] = [
    ENFORCED[0],
    "changes are refused; an identity provider and a service account can still be \
     disabled, and a key of a service account removed",
    "what is in it can be deleted, with its disks, unless another suspension on it refuses; what is \
     suspended itself cannot",
];

/// What a suspension that refuses changes alone does with the instances, in place of the first of
/// [`ENFORCED`].
pub const INSTANCES_RUN: &str = "its instances run, and those that should run are started; what is \
    inside them can still change";

/// What a suspension does not refuse yet: the customer can still do it. Nothing now.
pub const NOT_ENFORCED_YET: [&str; 0] = [];

/// How far a suspension goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SuspensionLevel {
    /// The customer's changes are refused, and the instances run as without it.
    Changes,
    /// As `changes`, and the instances are stopped, and none starts.
    Stopped,
}

/// Whether the customer may delete what is in what is suspended.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SuspensionDeletes {
    #[default]
    Refused,
    /// What is in it, not the organization or project suspended itself.
    Allowed,
}

/// Body of `POST /v1/platform/suspensions`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "CreateSuspensionRequest"))]
#[serde(deny_unknown_fields)]
pub struct NewSuspension {
    pub organization: Name,
    /// A project of it; without one, the whole organization is suspended.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    pub level: SuspensionLevel,
    #[serde(default)]
    pub deletes: SuspensionDeletes,
    /// Why. The customer reads it.
    pub reason: String,
    /// For the operator alone, a ticket's number for example. The customer never reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Body of `PATCH /v1/platform/suspensions/{id}`: the suspension says this from then on. One that says it
/// already is not changed. What is left out stays as it is, and `null` is refused; one of `level` and
/// `deletes` must be there. The other fields of a [`Suspension`] may be sent as it has them: they change
/// nothing, and refuse the change if they are not.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ChangeSuspension {
    #[cfg_attr(feature = "schema", schemars(with = "SuspensionLevel"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub level: Option<SuspensionLevel>,
    #[cfg_attr(feature = "schema", schemars(with = "SuspensionDeletes"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub deletes: Option<SuspensionDeletes>,
    /// Why. For the operator: the customer goes on reading the suspension's own.
    pub reason: String,
    /// If given, the suspension must still be as it was read with this etag.
    #[cfg_attr(feature = "schema", schemars(with = "Etag"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub etag: Option<Etag>,
}

/// Body of `POST /v1/platform/suspensions/{id}:resume`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ResumeRequest {
    /// Why. For the operator.
    pub reason: String,
}

/// Body of `POST /v1/platform/suspensions:resume`: the suspension on an organization, or on a project, whose
/// record cannot be read, so that it has no id to name it by. One that can be read is refused: a
/// resume sent again must not end a later suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "ResumeUnreadableRequest"))]
#[serde(deny_unknown_fields)]
pub struct ResumeSuspensionOf {
    pub organization: Name,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    /// Why. For the operator.
    pub reason: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SuspensionError {
    #[error(
        "{0} must be 1 to {MAX_REASON_BYTES} bytes, not blank, without control or hidden characters"
    )]
    Text(&'static str),
    #[error("nothing to change: give level, deletes or both")]
    NoChange,
}

fn validate_text(what: &'static str, text: &str) -> Result<(), SuspensionError> {
    let ok = !text.trim().is_empty()
        && text.len() <= MAX_REASON_BYTES
        && !text.chars().any(crate::is_hidden);
    ok.then_some(()).ok_or(SuspensionError::Text(what))
}

impl NewSuspension {
    pub fn validate(&self) -> Result<(), SuspensionError> {
        validate_text("reason", &self.reason)?;
        self.note
            .as_ref()
            .map_or(Ok(()), |n| validate_text("note", n))
    }
}

impl ChangeSuspension {
    pub fn validate(&self) -> Result<(), SuspensionError> {
        if self.level.is_none() && self.deletes.is_none() {
            return Err(SuspensionError::NoChange);
        }
        validate_text("reason", &self.reason)
    }
}

impl ResumeRequest {
    pub fn validate(&self) -> Result<(), SuspensionError> {
        validate_text("reason", &self.reason)
    }
}

impl ResumeSuspensionOf {
    pub fn validate(&self) -> Result<(), SuspensionError> {
        validate_text("reason", &self.reason)
    }
}

/// A suspension, as the operator reads it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Suspension {
    pub organization: Name,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<Name>,
    /// The suspension's own id. Absent when its record cannot be read, as every other optional field
    /// is then: it suspends all the same, and is resumed by the names.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub uid: Option<Uuid>,
    /// The `metadata.uid` of the organization or project it was made for.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object_uid: Option<Uuid>,
    pub level: SuspensionLevel,
    pub deletes: SuspensionDeletes,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    /// Who suspended it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub by: Option<String>,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub time: Option<OffsetDateTime>,
    /// Its later changes, the first one first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<SuspensionChange>,
    /// For a change of it. Absent once it is resumed.
    ///
    /// [`ChangeSuspension::etag`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
    /// Absent while it is in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resumed: Option<Resumed>,
    /// What the suspension does, in words.
    ///
    /// [`SuspensionTerms::enforced`].
    pub enforced: Vec<String>,
    /// What the suspension does not refuse yet, in words.
    ///
    /// [`NOT_ENFORCED_YET`].
    pub not_enforced_yet: Vec<String>,
    /// Where its instances are. Not in a list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instances: Option<SuspendedInstances>,
}

/// A change of a suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SuspensionChange {
    pub by: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub reason: String,
    pub from: SuspensionTerms,
    pub to: SuspensionTerms,
}

/// What a suspension says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SuspensionTerms {
    pub level: SuspensionLevel,
    pub deletes: SuspensionDeletes,
}

impl SuspensionTerms {
    /// What a suspension that says so does.
    pub const fn enforced(self) -> [&'static str; 3] {
        let [stopped, changes, deletes] = match self.deletes {
            SuspensionDeletes::Refused => ENFORCED,
            SuspensionDeletes::Allowed => ENFORCED_BUT_DELETES,
        };
        match self.level {
            SuspensionLevel::Changes => [INSTANCES_RUN, changes, deletes],
            SuspensionLevel::Stopped => [stopped, changes, deletes],
        }
    }
}

/// The end of a suspension.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Resumed {
    pub by: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub reason: String,
}

/// The instances under a suspension, as their nodes last reported them. A node cut off from the
/// controllers keeps running them and reports nothing: only `not_reported_stopped` says that it may.
///
/// So does one with an agent of an earlier version.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SuspendedInstances {
    pub total: u64,
    /// On no node. At the level `stopped` none starts; at `changes` one that should run does.
    pub not_placed: u64,
    /// On a node that last reported them stopped.
    pub reported_stopped: u64,
    /// On a node that has not reported them stopped: they may still run, and at `changes` they are
    /// meant to.
    pub not_reported_stopped: u64,
    /// The nodes of those, by name.
    pub nodes: Vec<Name>,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use serde_json::{Value, json};

    use super::*;

    fn new(change: impl FnOnce(&mut Value)) -> Result<NewSuspension, serde_json::Error> {
        let mut v = json!({"organization": "acme", "project": "web", "level": "stopped",
            "reason": "unpaid", "note": "T-1"});
        change(&mut v);
        serde_json::from_value(v)
    }

    /// A suspension refuses changes, or stops the instances too, and it refuses deletes unless it is told
    /// to allow them; nothing unknown is taken.
    #[test]
    fn only_what_a_suspension_does_can_be_asked_for() {
        assert!(new(|_| {}).unwrap().validate().is_ok());
        assert_eq!(new(|_| {}).unwrap().deletes, SuspensionDeletes::Refused);
        assert!(new(|v| v["deletes"] = json!("refused")).is_ok());
        let allowed = new(|v| v["deletes"] = json!("allowed")).unwrap();
        assert_eq!(allowed.deletes, SuspensionDeletes::Allowed);
        let changes = new(|v| v["level"] = json!("changes")).unwrap();
        assert_eq!(changes.level, SuspensionLevel::Changes);
        for (field, value) in [
            ("level", json!("network")),
            ("level", json!("Changes")),
            ("level", Value::Null),
            ("deletes", json!("all")),
            ("deletes", Value::Null),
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
        let resume = |reason: &str| {
            let reason = reason.to_owned();
            ResumeRequest { reason }.validate()
        };
        let change = |reason: &str| {
            ChangeSuspension {
                level: None,
                deletes: Some(SuspensionDeletes::Allowed),
                reason: reason.to_owned(),
                etag: None,
            }
            .validate()
        };
        assert!(resume(&long).is_ok() && change(&long).is_ok());
        for bad in ["", "  ", "a\nb", "a\u{202e}b", &format!("{long}x")] {
            assert!(resume(bad).is_err() && change(bad).is_err(), "{bad:?}");
            for field in ["reason", "note"] {
                let asked = new(|v| v[field] = json!(bad)).unwrap();
                assert!(asked.validate().is_err(), "{field} {bad:?}");
            }
        }
    }

    /// A change says the level, whether deletes are allowed, or both.
    #[test]
    fn a_change_of_a_suspension_changes_something() {
        let change = |v: Value| {
            serde_json::from_value::<ChangeSuspension>(v)
                .unwrap()
                .validate()
        };
        for asked in [
            json!({"level": "changes", "reason": "x"}),
            json!({"deletes": "allowed", "reason": "x"}),
            json!({"level": "stopped", "deletes": "refused", "reason": "x"}),
        ] {
            assert_eq!(change(asked.clone()), Ok(()), "{asked}");
        }
        assert_eq!(
            change(json!({"reason": "x"})),
            Err(SuspensionError::NoChange)
        );
        // Not taken for one left out.
        for field in ["level", "deletes", "etag"] {
            let mut asked = json!({"level": "changes", "deletes": "allowed", "reason": "x"});
            asked[field] = Value::Null;
            assert!(
                serde_json::from_value::<ChangeSuspension>(asked).is_err(),
                "{field}"
            );
        }
    }

    /// Only a suspension that stops says that the instances are stopped, and only one that refuses
    /// deletes that they are.
    #[test]
    fn a_suspension_says_what_it_does() {
        use SuspensionDeletes::{Allowed, Refused};
        use SuspensionLevel::{Changes, Stopped};
        for (level, deletes, first, rest) in [
            (Stopped, Refused, ENFORCED[0], ENFORCED),
            (Stopped, Allowed, ENFORCED[0], ENFORCED_BUT_DELETES),
            (Changes, Refused, INSTANCES_RUN, ENFORCED),
            (Changes, Allowed, INSTANCES_RUN, ENFORCED_BUT_DELETES),
        ] {
            let says = SuspensionTerms { level, deletes }.enforced();
            assert_eq!((says[0], &says[1..]), (first, &rest[1..]));
        }
    }
}

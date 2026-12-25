//! The operator's freeze of an organization or a project (`/v1/platform/freezes`), and what is asked
//! to make, change and lift one. While a freeze is on it, the instances in it are stopped and none
//! starts; it deletes nothing, and what the customer asked for is not changed.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Etag, Name};

/// Longest reason, and longest note, in bytes.
pub const MAX_REASON_BYTES: usize = 500;

/// Most times that one freeze is changed.
pub const MAX_CHANGES: usize = 16;

/// What a freeze does while it refuses deletes.
pub const ENFORCED: [&str; 3] = [
    "nodes are told to stop its instances, and none starts",
    "changes and deletes are refused; an identity provider can still be disabled",
    "an instance that was being deleted stays until the freeze is lifted or allows deletes",
];

/// What a freeze does while it allows deletes.
pub const ENFORCED_BUT_DELETES: [&str; 3] = [
    ENFORCED[0],
    "changes are refused; an identity provider can still be disabled",
    "what is in it can be deleted, with its disks, unless another freeze on it refuses; what is \
     frozen itself cannot",
];

/// What a freeze does not refuse yet: the customer can still do it. Nothing now.
pub const NOT_ENFORCED_YET: [&str; 0] = [];

/// How far a freeze goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreezeLevel {
    /// The instances are stopped, and none starts.
    Stopped,
}

/// Whether the customer may delete what is in what is frozen.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreezeDeletes {
    #[default]
    Refused,
    /// What is in it, not the organization or project frozen itself.
    Allowed,
}

impl FreezeDeletes {
    /// What a freeze that says so does.
    pub const fn enforced(self) -> [&'static str; 3] {
        match self {
            Self::Refused => ENFORCED,
            Self::Allowed => ENFORCED_BUT_DELETES,
        }
    }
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
    #[serde(default)]
    pub deletes: FreezeDeletes,
    /// Why. The customer reads it.
    pub reason: String,
    /// For the operator alone, a ticket's number for example. The customer never reads it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

/// Body of `PATCH /v1/platform/freezes/{id}`: the freeze says this from then on. One that says it
/// already is not changed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChangeFreeze {
    pub deletes: FreezeDeletes,
    /// Why. For the operator: the customer goes on reading the freeze's own.
    pub reason: String,
    /// If given, the freeze must still be as it was read with this etag.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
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

impl ChangeFreeze {
    pub fn validate(&self) -> Result<(), FreezeError> {
        validate_text("reason", &self.reason)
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
    /// Its later changes, the first one first.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub changes: Vec<FreezeChange>,
    /// For a change of it ([`ChangeFreeze::etag`]). Absent once it is lifted.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub etag: Option<Etag>,
    /// Absent while it is in force.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifted: Option<Lifted>,
    /// [`FreezeDeletes::enforced`].
    pub enforced: Vec<String>,
    /// [`NOT_ENFORCED_YET`].
    pub not_enforced_yet: Vec<String>,
    /// Where its instances are. Not in a list.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instances: Option<FrozenInstances>,
}

/// A change of a freeze.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeChange {
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
    pub reason: String,
    pub from: FreezeTerms,
    pub to: FreezeTerms,
}

/// What a freeze says.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct FreezeTerms {
    pub level: FreezeLevel,
    pub deletes: FreezeDeletes,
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

    /// Only a freeze that stops can be asked for, and it refuses deletes unless it is told to allow
    /// them; nothing unknown is taken.
    #[test]
    fn only_what_a_freeze_does_can_be_asked_for() {
        assert!(new(|_| {}).unwrap().validate().is_ok());
        assert_eq!(new(|_| {}).unwrap().deletes, FreezeDeletes::Refused);
        assert!(new(|v| v["deletes"] = json!("refused")).is_ok());
        let allowed = new(|v| v["deletes"] = json!("allowed")).unwrap();
        assert_eq!(allowed.deletes, FreezeDeletes::Allowed);
        for (field, value) in [
            ("level", json!("network")),
            ("level", json!("changes")),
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
        let lift = |reason: &str| {
            let reason = reason.to_owned();
            LiftFreeze { reason }.validate()
        };
        let change = |reason: &str| {
            let (reason, deletes) = (reason.to_owned(), FreezeDeletes::Allowed);
            let etag = None;
            ChangeFreeze {
                deletes,
                reason,
                etag,
            }
            .validate()
        };
        assert!(lift(&long).is_ok() && change(&long).is_ok());
        for bad in ["", "  ", "a\nb", "a\u{202e}b", &format!("{long}x")] {
            assert!(lift(bad).is_err() && change(bad).is_err(), "{bad:?}");
            for field in ["reason", "note"] {
                let asked = new(|v| v[field] = json!(bad)).unwrap();
                assert!(asked.validate().is_err(), "{field} {bad:?}");
            }
        }
    }
}

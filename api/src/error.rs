//! The body of every refused or failed request, in the shape of AIP-193.
//!
//! The fields are in the order they are sent in.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::constraints::ConstraintViolated;
use crate::custom_constraint::ConstraintFailed;
use crate::iam::PermissionDenied;

/// `{"error": {...}}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorBody {
    pub error: ErrorInfo,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ErrorInfo {
    /// The HTTP status.
    pub code: u16,
    /// The reason apart from the text, where a client may want it; at most one in this version.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub details: Vec<ErrorDetail>,
    /// For people: its text may change.
    pub message: String,
    pub status: Status,
}

/// What kind of error it is: what a client decides on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Status {
    InvalidArgument,
    Unauthenticated,
    ResourceExhausted,
    DeadlineExceeded,
    PermissionDenied,
    NotFound,
    AlreadyExists,
    Aborted,
    FailedPrecondition,
    Unavailable,
    Internal,
    /// A `409`: it would leave the organization without anybody to administer it, or lock its own caller
    /// out.
    WouldLockOut,
    /// A `400`: the request goes over limits of its organization.
    ConstraintViolated,
    /// A `400`: a custom constraint of the organization has no answer for the request, which is refused for
    /// it.
    ConstraintFailed,
    /// One of a later version. Never sent.
    #[serde(other, skip_serializing)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

impl Status {
    /// As it is sent. [`Status::Other`], which is not, has a name that no status has.
    pub fn name(self) -> &'static str {
        match self {
            Self::InvalidArgument => "INVALID_ARGUMENT",
            Self::Unauthenticated => "UNAUTHENTICATED",
            Self::ResourceExhausted => "RESOURCE_EXHAUSTED",
            Self::DeadlineExceeded => "DEADLINE_EXCEEDED",
            Self::PermissionDenied => "PERMISSION_DENIED",
            Self::NotFound => "NOT_FOUND",
            Self::AlreadyExists => "ALREADY_EXISTS",
            Self::Aborted => "ABORTED",
            Self::FailedPrecondition => "FAILED_PRECONDITION",
            Self::Unavailable => "UNAVAILABLE",
            Self::Internal => "INTERNAL",
            Self::WouldLockOut => "WOULD_LOCK_OUT",
            Self::ConstraintViolated => "CONSTRAINT_VIOLATED",
            Self::ConstraintFailed => "CONSTRAINT_FAILED",
            Self::Other => "OTHER",
        }
    }
}

/// One of an error's `details`, told by its `@type`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "@type")]
pub enum ErrorDetail {
    /// A reason with a name, in the form Google's APIs give it.
    #[serde(rename = "type.googleapis.com/google.rpc.ErrorInfo")]
    Reason {
        domain: String,
        metadata: BTreeMap<String, String>,
        reason: String,
    },
    #[serde(rename = "api.torngat/PermissionDenied")]
    PermissionDenied(PermissionDenied),
    #[serde(rename = "api.torngat/ConstraintViolated")]
    ConstraintViolated(ConstraintViolated),
    #[serde(rename = "api.torngat/ConstraintFailed")]
    ConstraintFailed(ConstraintFailed),
    /// One of a later version. Never sent.
    #[serde(other, skip_serializing)]
    #[cfg_attr(feature = "schema", schemars(skip))]
    Other,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn read_back(body: &ErrorBody, text: &str) {
        assert_eq!(serde_json::to_string(body).unwrap(), text);
        assert_eq!(serde_json::from_str::<ErrorBody>(text).unwrap(), *body);
    }

    /// The text itself, the order of the fields included.
    #[test]
    fn the_error_body_known_answer() {
        let mut body = ErrorBody {
            error: ErrorInfo {
                code: 404,
                details: Vec::new(),
                message: "platform/nodes/n1 not found".into(),
                status: Status::NotFound,
            },
        };
        read_back(
            &body,
            r#"{"error":{"code":404,"message":"platform/nodes/n1 not found","status":"NOT_FOUND"}}"#,
        );
        body.error.details = vec![
            ErrorDetail::Reason {
                domain: "api.torngat".into(),
                metadata: BTreeMap::from([("place".into(), "request".into())]),
                reason: "API_BUSY".into(),
            },
            ErrorDetail::PermissionDenied(PermissionDenied {
                custom_roles: Vec::new(),
                decided_by: Vec::new(),
                more_roles: false,
                permission: "compute.instances.create".into(),
                reason: None,
                resource: "orgs/acme".into(),
                roles: vec![crate::iam::RoleName::new("editor").unwrap()],
            }),
        ];
        read_back(
            &body,
            concat!(
                r#"{"error":{"code":404,"details":["#,
                r#"{"@type":"type.googleapis.com/google.rpc.ErrorInfo","domain":"api.torngat","#,
                r#""metadata":{"place":"request"},"reason":"API_BUSY"},"#,
                r#"{"@type":"api.torngat/PermissionDenied","decided_by":[],"#,
                r#""permission":"compute.instances.create","resource":"orgs/acme","#,
                r#""roles":["editor"]}],"#,
                r#""message":"platform/nodes/n1 not found","status":"NOT_FOUND"}}"#,
            ),
        );
    }

    #[test]
    fn a_status_is_sent_as_its_name() {
        use Status::*;
        for s in [
            InvalidArgument,
            Unauthenticated,
            ResourceExhausted,
            DeadlineExceeded,
            PermissionDenied,
            NotFound,
            AlreadyExists,
            Aborted,
            FailedPrecondition,
            Unavailable,
            Internal,
            WouldLockOut,
            Status::ConstraintViolated,
            Status::ConstraintFailed,
        ] {
            assert_eq!(serde_json::to_value(s).unwrap(), s.name());
        }
    }

    /// A client reads an error with a status it does not know, and never sends that on.
    #[test]
    fn a_later_status_is_read_as_other() {
        let text = r#"{"error":{"code":418,"message":"x","status":"LATER"}}"#;
        let read: ErrorBody = serde_json::from_str(text).unwrap();
        assert_eq!((read.error.code, read.error.status), (418, Status::Other));
        assert!(serde_json::to_value(read).is_err());
    }

    /// A client reads an error with a detail it does not know.
    #[test]
    fn a_later_detail_is_read_as_other() {
        let text = r#"{"@type":"api.torngat/Later","x":1}"#;
        let detail: ErrorDetail = serde_json::from_str(text).unwrap();
        assert_eq!(detail, ErrorDetail::Other);
    }
}

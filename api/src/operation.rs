//! Long-running operations (AIP-151).

use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Returned by mutating calls that do not complete synchronously. Clients poll or watch it.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Operation {
    pub id: Uuid,
    /// Full resource path the operation acts on.
    pub target: String,
    pub done: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OperationError>,
    /// What an operation that is not done waits for, if it says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OperationError {
    pub code: String,
    pub message: String,
}

impl Operation {
    /// For tests: an operation with every field set, each to a value that is not left out of the
    /// JSON (as in `crate::view::samples`).
    #[cfg(any(test, feature = "test-util"))]
    pub fn sample() -> Self {
        Self {
            id: Uuid::from_u128(5),
            target: "orgs/acme/projects/web/instances/vm".to_owned(),
            done: true,
            error: Some(OperationError {
                code: "CANCELLED".to_owned(),
                message: "the instance was deleted".to_owned(),
            }),
            message: Some("waiting".to_owned()),
        }
    }
}

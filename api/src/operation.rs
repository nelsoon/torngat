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
    /// Server-set. The uid of the project the operation was made for: `target` names the project,
    /// and a name can pass to another project once the first is deleted. Absent when the operation
    /// was recorded without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_uid: Option<Uuid>,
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
            project_uid: Some(Uuid::from_u128(6)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An operation recorded before `project_uid` existed reads, and is written as it was. One
    /// that has it keeps it.
    #[test]
    fn an_operation_without_a_project_uid_still_reads() {
        let old = r#"{"id":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","target":"orgs/acme/projects/web/instances/vm","done":false}"#;
        let mut op: Operation = serde_json::from_str(old).unwrap();
        assert_eq!(op.project_uid, None);
        assert_eq!(serde_json::to_string(&op).unwrap(), old);

        op.project_uid = Some("0193b2a4-6d7e-7f80-8192-a3b4c5d6e7f8".parse().unwrap());
        let new = r#"{"id":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","target":"orgs/acme/projects/web/instances/vm","done":false,"project_uid":"0193b2a4-6d7e-7f80-8192-a3b4c5d6e7f8"}"#;
        assert_eq!(serde_json::to_string(&op).unwrap(), new);
        assert_eq!(serde_json::from_str::<Operation>(new).unwrap(), op);
    }

    /// A field of a later version is passed over, as `project_uid` is by the version before this
    /// one.
    #[test]
    fn an_operation_with_a_later_field_still_reads() {
        let later =
            r#"{"id":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","target":"t","done":true,"later":1}"#;
        assert!(serde_json::from_str::<Operation>(later).unwrap().done);
    }
}

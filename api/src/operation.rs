//! Long-running operations (AIP-151).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::Scope;

/// A change that goes on after its request was answered: read it again until it is done.
///
/// Returned by mutating calls that do not complete synchronously. Clients poll or watch it.
///
/// Made by [`Operation::in_project`] or [`Operation::of_platform`] and ended by
/// [`Operation::ended`], nowhere else (except `sample`, for tests): a stored one is changed, never
/// built again, so that no field of it is lost (`non_exhaustive`: no other crate can write it as a
/// literal).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[non_exhaustive]
pub struct Operation {
    /// Server-set. A UUID version 7: ids sort by the time they were made.
    pub id: Uuid,
    /// Server-set. Its resource name, such as `orgs/<org>/projects/<project>/operations/<id>`.
    ///
    /// One of the platform's is `platform/operations/<id>`: this text is in the customers' file too.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    /// Full resource path the operation acts on.
    pub target: String,
    pub done: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<OperationError>,
    /// What an operation that is not done waits for, if it says.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Server-set. The uid of the project the operation was made for: the name in `target` can pass
    /// to another project once that one is deleted. Absent when it was not recorded.
    ///
    /// Server-set. The uid of the project the operation was made for: `target` names the project,
    /// and a name can pass to another project once the first is deleted. Absent when the operation
    /// was recorded without one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_uid: Option<Uuid>,
    /// Server-set. When it was first recorded.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub create_time: Option<OffsetDateTime>,
    /// Server-set. When it became done.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub end_time: Option<OffsetDateTime>,
    /// Server-set. The `request_id` of the create that made it, if it had one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<Uuid>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OperationError {
    pub code: String,
    pub message: String,
}

impl Operation {
    /// A new operation, not done, of the project `scope`, whose uid is `project_uid`, on `target`.
    pub fn in_project(
        scope: &Scope,
        project_uid: Option<Uuid>,
        id: Uuid,
        target: String,
        now: OffsetDateTime,
    ) -> Self {
        Self {
            id,
            name: Some(format!("{}/operations/{id}", scope.segments().join("/"))),
            target,
            done: false,
            error: None,
            message: None,
            project_uid,
            create_time: Some(now),
            end_time: None,
            request_id: None,
        }
    }

    /// A new operation, not done, of the platform, on `target`.
    pub fn of_platform(id: Uuid, target: String, now: OffsetDateTime) -> Self {
        Self::in_project(&Scope::Platform, None, id, target, now)
    }

    /// This operation, done since `now`: with `error`, or without one if it succeeded. It waits for
    /// nothing any more (no `message`); every other field stays.
    #[must_use]
    pub fn ended(self, error: Option<OperationError>, now: OffsetDateTime) -> Self {
        Self {
            done: true,
            error,
            message: None,
            end_time: Some(now),
            ..self
        }
    }

    /// For tests: an operation with every field set, each to a value that is not left out of the
    /// JSON (as in `crate::view::samples`).
    #[cfg(any(test, feature = "test-util"))]
    pub fn sample() -> Self {
        Self {
            id: Uuid::from_u128(5),
            name: Some("orgs/acme/projects/web/operations/5".to_owned()),
            target: "orgs/acme/projects/web/instances/vm".to_owned(),
            done: true,
            error: Some(OperationError {
                code: "CANCELLED".to_owned(),
                message: "the instance was deleted".to_owned(),
            }),
            message: Some("waiting".to_owned()),
            project_uid: Some(Uuid::from_u128(6)),
            create_time: Some(OffsetDateTime::UNIX_EPOCH),
            end_time: Some(OffsetDateTime::UNIX_EPOCH),
            request_id: Some(Uuid::from_u128(7)),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// An operation says its own address, when it was recorded and, once done, when it ended; its
    /// end changes nothing else but what it waited for.
    #[test]
    fn an_operation_says_when_it_began_and_ended() {
        let id: Uuid = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b".parse().unwrap();
        let uid = "0193b2a4-6d7e-7f80-8192-a3b4c5d6e7f8";
        let rid = "6f1c2f3e-0a4b-4c5d-8e9f-0123456789ab";
        let target = "orgs/acme/projects/web/instances/vm";
        let scope = Scope::Project {
            org: "acme".try_into().unwrap(),
            project: "web".try_into().unwrap(),
        };
        let began = OffsetDateTime::from_unix_timestamp(1_000_000_000).unwrap();
        let later = OffsetDateTime::from_unix_timestamp(1_000_000_007).unwrap();
        let mut op =
            Operation::in_project(&scope, Some(uid.parse().unwrap()), id, target.into(), began);
        op.request_id = Some(rid.parse().unwrap());
        op.message = Some("waiting".into());
        assert_eq!(
            serde_json::to_value(&op).unwrap(),
            serde_json::json!({
                "id": id,
                "name": format!("orgs/acme/projects/web/operations/{id}"),
                "target": target,
                "done": false,
                "message": "waiting",
                "project_uid": uid,
                "create_time": "2001-09-09T01:46:40Z",
                "request_id": rid,
            })
        );
        let error = OperationError {
            code: "CANCELLED".into(),
            message: "the instance was deleted".into(),
        };
        let ended = op.ended(Some(error), later);
        let shown = serde_json::to_value(&ended).unwrap();
        assert_eq!(
            shown,
            serde_json::json!({
                "id": id,
                "name": format!("orgs/acme/projects/web/operations/{id}"),
                "target": target,
                "done": true,
                "error": {"code": "CANCELLED", "message": "the instance was deleted"},
                "project_uid": uid,
                "create_time": "2001-09-09T01:46:40Z",
                "end_time": "2001-09-09T01:46:47Z",
                "request_id": rid,
            })
        );
        assert_eq!(serde_json::from_value::<Operation>(shown).unwrap(), ended);

        let op = Operation::of_platform(id, "platform/nodes/n1".into(), began);
        let name = format!("platform/operations/{id}");
        assert_eq!((op.name, op.project_uid), (Some(name), None));
    }

    /// No code builds an operation field by field: `non_exhaustive` refuses it outside this crate,
    /// and in this crate nothing names the type before a brace but its definition and its `impl`,
    /// whose constructor and end function write `Self`.
    #[test]
    fn no_code_builds_an_operation_by_hand() {
        // Put together, so that this test is not found itself.
        let literal = concat!("Oper", "ation {");
        let mut dirs = vec![std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src")];
        let mut found = Vec::new();
        while let Some(dir) = dirs.pop() {
            for entry in std::fs::read_dir(dir).unwrap() {
                let path = entry.unwrap().path();
                if path.is_dir() {
                    dirs.push(path);
                } else if path.extension().is_some_and(|e| e == "rs") {
                    let text = std::fs::read_to_string(&path).unwrap();
                    found.extend(
                        text.lines()
                            .filter(|l| l.contains(literal))
                            .map(|l| l.trim().to_owned()),
                    );
                }
            }
        }
        found.sort();
        let definition = format!("pub struct {literal}");
        assert_eq!(found, [format!("impl {literal}"), definition.clone()]);
        let this = include_str!("operation.rs");
        assert!(this.contains(&format!("#[non_exhaustive]\n{definition}")));
    }

    /// An operation recorded before the server-set fields existed (`name`, `project_uid`,
    /// `create_time`, `end_time`, `request_id`) reads, and is written as it was. One that has a
    /// `project_uid` keeps it.
    #[test]
    fn an_operation_without_a_project_uid_still_reads() {
        let old = r#"{"id":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","target":"orgs/acme/projects/web/instances/vm","done":false}"#;
        let mut op: Operation = serde_json::from_str(old).unwrap();
        assert_eq!(op.project_uid, None);
        assert_eq!((&op.name, op.request_id), (&None, None));
        assert_eq!((op.create_time, op.end_time), (None, None));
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

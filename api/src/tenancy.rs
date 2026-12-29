//! Organizations, folders and projects: the objects tenants are made of.
//!
//! An organization's name is unique on the platform, never changes and is never given to another
//! organization. A folder's and a project's are unique in their organization, and free again once
//! the object is deleted: the next object of that name is another one, with another uid. Folders
//! give a project its place in the organization's tree and never appear in a resource's path
//! ([`crate::Scope`]).
//!
//! An object's status is computed when it is read, never stored: whether it is being deleted is
//! said by its *state key* ([`StateKey`]), a small record of its own beside the object's.

use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Etag, Name, Object};

/// Longest display name, in bytes.
pub const MAX_DISPLAY_NAME_LEN: usize = 128;
/// Longest description, in bytes.
pub const MAX_DESCRIPTION_LEN: usize = 256;
/// Most folders between an organization and a project.
pub const MAX_FOLDER_DEPTH: usize = 4;
/// Most folders in an organization.
pub const MAX_FOLDERS_PER_ORGANIZATION: usize = 256;
/// Bounds of `web_session_seconds`: 15 minutes to 24 hours.
pub const WEB_SESSION_SECONDS: std::ops::RangeInclusive<u32> = 900..=86_400;
/// `web_session_seconds` when none is given: 1 hour.
pub const DEFAULT_WEB_SESSION_SECONDS: u32 = 3600;
/// Bounds of `cli_session_seconds`: 15 minutes to 24 hours.
pub const CLI_SESSION_SECONDS: std::ops::RangeInclusive<u32> = 900..=86_400;
/// `cli_session_seconds` when none is given: 8 hours.
pub const DEFAULT_CLI_SESSION_SECONDS: u32 = 8 * 3600;
/// The platform's own organization: the operators' own projects. The platform makes it itself.
pub const SYSTEM_ORGANIZATION: &str = "system";
/// Names no organization can be created with.
pub const RESERVED_ORGANIZATION_NAMES: [&str; 4] =
    ["platform", SYSTEM_ORGANIZATION, "torngat", "default"];

/// Whether the operators' API serves the organization `name`, and the customers' API does not: the
/// platform's own ([`SYSTEM_ORGANIZATION`]), every other being a customer's. The API and its clients
/// both ask here where a request goes.
pub fn is_on_operators_side(name: &str) -> bool {
    name == SYSTEM_ORGANIZATION
}

/// What is wrong with an organization, a folder or a project. No message repeats a text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum TenancyError {
    #[error(
        "display_name is longer than {MAX_DISPLAY_NAME_LEN} bytes or has control or hidden characters"
    )]
    DisplayName,
    #[error(
        "description is longer than {MAX_DESCRIPTION_LEN} bytes or has control or hidden characters"
    )]
    Description,
    #[error("this organization name is reserved")]
    ReservedName,
    #[error("web_session_seconds must be 900 (15 minutes) to 86400 (24 hours)")]
    WebSession,
    #[error("cli_session_seconds must be 900 (15 minutes) to 86400 (24 hours)")]
    CliSession,
}

/// Whether an organization can be created with this name.
pub fn validate_organization_name(name: &Name) -> Result<(), TenancyError> {
    if RESERVED_ORGANIZATION_NAMES.contains(&name.as_str()) {
        return Err(TenancyError::ReservedName);
    }
    Ok(())
}

pub(crate) fn validate_texts(display_name: &str, description: &str) -> Result<(), TenancyError> {
    let ok = |s: &str, max| s.len() <= max && !s.chars().any(crate::is_hidden);
    if !ok(display_name, MAX_DISPLAY_NAME_LEN) {
        return Err(TenancyError::DisplayName);
    }
    if !ok(description, MAX_DESCRIPTION_LEN) {
        return Err(TenancyError::Description);
    }
    Ok(())
}

/// An organization, in the platform's scope.
pub type Organization = Object<OrganizationSpec, OrganizationStatus>;
/// A folder, in its organization's scope.
pub type Folder = Object<FolderSpec, FolderStatus>;
/// A project, in its organization's scope.
pub type Project = Object<ProjectSpec, ProjectStatus>;

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OrganizationSpec {
    /// For people: may be empty, may change, is not unique and proves nothing.
    #[serde(default)]
    pub display_name: String,
    /// First written when the organization is made; its administrators can read and change it.
    ///
    /// The operator writes it at the create; the organization's administrators can read and change
    /// it.
    #[serde(default)]
    pub description: String,
    /// How long a session of the web interface lasts from its sign-in, as the provider's token dates it, in
    /// seconds: 900 (15 minutes) to 86400 (24 hours), 3600 (1 hour) when there is none. A change is for the
    /// sessions made after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_session_seconds: Option<u32>,
    /// How long a session of the command line, or of any other program that a person signs in with, can
    /// be renewed from its sign-in, as the provider's token dates it, in seconds: 900 (15 minutes) to
    /// 86400 (24 hours), 28800 (8 hours) when there is none. Then they sign in again. A change is for the
    /// sign-ins after it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cli_session_seconds: Option<u32>,
}

impl OrganizationSpec {
    pub fn validate(&self) -> Result<(), TenancyError> {
        validate_texts(&self.display_name, &self.description)?;
        if !WEB_SESSION_SECONDS.contains(&self.web_session()) {
            return Err(TenancyError::WebSession);
        }
        if !CLI_SESSION_SECONDS.contains(&self.cli_session()) {
            return Err(TenancyError::CliSession);
        }
        Ok(())
    }

    /// The seconds from its sign-in that a session of the command line can be renewed for.
    pub fn cli_session(&self) -> u32 {
        self.cli_session_seconds
            .unwrap_or(DEFAULT_CLI_SESSION_SECONDS)
    }

    /// The seconds that a session of the web interface lasts.
    pub fn web_session(&self) -> u32 {
        self.web_session_seconds
            .unwrap_or(DEFAULT_WEB_SESSION_SECONDS)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FolderSpec {
    /// For people: may be empty, may change, is not unique and proves nothing.
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    /// The folder it is in; `null` when it is directly under the organization.
    #[serde(default)]
    pub parent: Option<Name>,
}

impl FolderSpec {
    pub fn validate(&self) -> Result<(), TenancyError> {
        validate_texts(&self.display_name, &self.description)
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectSpec {
    /// For people: may be empty, may change, is not unique and proves nothing.
    #[serde(default)]
    pub display_name: String,
    #[serde(default)]
    pub description: String,
    /// The folder it is in; `null` when it is directly under the organization.
    #[serde(default)]
    pub parent: Option<Name>,
}

impl ProjectSpec {
    pub fn validate(&self) -> Result<(), TenancyError> {
        validate_texts(&self.display_name, &self.description)
    }
}

/// Body of `:move` on a folder and on a project: where it goes. It changes who may do what in it: the
/// roles of the folders that it was in end, those of the folders that it comes into begin.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MoveRequest {
    /// The folder that it goes into; `null`: directly under the organization. It is never left out.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::OrNull<Name>"))]
    #[serde(deserialize_with = "Option::deserialize")]
    pub parent: Option<Name>,
    /// Its `metadata.etag` as it was read: the move is refused if it changed since.
    #[cfg_attr(feature = "schema", schemars(with = "Etag"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "crate::iam::present"
    )]
    pub etag: Option<Etag>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum TenancyPhase {
    Active,
    /// A delete began and has not ended: it can be read, and nothing can be created in it.
    Deleting,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OrganizationStatus {
    /// The organization's phase.
    ///
    /// Present in every answer, not in the object as it is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<TenancyPhase>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct FolderStatus {
    /// The folder's phase.
    ///
    /// Present in every answer, not in the object as it is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<TenancyPhase>,
    /// The folders above it, nearest first; empty when it is directly under the organization. In
    /// the answer to a get; absent where it was not computed, as in a list's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestors: Option<Vec<Name>>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectStatus {
    /// The project's phase.
    ///
    /// Present in every answer, not in the object as it is stored.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub phase: Option<TenancyPhase>,
    /// The folders above it, nearest first; empty when it is directly under the organization. In
    /// the answer to a get; absent where it was not computed, as in a list's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ancestors: Option<Vec<Name>>,
}

/// The state key of an organization, a folder or a project: which object has the name now (its
/// uid), and whether it is being deleted. Stored beside the object, not part of any answer.
///
/// At-rest format, version 1, JSON with no other field:
/// `{"v":1,"uid":"<uuid>"}` (active), the same with `"deleting":"<RFC 3339>"`, or with
/// `"gone":"<RFC 3339>"`. A value of another version or shape is refused ([`Unreadable`]): the
/// name is then neither free nor active.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StateKey {
    pub uid: Uuid,
    pub state: State,
}

/// The kind of object a [`StateKey`] is of. Its place in the store says it, not its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TenancyKind {
    Organization,
    Folder,
    Project,
}

/// What a [`StateKey`] says of its object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum State {
    Active,
    /// A delete began then and has not ended.
    Deleting(OffsetDateTime),
    /// Deleted then. An organization's only: it keeps the name from ever being given again.
    Gone(OffsetDateTime),
}

/// A state key of another version, or that does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a tenancy state key of another version, or that does not decode")]
pub struct Unreadable;

/// A state key as stored.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    v: u32,
    uid: Uuid,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "present"
    )]
    deleting: Option<OffsetDateTime>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "present"
    )]
    gone: Option<OffsetDateTime>,
}

/// The time of a field that is there: `null` is refused, or a delete would read as active.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<OffsetDateTime>, D::Error> {
    time::serde::rfc3339::deserialize(d).map(Some)
}

impl StateKey {
    /// The format's version.
    pub const VERSION: u32 = 1;

    /// The stored value of an object of this `kind`, if it is of this version and shape.
    pub fn decode(kind: TenancyKind, value: &[u8]) -> Result<Self, Unreadable> {
        // serde would read an array too, as the fields in their order.
        if !value.starts_with(b"{") {
            return Err(Unreadable);
        }
        let s: Stored = serde_json::from_slice(value).map_err(|_| Unreadable)?;
        if s.uid.is_nil() {
            return Err(Unreadable);
        }
        let state = match (s.v, s.deleting, s.gone) {
            (Self::VERSION, None, None) => State::Active,
            (Self::VERSION, Some(at), None) => State::Deleting(at),
            (Self::VERSION, None, Some(at)) if kind == TenancyKind::Organization => State::Gone(at),
            _ => return Err(Unreadable),
        };
        Ok(Self { uid: s.uid, state })
    }

    /// As stored.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        let (deleting, gone) = match self.state {
            State::Active => (None, None),
            State::Deleting(at) => (Some(at), None),
            State::Gone(at) => (None, Some(at)),
        };
        serde_json::to_vec(&Stored {
            v: Self::VERSION,
            uid: self.uid,
            deleting,
            gone,
        })
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

    /// Each text is taken at its bound, in bytes, and refused over it or with a character that
    /// does not show, on all three objects.
    #[test]
    fn a_text_over_its_bound_is_refused() {
        let check = |display_name: &str, description: &str| {
            let (display_name, description) = (display_name.to_owned(), description.to_owned());
            let organization = OrganizationSpec {
                display_name: display_name.clone(),
                description: description.clone(),
                web_session_seconds: None,
                cli_session_seconds: None,
            }
            .validate();
            let folder = FolderSpec {
                display_name: display_name.clone(),
                description: description.clone(),
                parent: None,
            }
            .validate();
            let project = ProjectSpec {
                display_name,
                description,
                parent: None,
            }
            .validate();
            assert_eq!(organization, folder);
            assert_eq!(organization, project);
            organization
        };
        assert_eq!(check("", ""), Ok(()));
        assert_eq!(check("Équipe \"A\" / 1", "one line"), Ok(()));
        assert_eq!(check(&"a".repeat(128), &"a".repeat(256)), Ok(()));
        assert_eq!(check(&"é".repeat(64), &"é".repeat(128)), Ok(()));
        for bad in [
            "a".repeat(129),
            "é".repeat(65),
            "a\nb".into(),
            "a\u{202E}b".into(),
        ] {
            assert_eq!(check(&bad, ""), Err(TenancyError::DisplayName), "{bad:?}");
        }
        for bad in [
            "a".repeat(257),
            "é".repeat(129),
            "a\0b".into(),
            "a\u{200B}b".into(),
        ] {
            assert_eq!(check("", &bad), Err(TenancyError::Description), "{bad:?}");
        }
    }

    /// An hour where none is set, which the organization's record then does not name: a record of
    /// before the setting reads the same, and is written the same.
    #[test]
    fn a_web_session_lasts_fifteen_minutes_to_a_day() {
        let of = |v| serde_json::from_value::<OrganizationSpec>(v).unwrap();
        let none = of(json!({"display_name": "", "description": ""}));
        assert_eq!((none.web_session(), none.validate()), (3600, Ok(())));
        for (seconds, ok) in [
            (0, false),
            (899, false),
            (900, true),
            (86_400, true),
            (86_401, false),
        ] {
            let spec = of(json!({"web_session_seconds": seconds}));
            assert_eq!(spec.web_session(), seconds);
            assert_eq!(spec.validate().is_ok(), ok, "{seconds}");
            let written = serde_json::to_value(&spec).unwrap();
            assert_eq!(written["web_session_seconds"], json!(seconds));
        }
    }

    /// The same of a program's, which is eight hours where none is set. Neither says anything of the other.
    #[test]
    fn a_program_s_session_is_renewed_for_fifteen_minutes_to_a_day() {
        let of = |v| serde_json::from_value::<OrganizationSpec>(v).unwrap();
        let none = of(json!({"web_session_seconds": 900}));
        assert_eq!((none.cli_session(), none.validate()), (28_800, Ok(())));
        let written = serde_json::to_value(&none).unwrap();
        assert!(written.get("cli_session_seconds").is_none());
        for (seconds, valid) in [
            (0, Err(TenancyError::CliSession)),
            (899, Err(TenancyError::CliSession)),
            (900, Ok(())),
            (86_400, Ok(())),
            (86_401, Err(TenancyError::CliSession)),
        ] {
            let spec = of(json!({"cli_session_seconds": seconds}));
            assert_eq!((spec.cli_session(), spec.web_session()), (seconds, 3600));
            assert_eq!(spec.validate(), valid, "{seconds}");
        }
    }

    #[test]
    fn a_reserved_organization_name_is_refused() {
        let check = |s: &str| validate_organization_name(&Name::new(s).unwrap());
        for reserved in ["platform", "system", "torngat", "default"] {
            assert_eq!(
                check(reserved),
                Err(TenancyError::ReservedName),
                "{reserved}"
            );
        }
        for free in ["acme", "platform-1", "defaults"] {
            assert_eq!(check(free), Ok(()), "{free}");
        }
    }

    /// The API refuses a request's field that the spec does not write back, so a spec writes every
    /// field it knows, a `null` parent too. A field left out is empty.
    #[test]
    fn a_spec_writes_every_field_it_knows() {
        let texts = json!({"display_name": "", "description": ""});
        let placed = json!({"display_name": "", "description": "", "parent": null});
        let organization: OrganizationSpec = serde_json::from_value(json!({})).unwrap();
        let folder: FolderSpec = serde_json::from_value(json!({})).unwrap();
        let project: ProjectSpec = serde_json::from_value(json!({})).unwrap();
        assert_eq!(serde_json::to_value(organization).unwrap(), texts);
        assert_eq!(serde_json::to_value(folder).unwrap(), placed);
        assert_eq!(serde_json::to_value(project).unwrap(), placed);
        // A parent is a name.
        assert!(serde_json::from_value::<ProjectSpec>(json!({"parent": "../x"})).is_err());
    }

    /// A status that was not computed stores nothing, and never says "active".
    #[test]
    fn a_status_not_computed_says_nothing() {
        let stored = json!({
            "metadata": {"name": "web", "scope": {"kind": "organization", "org": "acme"}},
            "spec": {"parent": "eng"},
        });
        let mut project: Project = serde_json::from_value(stored).unwrap();
        assert_eq!(serde_json::to_value(&project).unwrap()["status"], json!({}));
        assert_eq!(project.status.phase, None);
        project.status = ProjectStatus {
            phase: Some(TenancyPhase::Deleting),
            ancestors: Some(vec![Name::new("eng").unwrap(), Name::new("all").unwrap()]),
        };
        assert_eq!(
            serde_json::to_value(&project).unwrap()["status"],
            json!({"phase": "deleting", "ancestors": ["eng", "all"]})
        );
        // At the top: computed, and none.
        project.status.ancestors = Some(vec![]);
        assert_eq!(
            serde_json::to_value(&project).unwrap()["status"],
            json!({"phase": "deleting", "ancestors": []})
        );
    }

    /// Version 1 of the state key, byte for byte, in each of its three forms. Added, never edited:
    /// a value stored by this release reads the same in every later one, or is refused.
    #[test]
    fn the_tenancy_small_formats_known_answer() {
        // 2026-12-14T10:00:00Z
        let at = OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
        for (bytes, state) in [
            (
                r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b"}"#,
                State::Active,
            ),
            (
                r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","deleting":"2026-12-14T10:00:00Z"}"#,
                State::Deleting(at),
            ),
            (
                r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","gone":"2026-12-14T10:00:00Z"}"#,
                State::Gone(at),
            ),
            (
                r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","deleting":"2026-12-14T10:00:00.000000001Z"}"#,
                State::Deleting(at + time::Duration::nanoseconds(1)),
            ),
        ] {
            let key = StateKey {
                uid: UID.parse().unwrap(),
                state,
            };
            assert_eq!(
                String::from_utf8(key.encode().unwrap()).unwrap(),
                bytes,
                "{state:?}"
            );
            let read = StateKey::decode(TenancyKind::Organization, bytes.as_bytes());
            assert_eq!(read, Ok(key), "{state:?}");
        }
    }

    /// A move says where to: `null` is directly under the organization, and leaving it out is no request, so
    /// that a misspelt body moves nothing out of its folder.
    #[test]
    fn a_move_says_where_to() {
        let read = |body: serde_json::Value| serde_json::from_value::<MoveRequest>(body);
        let to = |parent: Option<&str>, etag: Option<&str>| MoveRequest {
            parent: parent.map(|p| Name::new(p).unwrap()),
            etag: etag.map(|e| Etag(e.into())),
        };
        for (body, want) in [
            (json!({"parent": "eng"}), to(Some("eng"), None)),
            (json!({"parent": null}), to(None, None)),
            (json!({"parent": null, "etag": "1"}), to(None, Some("1"))),
        ] {
            assert_eq!(read(body.clone()).unwrap(), want);
            assert_eq!(serde_json::to_value(want).unwrap(), body);
        }
        for body in [
            json!({}),
            json!({"etag": "1"}),
            json!({"folder": "eng"}),
            json!({"parent": ""}),
            json!({"parent": "eng", "etag": null}),
            json!({"parent": "eng", "more": 1}),
        ] {
            assert!(read(body.clone()).is_err(), "{body}");
        }
    }

    /// A state key of another version or shape is an error of its own: never read as active, nor
    /// as a name that is free.
    #[test]
    fn a_state_key_of_another_version_is_not_absent() {
        let at = "2026-12-14T10:00:00Z";
        let mut accepted = Vec::new();
        for bad in [
            format!(r#"{{"v":2,"uid":"{UID}"}}"#),
            format!(r#"{{"v":0,"uid":"{UID}"}}"#),
            format!(r#"{{"uid":"{UID}"}}"#),
            r#"{"v":1}"#.to_owned(),
            r#"{"v":1,"uid":"web"}"#.to_owned(),
            format!(r#"{{"v":1,"uid":"{UID}","more":1}}"#),
            format!(r#"{{"v":1,"uid":"{UID}","deleting":null}}"#),
            format!(r#"{{"v":1,"uid":"{UID}","gone":null}}"#),
            format!(r#"{{"v":1,"uid":"{UID}","deleting":"yesterday"}}"#),
            format!(r#"{{"v":1,"uid":"{UID}","deleting":"{at}","gone":"{at}"}}"#),
            // Only an object: its fields in order in an array are another shape.
            format!(r#"[1,"{UID}"]"#),
            format!(r#"[1,"{UID}","{at}"]"#),
            format!(r#"{{"v":1,"uid":"{UID}","uid":"{UID}"}}"#),
            r#"{"v":1,"uid":"00000000-0000-0000-0000-000000000000"}"#.to_owned(),
            "null".to_owned(),
            String::new(),
        ] {
            let read = StateKey::decode(TenancyKind::Organization, bad.as_bytes());
            if read != Err(Unreadable) {
                accepted.push(bad);
            }
        }
        // Only an organization is ever gone: the name of the others is free again.
        let gone = format!(r#"{{"v":1,"uid":"{UID}","gone":"{at}"}}"#);
        for kind in [TenancyKind::Folder, TenancyKind::Project] {
            if StateKey::decode(kind, gone.as_bytes()) != Err(Unreadable) {
                accepted.push(format!("{kind:?} {gone}"));
            }
        }
        assert_eq!(accepted, Vec::<String>::new());
    }
}

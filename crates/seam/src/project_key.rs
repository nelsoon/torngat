//! The record of a project's key (#555), which `Volume.Key` makes
//! (`crates/controller/src/volume_keys.rs`), and where it is stored.

use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;
use torngat_api::Scope;
use torngat_api::tenancy::{SYSTEM_ORGANIZATION, StateKey, TenancyKind, is_on_operators_side};
use torngat_keys::Wrapped;
use torngat_store::{Key, KeyError, MAX_LIST, Prefix, Store};
use uuid::Uuid;

use crate::OpError;

/// Where the key record of the project whose uid is `uid` is stored.
pub fn key(uid: Uuid) -> Result<Key, KeyError> {
    Key::new("keys", ["projects", &uid.hyphenated().to_string()])
}

/// Whether `uid` is that of a project of the platform's own organization, and `scope` is no project
/// of it (#553): the customers' API writes the state key of `scope`, and so may give it a uid that is
/// not its own. Asked before a first record is made under `uid`, which would keep that project from
/// a key of its own.
///
/// Read after the state key of `scope`: that one can only name a uid that was there to be read. A
/// state key of that organization that cannot be read is passed over, as its project gets no key
/// anyway, and one damaged record must not keep every new project from its first.
pub async fn is_a_system_project_s(
    store: &Store,
    scope: &Scope,
    uid: Uuid,
) -> Result<bool, OpError> {
    if matches!(scope, Scope::Project { org, .. } if is_on_operators_side(org.as_str())) {
        return Ok(false);
    }
    let states = Prefix::new(
        "tenancy",
        ["state", "orgs", SYSTEM_ORGANIZATION, "projects"],
    )?;
    any(store, &states, |_, v| {
        StateKey::decode(TenancyKind::Project, v).is_ok_and(|s| s.uid == uid)
    })
    .await
}

/// Whether `is` holds for a record under `prefix`: one linearizable read for each [`MAX_LIST`].
pub(crate) async fn any(
    store: &Store,
    prefix: &Prefix,
    is: impl Fn(&Key, &[u8]) -> bool,
) -> Result<bool, OpError> {
    let mut after = None;
    loop {
        let page = store.list(prefix, after.as_ref(), MAX_LIST).await?;
        let Some((end, _)) = page.last() else {
            return Ok(false);
        };
        after = Some(end.clone());
        if page.iter().any(|(k, v)| is(k, &v.value)) {
            return Ok(true);
        }
    }
}

/// The record of a project's key, by the project's uid ([`key`]), never by its name:
/// a project made later under the same name is another project and has another key.
///
/// At-rest format, version 1, JSON with no other field. Live:
/// `{"v":1,"project":"<uid>","scope":{..},"id":"<key id>","platform_key":"<id>","wrapped":"<hex>"}`.
/// Destroyed, a tombstone that stays for good (no key is made for its uid again):
/// `{"v":1,"project":"<uid>","id":"<key id>","destroyed":"<RFC 3339>"}`, without `id` when the
/// project never had a key. A value of another version or shape, or of another uid than its place
/// says, is an error ([`ProjectKeyRecord::decode`]): neither absent nor destroyed.
///
/// The end of a project looks for what its key still wraps under `keys/volumes/` alone. A version
/// that keeps anything wrapped by a project's key elsewhere must first write that project's record
/// as version 2: an older controller's end cannot read it, so it stops and destroys nothing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProjectKeyRecord {
    Live(LiveProjectKey),
    Destroyed {
        /// The key's, if the project ever had one.
        id: Option<Uuid>,
        at: OffsetDateTime,
    },
}

/// A project's key, wrapped by the platform key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LiveProjectKey {
    /// The project the key was made for, by name: the key is used for no other.
    pub scope: Scope,
    /// The key's own id, which the records of the volume keys it wraps name. Not the project's uid.
    pub id: Uuid,
    /// Platform key that wraps it.
    pub platform_key: String,
    pub wrapped: Wrapped,
}

/// A project key record as stored.
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    v: u32,
    project: Uuid,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    scope: Option<Scope>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    id: Option<Uuid>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    platform_key: Option<String>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    wrapped: Option<Wrapped>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        serialize_with = "time::serde::rfc3339::option::serialize",
        deserialize_with = "present_time"
    )]
    destroyed: Option<OffsetDateTime>,
}

/// The value of a field that is there: `null` is refused.
fn present<'de, T: Deserialize<'de>, D: Deserializer<'de>>(d: D) -> Result<Option<T>, D::Error> {
    T::deserialize(d).map(Some)
}

fn present_time<'de, D: Deserializer<'de>>(d: D) -> Result<Option<OffsetDateTime>, D::Error> {
    time::serde::rfc3339::deserialize(d).map(Some)
}

impl ProjectKeyRecord {
    /// The format's version.
    const VERSION: u32 = 1;

    /// The record stored for the project `uid`. One that cannot be read is an error, which says
    /// nothing of what is stored: taken for absent, its key would be made again; for destroyed, a
    /// live key would be dropped.
    pub fn decode(uid: Uuid, value: &[u8]) -> Result<Self, OpError> {
        Self::read(uid, value).ok_or_else(|| {
            OpError::Internal(format!("the key record of project {uid} is unreadable"))
        })
    }

    fn read(uid: Uuid, value: &[u8]) -> Option<Self> {
        // An object only: serde would read an array too, as the fields in their order. The brace is
        // an escape, as one alone would unbalance the brace count of the source scans.
        if !value.starts_with(b"\x7b") {
            return None;
        }
        let s: Stored = serde_json::from_slice(value).ok()?;
        if (s.v, s.project) != (Self::VERSION, uid) || s.id.is_some_and(|id| id.is_nil()) {
            return None;
        }
        match (s.scope, s.id, s.platform_key, s.wrapped, s.destroyed) {
            (
                Some(scope @ Scope::Project { .. }),
                Some(id),
                Some(platform_key),
                Some(wrapped),
                None,
            ) => Some(Self::Live(LiveProjectKey {
                scope,
                id,
                platform_key,
                wrapped,
            })),
            (None, id, None, None, Some(at)) => Some(Self::Destroyed { id, at }),
            _ => None,
        }
    }

    /// As stored for the project `uid`.
    pub fn encode(self, uid: Uuid) -> Result<Vec<u8>, serde_json::Error> {
        let mut s = Stored {
            v: Self::VERSION,
            project: uid,
            scope: None,
            id: None,
            platform_key: None,
            wrapped: None,
            destroyed: None,
        };
        match self {
            Self::Live(k) => {
                s.scope = Some(k.scope);
                s.id = Some(k.id);
                s.platform_key = Some(k.platform_key);
                s.wrapped = Some(k.wrapped);
            }
            Self::Destroyed { id, at } => {
                s.id = id;
                s.destroyed = Some(at);
            }
        }
        serde_json::to_vec(&s)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
    const ID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c";
    const SCOPE: &str = r#"{"kind":"project","org":"acme","project":"web"}"#;

    fn live() -> String {
        let (platform, wrapped) = ("0".repeat(32), "ab".repeat(60));
        format!(
            r#"{{"v":1,"project":"{UID}","scope":{SCOPE},"id":"{ID}","platform_key":"{platform}","wrapped":"{wrapped}"}}"#
        )
    }

    /// Known answers of the format, version 1: only ever added to.
    #[test]
    fn the_project_key_record_known_answer() {
        let uid = UID.parse().unwrap();
        let id: Uuid = ID.parse().unwrap();
        let read = |bytes: &str| {
            let read = ProjectKeyRecord::decode(uid, bytes.as_bytes()).unwrap();
            let written = read.clone().encode(uid).unwrap();
            assert_eq!(String::from_utf8(written).unwrap(), bytes);
            read
        };
        match read(&live()) {
            ProjectKeyRecord::Live(k) => {
                assert_eq!(k.scope.segments(), ["orgs", "acme", "projects", "web"]);
                assert_eq!((k.id, k.platform_key), (id, "0".repeat(32)));
            }
            r => unreachable!("{r:?}"),
        }
        let at = OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
        let end = r#""destroyed":"2026-12-14T10:00:00Z""#;
        assert_eq!(
            read(&format!(r#"{{"v":1,"project":"{UID}","id":"{ID}",{end}}}"#)),
            ProjectKeyRecord::Destroyed { id: Some(id), at }
        );
        assert_eq!(
            read(&format!(r#"{{"v":1,"project":"{UID}",{end}}}"#)),
            ProjectKeyRecord::Destroyed { id: None, at }
        );
    }

    /// A record of another version, shape or project is an error of its own, never absent and never
    /// destroyed, and the error shows nothing of the record.
    #[test]
    fn an_unreadable_project_key_record_is_neither_absent_nor_destroyed() {
        let uid: Uuid = UID.parse().unwrap();
        let live = live();
        let edit = |from: &str, to: &str| {
            assert!(live.contains(from), "{from}");
            live.replacen(from, to, 1)
        };
        let nil = Uuid::nil().to_string();
        let end = r#""destroyed":"2026-12-14T10:00:00Z""#;
        let mut accepted = Vec::new();
        for bad in [
            edit(r#""v":1"#, r#""v":2"#),
            edit(r#""v":1,"#, ""),
            edit(UID, ID),
            edit(ID, &nil),
            edit(&format!(r#""id":"{ID}","#), ""),
            edit(r#""v":1"#, r#""v":1,"more":1"#),
            edit(r#""v":1"#, r#""v":1,"v":1"#),
            // Without its scope, or with one that is not a project.
            edit(&format!(r#""scope":{SCOPE},"#), ""),
            edit(SCOPE, r#"{"kind":"organization","org":"acme"}"#),
            edit(SCOPE, r#"{"kind":"platform"}"#),
            edit(SCOPE, "null"),
            // Live and destroyed at once, neither, or a null of either.
            edit(r#""v":1"#, &format!(r#""v":1,{end}"#)),
            edit(r#""v":1"#, r#""v":1,"destroyed":null"#),
            edit(&format!(r#""{}""#, "ab".repeat(60)), "null"),
            format!(r#"{{"v":1,"project":"{UID}","id":"{ID}"}}"#),
            format!(r#"{{"v":1,"project":"{UID}","id":null,{end}}}"#),
            format!(r#"{{"v":1,"project":"{UID}","wrapped":null,{end}}}"#),
            format!(r#"{{"v":1,"project":"{UID}","platform_key":"a",{end}}}"#),
            // Only an object: its fields in order in an array are another shape.
            format!(r#"[1,"{UID}"]"#),
            "null".to_owned(),
            String::new(),
        ] {
            match ProjectKeyRecord::decode(uid, bad.as_bytes()) {
                Err(OpError::Internal(why)) => assert_eq!(
                    why,
                    format!("the key record of project {UID} is unreadable")
                ),
                _ => accepted.push(bad),
            }
        }
        assert_eq!(accepted, Vec::<String>::new());
    }
}

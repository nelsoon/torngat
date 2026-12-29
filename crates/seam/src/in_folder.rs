//! Which projects are directly in a folder (#559): one entry for each project that is in one, so that a
//! folder's list reads its own projects and no other.
//!
//! The project's record decides where it is; an entry only finds it. So an entry is written and removed in
//! the transaction that writes and removes the record: by the create of the project, by its end
//! ([`crate::operations::end_project`]), and by whatever puts it in another folder. Whoever reads one looks
//! at the record, and nothing takes the want of an entry for the want of a project.

use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_store::{Key, KeyError, Prefix};
use uuid::Uuid;

/// What is under an organization's own path before the folder: `tenancy/orgs/<org>/infolder`.
const FAMILY: &str = "infolder";

/// The entries of every folder of `org`.
pub fn all(org: &Name) -> Result<Prefix, KeyError> {
    Prefix::new("tenancy", ["orgs", org.as_str(), FAMILY])
}

/// The entries of the projects directly in `folder`.
pub fn of(org: &Name, folder: &Name) -> Result<Prefix, KeyError> {
    Prefix::new("tenancy", ["orgs", org.as_str(), FAMILY, folder.as_str()])
}

/// Where it is said that `project` is in `folder`.
pub fn key(org: &Name, folder: &Name, project: &Name) -> Result<Key, KeyError> {
    let at = [
        "orgs",
        org.as_str(),
        FAMILY,
        folder.as_str(),
        project.as_str(),
    ];
    Key::new("tenancy", at)
}

/// The value of an entry: which project of the name it is of. At-rest format, version 1, JSON with no
/// other field: `{"v":1,"uid":"<uuid>"}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InFolder {
    pub uid: Uuid,
}

/// An entry of another version, or that does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("an entry of a folder's projects of another version, or that does not decode")]
pub struct Unreadable;

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    v: u32,
    uid: Uuid,
}

impl InFolder {
    /// The format's version.
    pub const VERSION: u32 = 1;

    pub fn decode(value: &[u8]) -> Result<Self, Unreadable> {
        let stored: Stored = serde_json::from_slice(value).map_err(|_| Unreadable)?;
        let read = Self { uid: stored.uid };
        // To the byte: serde would read an array too, and another spelling of the uid.
        let same = read.encode().is_ok_and(|v| v == value);
        (stored.v == Self::VERSION && !read.uid.is_nil() && same)
            .then_some(read)
            .ok_or(Unreadable)
    }

    pub fn encode(self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&Stored {
            v: Self::VERSION,
            uid: self.uid,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Version 1, byte for byte, and where it is. Added, never edited: an entry stored by this release
    /// reads the same in every later one, or is refused.
    #[test]
    fn an_entry_of_a_folder_s_projects_known_answer() {
        let uid = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
        let known = format!(r#"{{"v":1,"uid":"{uid}"}}"#);
        let entry = InFolder {
            uid: uid.parse().unwrap(),
        };
        assert_eq!(InFolder::decode(known.as_bytes()), Ok(entry));
        assert_eq!(entry.encode().unwrap(), known.as_bytes());
        let [acme, eng, web] = ["acme", "eng", "web"].map(|n| Name::new(n).unwrap());
        let at = key(&acme, &eng, &web).unwrap();
        assert_eq!(at.as_str(), "tenancy/orgs/acme/infolder/eng/web");
        for bad in [
            String::new(),
            known.replace("\"v\":1", "\"v\":2"),
            known.replace("{\"v\":1,", "{"),
            known.replace('}', ",\"more\":1}"),
            known.replace(uid, &uid.to_uppercase()),
            format!("{known} "),
            format!("[1,\"{uid}\"]"),
            known.replace(uid, &Uuid::nil().to_string()),
        ] {
            assert_eq!(InFolder::decode(bad.as_bytes()), Err(Unreadable), "{bad}");
        }
    }

    /// The longest names fit a key.
    #[test]
    fn an_entry_has_room_for_the_longest_names() {
        let long = Name::new("a".repeat(63)).unwrap();
        key(&long, &long, &long).unwrap();
    }
}

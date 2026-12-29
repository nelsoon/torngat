//! The limits of the quotas (#145): of an organization (`quotas/orgs/<org>`) and the defaults of those that
//! have none of their own (`platform/settings/quotas`), which the operator sets; and of a project
//! (`quotas/projects/<org>/<project>`), which the organization's administrator sets. Here, because the
//! controller program reads them and the API writes them. The controller program alone checks against them
//! (`crates/seam/src/ledger`).
//!
//! At-rest format, version 1, of all three: JSON `{"v":1,"of":"<uuid>","limits":{"<name>":<number or
//! "unlimited">,..},"by":"<1..1024 bytes>","time":"<RFC 3339>"}`, no other field. `of` is the id of the
//! organization or of the project, and is left out in the defaults. A name left out of an organization's
//! record follows the defaults, and one left out of the defaults follows [`shipped`]. One left out of a
//! project's has no limit there, so that record says neither "unlimited" nor `projects`
//! ([`QuotaLimits::of_a_project`]).
//!
//! A project is held to its own limits **and** to its organization's: neither lifts the other.
//!
//! **A record that cannot be read limits to nothing**: whatever would add to a name that it decides is
//! refused, with an answer of its own, until it is written again. Of the defaults' record that is in every
//! organization that follows it, and of a project's in that project.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::quota::{QuotaLimit, QuotaLimits, QuotaName};
use torngat_api::tenancy::SYSTEM_ORGANIZATION;
use torngat_store::{Key, KeyError};
use uuid::Uuid;

/// The format's version. A new [`QuotaName`] needs a new one: a program of before refuses a name that it
/// does not know, so it would read the record as damaged.
pub const VERSION: u32 = 1;

/// Longest name of who set it, in bytes.
pub const MAX_BY_BYTES: usize = 1 << 10;

/// What an organization may have while nobody has said anything else.
pub fn shipped(name: QuotaName) -> QuotaLimit {
    QuotaLimit::At(match name {
        QuotaName::Instances => 20,
        QuotaName::Vcpus => 40,
        QuotaName::MemoryMib => 100 << 10,
        QuotaName::Volumes => 40,
        QuotaName::StorageGib => 2 << 10,
        QuotaName::Images => 20,
        QuotaName::Networks => 20,
        QuotaName::Projects => 10,
    })
}

/// The limit of `name` by `records`, the nearest first, each as it is stored: `None` that is not there,
/// `Some(None)` that cannot be read. `None`: the record that decides it cannot be read.
pub fn limit<'a>(
    records: impl IntoIterator<Item = Option<Option<&'a QuotaLimits>>>,
    name: QuotaName,
) -> Option<QuotaLimit> {
    for record in records.into_iter().flatten() {
        if let Some(limit) = record?.get(name) {
            return Some(limit);
        }
    }
    Some(shipped(name))
}

/// One record of limits.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Limits {
    /// [`VERSION`].
    pub v: u32,
    /// The id of the organization or the project; none in the defaults. An organization's is not compared
    /// when it is read: its delete takes its record along, and a name is not given again. A project's is,
    /// as its name can be given again: the limits of another one are none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub of: Option<Uuid>,
    pub limits: QuotaLimits,
    /// Who set it.
    pub by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub time: OffsetDateTime,
}

/// A record of another version, one that does not decode, one out of its bounds, or one at a key that is
/// not its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a record of a quota's limits of another version, or that does not decode")]
pub struct Unreadable;

impl Limits {
    /// The stored record at `key`.
    pub fn decode(key: &Key, bytes: &[u8]) -> Result<Self, Unreadable> {
        let l: Self = serde_json::from_slice(bytes).map_err(|_| Unreadable)?;
        let ok = l.v == VERSION
            && (1..=MAX_BY_BYTES).contains(&l.by.len())
            && l.of.is_none() == (key.as_str() == DEFAULTS)
            && (!key.as_str().starts_with(OF_PROJECTS) || l.limits.of_a_project().is_some());
        ok.then_some(l).ok_or(Unreadable)
    }
}

/// Whether `org` is the platform's own organization, which has no limit.
pub fn is_the_platform_s(org: &Name) -> bool {
    org.as_str() == SYSTEM_ORGANIZATION
}

/// Where the defaults are.
pub const DEFAULTS: &str = "platform/settings/quotas";

/// What the keys of the limits of projects begin with.
const OF_PROJECTS: &str = "quotas/projects/";

/// [`DEFAULTS`], as a key.
pub fn defaults_key() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "quotas"])
}

/// The limits of the organization `org`.
pub fn org_key(org: &Name) -> Result<Key, KeyError> {
    Key::new("quotas", ["orgs", org.as_str()])
}

/// The limits of the project `project` of `org`.
pub fn project_key(org: &Name, project: &Name) -> Result<Key, KeyError> {
    Key::new("quotas", ["projects", org.as_str(), project.as_str()])
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

    /// Version 1, byte for byte. Added, never edited: a record stored by this release reads the same in
    /// every later one, or is refused.
    #[test]
    fn the_limits_records_known_answer() {
        let (org, defaults) = (
            org_key(&Name::new("acme").unwrap()).unwrap(),
            defaults_key().unwrap(),
        );
        assert_eq!(org.as_str(), "quotas/orgs/acme");
        assert_eq!(defaults.as_str(), DEFAULTS);
        let limits = QuotaLimits {
            vcpus: Some(QuotaLimit::At(200)),
            storage_gib: Some(QuotaLimit::UNLIMITED),
            ..QuotaLimits::default()
        };
        let record = |of| Limits {
            v: 1,
            of,
            limits,
            by: "admin-key:ab12".into(),
            time: OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
        };
        let rest = concat!(
            r#""limits":{"vcpus":200,"storage_gib":"unlimited"},"#,
            r#""by":"admin-key:ab12","time":"2026-01-01T00:00:00Z""#
        );
        for (key, other, of, text) in [
            (
                &org,
                &defaults,
                Some(UID.parse().unwrap()),
                format!(r#"{{"v":1,"of":"{UID}",{rest}}}"#),
            ),
            (&defaults, &org, None, format!(r#"{{"v":1,{rest}}}"#)),
        ] {
            let record = record(of);
            assert_eq!(serde_json::to_string(&record).unwrap(), text);
            assert_eq!(Limits::decode(key, text.as_bytes()), Ok(record));
            assert_eq!(Limits::decode(other, text.as_bytes()), Err(Unreadable));
            for (part, bad) in [
                (r#""v":1"#, r#""v":2"#),
                (r#""v":1,"#, ""),
                (r#""vcpus""#, r#""cpus""#),
                ("200", "-1"),
                (r#""by":"admin-key:ab12""#, r#""by":"""#),
                (r#""time""#, r#""more":1,"time""#),
                (text.as_str(), ""),
            ] {
                let bad = text.replace(part, bad);
                assert_ne!(bad, text, "{part}");
                assert_eq!(
                    Limits::decode(key, bad.as_bytes()),
                    Err(Unreadable),
                    "{bad}"
                );
            }
        }
    }

    /// The same of a project's record, which has numbers only and no limit on projects: with the words of an
    /// organization's it cannot be read.
    #[test]
    fn a_project_s_limits_record_known_answer() {
        let (acme, web) = (Name::new("acme").unwrap(), Name::new("web").unwrap());
        let key = project_key(&acme, &web).unwrap();
        assert_eq!(key.as_str(), "quotas/projects/acme/web");
        let text = format!(
            r#"{{"v":1,"of":"{UID}","limits":{{"instances":0,"storage_gib":200}},"by":"user:corp/ann","time":"2026-01-01T00:00:00Z"}}"#
        );
        let record = Limits {
            v: 1,
            of: Some(UID.parse().unwrap()),
            limits: QuotaLimits {
                instances: Some(QuotaLimit::At(0)),
                storage_gib: Some(QuotaLimit::At(200)),
                ..QuotaLimits::default()
            },
            by: "user:corp/ann".into(),
            time: OffsetDateTime::from_unix_timestamp(1_767_225_600).unwrap(),
        };
        assert_eq!(serde_json::to_string(&record).unwrap(), text);
        assert_eq!(Limits::decode(&key, text.as_bytes()), Ok(record));
        let of = format!(r#""of":"{UID}","#);
        for (part, bad) in [
            (r#""v":1"#, r#""v":2"#),
            (of.as_str(), ""),
            ("200", r#""unlimited""#),
            (r#""instances""#, r#""projects""#),
        ] {
            let bad = text.replace(part, bad);
            assert_ne!(bad, text, "{part}");
            let read = Limits::decode(&key, bad.as_bytes());
            assert_eq!(read, Err(Unreadable), "{bad}");
        }
    }
}

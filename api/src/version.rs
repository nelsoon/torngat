//! The version of this build, and the name of its release.
//!
//! Versions are `year.release-of-the-year.revision`, for example `2026.1.0`. Both values come from
//! the workspace manifest, so every component of one build reports the same.

use serde::{Deserialize, Serialize};

/// The version, `year.release.revision`.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");

/// The name of the release.
pub const NAME: &str = env!("TORNGAT_RELEASE_NAME");

/// Version and name for people: `2026.1.0 (name)`.
pub const LONG: &str = concat!(
    env!("CARGO_PKG_VERSION"),
    " (",
    env!("TORNGAT_RELEASE_NAME"),
    ")"
);

/// Body of `GET /v1/version`.
///
/// Unknown fields are accepted: a client must read the answer of a newer server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct VersionInfo {
    pub version: String,
    pub name: String,
}

impl VersionInfo {
    /// This build's.
    pub fn current() -> Self {
        Self {
            version: VERSION.into(),
            name: NAME.into(),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn shape() {
        let parts: Vec<u32> = VERSION.split('.').filter_map(|p| p.parse().ok()).collect();
        assert_eq!(parts.len(), 3, "{VERSION}");
        assert!(parts[0] >= 2026, "{VERSION}");
        assert!(!NAME.is_empty());
        assert_eq!(LONG, format!("{VERSION} ({NAME})"));
    }

    #[test]
    fn json() {
        let v = serde_json::to_value(VersionInfo::current()).unwrap();
        assert_eq!(v, serde_json::json!({"version": VERSION, "name": NAME}));
        assert_eq!(
            serde_json::from_value::<VersionInfo>(v).unwrap(),
            VersionInfo::current()
        );
    }

    #[test]
    fn newer_servers_may_add_fields() {
        let v = serde_json::json!({"version": "2030.2.1", "name": "x", "commit": "abc"});
        let got = serde_json::from_value::<VersionInfo>(v).unwrap();
        assert_eq!(
            got,
            VersionInfo {
                version: "2030.2.1".into(),
                name: "x".into()
            }
        );
    }
}

//! The one check of a node's host status (`NodeStatus::host`) that the agent runs before it sends
//! it and the controller runs before it stores it: the structural rules of
//! `torngat_api::node::HostStatus::validate` (bounds, characters, consistency between the
//! parts), then the rules that need the release version type, which `api/` cannot hold (every
//! version parses as a release version; a failed update is newer than the running one). One
//! function on both sides, so that a node never sends what its controller refuses: the
//! controller refuses a `Register` whole.

use torngat_api::node::InventoryError;

use crate::Version;

/// Why a host status is refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum StatusFault {
    #[error(transparent)]
    Form(#[from] InventoryError),
    #[error("host version is not a release version")]
    NotARelease,
    #[error(
        "host status contradicts itself: a failed update is not newer than the version that runs"
    )]
    FailedNotNewer,
    #[error(
        "host status contradicts itself: a staged update is not newer than the version that runs"
    )]
    StagedNotNewer,
}

impl StatusFault {
    /// The rule that refused it, as a fixed word for logs (never the value).
    pub fn class(&self) -> &'static str {
        match self {
            Self::Form(_) => "form",
            Self::NotARelease => "not_a_release",
            Self::FailedNotNewer => "failed_not_newer",
            Self::StagedNotNewer => "staged_not_newer",
        }
    }
}

/// Checks a node's host status, as the agent sends it and the controller stores it. Only what
/// passes is stored, to be shown: nothing is decided from it. (The only code outside the agent,
/// the CLI and `api/` that reads these fields: `crates/controller/tests/host_status.rs` holds it to
/// that.)
// decides-nothing: begin
pub fn check(h: &torngat_api::node::HostStatus) -> Result<(), StatusFault> {
    use torngat_api::node::HostUpdate;
    h.validate()?;
    if !h.versions().all(|v| Version::parse(v).is_some()) {
        return Err(StatusFault::NotARelease);
    }
    // A staged or failed update is newer than the running version, which `Version::parse` has
    // already shown to be one.
    if let Some(running) = &h.os_version {
        match &h.last_update {
            HostUpdate::Failed { version, .. }
                if Version::parse(version) <= Version::parse(running) =>
            {
                return Err(StatusFault::FailedNotNewer);
            }
            HostUpdate::Staged { version }
                if Version::parse(version) <= Version::parse(running) =>
            {
                return Err(StatusFault::StagedNotNewer);
            }
            _ => {}
        }
    }
    Ok(())
}
// decides-nothing: end

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_api::node::{HostStatus, HostUpdate};

    fn host(os: &str, failed: &str) -> HostStatus {
        HostStatus {
            os_version: Some(os.into()),
            last_update: HostUpdate::Failed {
                version: failed.into(),
                reason: "not_marked_good".into(),
            },
            ..Default::default()
        }
    }

    #[test]
    fn versions_are_release_versions() {
        assert_eq!(check(&host("2026.1.0", "2026.2.0")), Ok(()));
        assert_eq!(check(&host("2026.1.9", "2026.1.10")), Ok(()));
        // Version text the API accepts, but not a release version: leading zeros, release 0, a
        // year of three digits, parts out of range.
        for bad in [
            "2026.01.0",
            "2026.0.0",
            "2026.1.00",
            "202.1.0",
            "2026.1000.0",
            "2026.1.10000",
        ] {
            assert_eq!(
                check(&host(bad, "2027.1.0")),
                Err(StatusFault::NotARelease),
                "{bad}"
            );
            assert_eq!(
                check(&host("2026.1.0", bad)),
                Err(StatusFault::NotARelease),
                "{bad}"
            );
            let h = HostStatus {
                platform_version: Some(bad.into()),
                ..Default::default()
            };
            assert_eq!(h.validate(), Ok(()), "{bad}: only this check refuses it");
            assert_eq!(check(&h), Err(StatusFault::NotARelease), "{bad}");
        }
    }

    #[test]
    fn a_failed_update_is_newer_than_the_running_version() {
        // Older than the running version: an operator would be told an update failed when it
        // is the old one that runs.
        assert_eq!(
            check(&host("2026.2.0", "2026.1.0")),
            Err(StatusFault::FailedNotNewer)
        );
        // Without a running version, a failed update is shown as it is.
        let mut h = host("2026.1.0", "2026.2.0");
        h.os_version = None;
        assert_eq!(check(&h), Ok(()));
    }

    #[test]
    fn a_staged_update_is_newer_than_the_running_version() {
        let staged = |os: &str, v: &str| HostStatus {
            os_version: Some(os.into()),
            last_update: HostUpdate::Staged { version: v.into() },
            ..Default::default()
        };
        assert_eq!(check(&staged("2026.1.0", "2026.2.0")), Ok(()));
        // The API refuses the running version itself; this check, an older one.
        assert_eq!(
            check(&staged("2026.2.0", "2026.1.0")),
            Err(StatusFault::StagedNotNewer)
        );
        assert_eq!(
            check(&staged("2026.2.0", "2026.1.0")).unwrap_err().class(),
            "staged_not_newer"
        );
        let h = HostStatus {
            last_update: HostUpdate::Staged {
                version: "2026.01.0".into(),
            },
            ..Default::default()
        };
        assert_eq!(check(&h), Err(StatusFault::NotARelease));
    }

    #[test]
    fn the_structural_rules_are_the_apis() {
        let h = host("2026.1.0", "2026.1.0");
        assert_eq!(
            check(&h).map_err(|e| matches!(e, StatusFault::Form(_))),
            Err(true)
        );
        let mut h = host("2026.1.0", "2026.2.0");
        h.os_version = Some("2026.1.0\u{1b}".into());
        assert_eq!(
            check(&h),
            Err(StatusFault::Form(InventoryError::BadHostVersion))
        );
    }
}

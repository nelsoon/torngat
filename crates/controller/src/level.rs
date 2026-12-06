//! The leader's work on the cluster level (`torngat_members::level`): raising it.
//!
//! A pass ([`level_once`]), run by the confirmed leader, raises the stored level to the release
//! that every current member runs, and to nothing else:
//!
//! - **A member's release** is the year and release of the `agent_version` its node last
//!   reported (`year.release.revision`; the agent is the daemon's own, so it is the version of
//!   the binary that runs there), unless its last host update is a trial boot, a failed one or
//!   unknown ([`member_release`]). That is the node's word, untrusted like every report; what a
//!   wrong one can do is bounded by the next rule.
//! - **The target** is the lowest release of the current members (records of
//!   `torngat_members` that are not removed) and never above this leader's own release.
//! - **A member that does not report holds the level**: a record that cannot be read, a node that
//!   is missing, one with no version or a version that does not parse. So does a cluster with no
//!   current member. A member whose node is down counts as the release it last reported
//!   (liveness is soft state, not in the store).
//! - **Never lowered, never while held**, and written by compare-and-swap on the revision read
//!   ([`torngat_members::level::raise`]).
//! - **Leader only**: the leadership is confirmed ([`Store::confirm_leader`]) before the reads
//!   and again before the write; a replica that does not lead, or whose confirmation fails,
//!   writes nothing.

use torngat_api::node::Node;
use torngat_hostupdate::Version;
use torngat_members::MemberError;
use torngat_members::level::{Level, LevelError};
use torngat_store::{KeyError, Store, StoreError};

/// The level of this release (the workspace's version, `year.release.revision`, without its
/// revision).
pub fn own() -> Option<Level> {
    of_version(env!("CARGO_PKG_VERSION"))
}

/// The level of a version `year.release.revision`, if it is one.
pub fn of_version(version: &str) -> Option<Level> {
    let v = Version::parse(version)?;
    Level::new(v.year(), v.release())
}

#[derive(Debug, thiserror::Error)]
pub enum PassError {
    #[error(transparent)]
    Level(#[from] LevelError),
    #[error(transparent)]
    Members(#[from] MemberError),
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

/// The release a member's node counts as, or `None` when it holds the level: the release of the
/// `agent_version` it reported, unless its last host update says the release is not settled.
/// By the node's `status.host.last_update`:
/// - `Trial` (the first boot of a new image, not yet kept): holds, since the node falls back to
///   the old image if the trial fails;
/// - `Failed` (a version was tried and not kept) and `Unknown` (the node could not tell how this
///   boot went): hold, a report that cannot be trusted to name the release that stays;
/// - `None`, `Staged` (written, not booted: the node still runs what it reported) and
///   `Confirmed`: count;
/// - no host status at all (a node that does not report one, as a node not run from the image):
///   counts, there is nothing that says otherwise.
// decides-nothing: begin (read only to hold the level, never to raise it or to act on a node)
pub fn member_release(node: &Node) -> Option<Level> {
    use torngat_api::node::HostUpdate;
    if let Some(host) = &node.status.host
        && matches!(
            host.last_update,
            HostUpdate::Trial { .. } | HostUpdate::Failed { .. } | HostUpdate::Unknown { .. }
        )
    {
        return None;
    }
    of_version(node.status.agent_version.as_deref()?)
}
// decides-nothing: end

/// The level every member runs, as `reports` (one per current member: its release, or `None`
/// when it does not report) say, never above `own`: `None` when there is no member or one does
/// not report.
pub fn target(own: Level, reports: impl IntoIterator<Item = Option<Level>>) -> Option<Level> {
    let mut lowest: Option<Level> = None;
    for r in reports {
        let r = r?;
        lowest = Some(lowest.map_or(r, |l| l.min(r)));
    }
    lowest.map(|l| l.min(own))
}

/// One pass: raises the stored level if every current member runs a higher release. The level
/// raised to, if it was.
pub async fn level_once(store: &Store, own: Level) -> Result<Option<Level>, PassError> {
    store.confirm_leader().await?;
    let (stored, revision) = torngat_members::level::read(store)
        .await?
        .ok_or(LevelError::Missing)?;
    if stored.hold || own <= stored.level {
        return Ok(None);
    }
    let members = torngat_members::read(store).await?;
    if members.unreadable().next().is_some() {
        return Ok(None);
    }
    let mut reports = Vec::new();
    for (_, record) in members.records().filter(|(_, r)| r.is_current()) {
        let node = store.get(&crate::keys::node(&record.node)?).await?;
        let node = node.and_then(|v| serde_json::from_slice::<Node>(&v.value).ok());
        reports.push(node.as_ref().and_then(member_release));
    }
    let Some(to) = target(own, reports).filter(|to| *to > stored.level) else {
        return Ok(None);
    };
    store.confirm_leader().await?;
    let raised = torngat_members::level::raise(store, stored, revision, to).await?;
    Ok(raised.then_some(to))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn l(y: u16, r: u16) -> Option<Level> {
        Level::new(y, r)
    }

    #[test]
    fn the_target_is_the_lowest_release_and_never_above_the_leaders() {
        let own = l(2026, 3).unwrap();
        assert_eq!(target(own, [l(2026, 3), l(2026, 4)]), l(2026, 3));
        assert_eq!(target(own, [l(2026, 3), l(2026, 2)]), l(2026, 2));
        assert_eq!(target(own, [l(2027, 1)]), l(2026, 3));
        assert_eq!(target(own, [l(2026, 2), l(2025, 9)]), l(2025, 9));
        // One that does not report, or none at all.
        assert_eq!(target(own, [l(2026, 3), None]), None);
        assert_eq!(target(own, []), None);
    }

    #[test]
    fn a_release_is_read_from_a_version_only() {
        assert_eq!(of_version("2026.1.0"), l(2026, 1));
        assert_eq!(of_version("2026.12.7"), l(2026, 12));
        for bad in [
            "",
            "2026.1",
            "2026.0.1",
            "2026.1.0.0",
            "x",
            "loadtest",
            "26.1.0",
        ] {
            assert_eq!(of_version(bad), None, "{bad}");
        }
        assert_eq!(own(), of_version(env!("CARGO_PKG_VERSION")));
        assert!(own().is_some());
    }
}

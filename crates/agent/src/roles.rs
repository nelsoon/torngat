//! The node's roles, as the controller tells them, and what the agent runs from them.
//!
//! - **What it is told** (`Sync` kind `ROLES`, JSON of [`torngat_api::node::NodeRoles`]): the
//!   roles of the node's record, which an administrator alone sets. Taken only from a complete
//!   comparison and the changes after it ([`crate::synced::Synced::lists`]), checked ([`take`]:
//!   roles that fail are ignored and logged, the node keeps what it has), and kept on disk whole
//!   (`<data>/roles.json`, 0600, a temporary file, a rename, the directory synced:
//!   [`crate::replace_private`]). A controller that sends none (an earlier release, or one that
//!   cannot read the node's record) changes nothing.
//! - **What the agent runs from them** ([`guests`]): its guest paths (the QEMU runtime, the
//!   instance network, the console) when the kept roles hold `compute`, or while the node still
//!   has instances of its own (their state on the node: [`crate::Runtime::instances_kept`]), so
//!   that no instance is ever left without them: losing `compute` drops them only once the last
//!   instance is gone, and meanwhile the node starts no instance (`crate::reconcile`'s `held`).
//!   No roles file, or one that cannot be read or fails its checks, is no `compute`: a node with
//!   no instance has no guest path until it is told it has one. The rest of the agent (storage,
//!   imports, its identity, its connection and its membership) runs whatever the roles.
//! - **A change** of whether it runs them (new roles kept, or its last instance gone) ends the
//!   agent ([`crate::Stopped::Roles`]); the daemon starts it again, which decides again.
//! - **Removals** (`NodeRoles::removals`, kept in the same file): roles kept that carry a removal
//!   of `compute` whose force has started begin a sweep of the node's guests ([`crate::sweep`]),
//!   whatever its guest paths; nothing else of the agent follows a removal.

use std::path::Path;

use torngat_api::node::NodeRoles;

/// The roles' file, in the node's data directory.
pub const ROLES_FILE: &str = "roles.json";

/// The roles `json` the controller sent, if they pass their checks; why not, otherwise (the kind
/// of a JSON error only, never its text, which can quote what was sent).
pub fn take(json: &[u8]) -> Result<NodeRoles, String> {
    let roles: NodeRoles = serde_json::from_slice(json)
        .map_err(|e| format!("not a node's roles ({:?})", e.classify()))?;
    roles.validate().map_err(|e| e.to_string())?;
    Ok(roles)
}

/// The usable roles kept in `dir` ([`load`]); `None` when there is no file or one that cannot be
/// used (logged). Gives no `compute` for either; the agent tells them apart by [`load`].
pub fn read(dir: &Path) -> Option<NodeRoles> {
    match load(dir) {
        OnDisk::Roles(r) => Some(r),
        OnDisk::Absent | OnDisk::Unusable => None,
    }
}

impl OnDisk {
    /// The roles kept, if usable.
    pub fn roles(&self) -> Option<&NodeRoles> {
        match self {
            Self::Roles(r) => Some(r),
            Self::Absent | Self::Unusable => None,
        }
    }
}

/// What the node keeps of its roles.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub enum OnDisk {
    /// No file: the node was never told its roles.
    #[default]
    Absent,
    /// The roles kept.
    Roles(NodeRoles),
    /// A file that cannot be read or fails its checks: no `compute`, and the node starts no
    /// instance until a controller's roles replace it ([`crate::Kept`]).
    Unusable,
}

/// The roles kept in `dir`, checked again as when they were taken (a file that cannot be used is
/// logged).
pub fn load(dir: &Path) -> OnDisk {
    let path = dir.join(ROLES_FILE);
    match crate::controllers::read_small(&path) {
        Ok(None) => OnDisk::Absent,
        Ok(Some(json)) => match take(&json) {
            Ok(r) => OnDisk::Roles(r),
            Err(e) => {
                tracing::error!(path = %path.display(), error = %e,
                    "the node's roles kept here cannot be used: it runs as without compute");
                OnDisk::Unusable
            }
        },
        Err(e) => {
            tracing::error!(path = %path.display(), error = %e,
                "the node's roles kept here cannot be read: it runs as without compute");
            OnDisk::Unusable
        }
    }
}

/// Keeps `roles` in `dir`, replacing what is there whole.
pub fn write(dir: &Path, roles: &NodeRoles) -> std::io::Result<()> {
    let json = serde_json::to_vec(roles).map_err(std::io::Error::other)?;
    crate::replace_private(&dir.join(ROLES_FILE), &json)
}

/// The roles kept in `dir` hold `compute`.
pub fn compute(dir: &Path) -> bool {
    read(dir).is_some_and(|r| r.compute())
}

/// Why the node runs its guest paths, or that it does not.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Guests {
    /// Its kept roles hold `compute`.
    Compute,
    /// They do not, but it still has instances of its own: so many, or `None` when it cannot
    /// tell (it then keeps its guest paths).
    Held(Option<usize>),
    /// Neither.
    Off,
}

impl Guests {
    /// It runs its guest paths.
    pub fn run(self) -> bool {
        self != Self::Off
    }
}

/// Whether the node runs its guest paths, by its kept `roles` and the `instances` it keeps state
/// of: with `compute`, or while it still has an instance (or cannot tell whether it has one).
pub fn guests(roles: Option<&NodeRoles>, instances: &std::io::Result<usize>) -> Guests {
    if roles.is_some_and(NodeRoles::compute) {
        return Guests::Compute;
    }
    match instances {
        Ok(0) => Guests::Off,
        Ok(n) => Guests::Held(Some(*n)),
        Err(_) => Guests::Held(None),
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use torngat_api::node::Role;

    /// The file's form (the wire's, `NodeRoles` version 1): a known answer, only ever added to. A
    /// file written by this release is read back the same, and what it holds decides `compute`.
    #[test]
    fn the_roles_file_known_answer() {
        let dir = tempfile::tempdir().unwrap();
        write(
            dir.path(),
            &NodeRoles::new([Role::Compute, Role::Storage].into()),
        )
        .unwrap();
        let file = std::fs::read_to_string(dir.path().join(ROLES_FILE)).unwrap();
        assert_eq!(file, r#"{"version":1,"roles":["compute","storage"]}"#);
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.path().join(ROLES_FILE))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert!(compute(dir.path()));
        // A file written by hand in the same form reads the same.
        std::fs::write(
            dir.path().join(ROLES_FILE),
            r#"{"version":1,"roles":["controller"]}"#,
        )
        .unwrap();
        assert_eq!(
            read(dir.path()),
            Some(NodeRoles::new([Role::Controller].into()))
        );
        assert!(!compute(dir.path()));
    }

    /// RR-5 (#240): the file with the removals the node is told of (`NodeRoles` version 1 with
    /// `removals`): a known answer, only ever added to. Written and read back the same; it gives
    /// no `compute`, and the removal forced is what the node sweeps for. A file of the previous
    /// release (no removals) still reads, with none.
    #[test]
    fn the_roles_file_with_removals_known_answer() {
        let dir = tempfile::tempdir().unwrap();
        let text = r#"{"version":1,"roles":["storage"],"removals":[{"role":"compute","number":3,"forced":true}]}"#;
        let roles = take(text.as_bytes()).unwrap();
        write(dir.path(), &roles).unwrap();
        assert_eq!(
            std::fs::read_to_string(dir.path().join(ROLES_FILE)).unwrap(),
            text
        );
        let back = read(dir.path()).unwrap();
        assert_eq!(back, roles);
        assert!(!back.compute());
        assert_eq!(back.compute_forced(), Some(3));
        std::fs::write(
            dir.path().join(ROLES_FILE),
            r#"{"version":1,"roles":["storage"]}"#,
        )
        .unwrap();
        let previous = read(dir.path()).unwrap();
        assert!(previous.removals.is_empty());
        assert_eq!(previous.compute_forced(), None);
        // A file whose removals fail their checks is not used (no `compute`, nothing swept).
        std::fs::write(
            dir.path().join(ROLES_FILE),
            r#"{"version":1,"roles":["compute"],"removals":[{"role":"compute","number":3,"forced":true}]}"#,
        )
        .unwrap();
        assert_eq!(load(dir.path()), OnDisk::Unusable);
    }

    /// No guest path without `compute` and without an instance; with either, the guest paths.
    /// Not knowing whether it has an instance keeps them.
    #[test]
    fn the_guest_paths_run_with_compute_or_while_an_instance_remains() {
        let compute = NodeRoles::new([Role::Compute].into());
        let storage = NodeRoles::new([Role::Storage].into());
        let unknown = || Err(std::io::Error::other("cannot read"));
        assert_eq!(guests(Some(&compute), &Ok(0)), Guests::Compute);
        assert_eq!(guests(Some(&compute), &unknown()), Guests::Compute);
        for roles in [None, Some(&storage)] {
            assert_eq!(guests(roles, &Ok(0)), Guests::Off);
            assert!(!guests(roles, &Ok(0)).run());
            assert_eq!(guests(roles, &Ok(2)), Guests::Held(Some(2)));
            assert_eq!(guests(roles, &unknown()), Guests::Held(None));
            assert!(guests(roles, &Ok(1)).run() && guests(roles, &unknown()).run());
        }
    }

    /// No file, a file that is not roles, one of another version, or one too large: no roles, so
    /// no `compute` (none kept means none).
    #[test]
    fn without_usable_roles_kept_the_agent_has_no_guest_path() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(read(dir.path()), None);
        assert!(!compute(dir.path()));
        let path = dir.path().join(ROLES_FILE);
        for bad in [
            &b"{"[..],
            br#"{"version":2,"roles":["compute"]}"#,
            br#"{"roles":["compute"]}"#,
            br#"["compute"]"#,
        ] {
            std::fs::write(&path, bad).unwrap();
            assert!(!compute(dir.path()), "{}", String::from_utf8_lossy(bad));
        }
        let mut large = br#"{"version":1,"roles":["compute"],"pad":""#.to_vec();
        large.extend(vec![b'a'; 70 * 1024]);
        large.extend(br#""}"#);
        std::fs::write(&path, large).unwrap();
        assert!(!compute(dir.path()));
    }

    #[test]
    fn roles_that_fail_their_checks_are_not_taken() {
        assert!(take(br#"{"version":1,"roles":["compute"]}"#).is_ok());
        let e = take(br#"{"version":1,"roles":["compute"],"#).unwrap_err();
        assert!(!e.contains("compute"), "the value is never quoted: {e}");
        assert!(take(br#"{"version":3,"roles":[]}"#).is_err());
    }
}

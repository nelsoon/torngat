//! The ready marker: `/run/torngat/ready`, an empty file the daemon writes once, at the first
//! completed comparison of its run: the first `Compared` of the `Sync` stream that the node accepts.
//! Registering with the controller is not enough.
//!
//! The image's boot check waits for it on a node that has joined, so a new host image is marked good
//! only when the node can do its job (reach its controller and synchronise with it), not merely when
//! it booted. Nothing in it is secret and nothing reads its contents: only that it exists. It lives
//! under `/run`, so it never survives a reboot, and the daemon removes it when it starts: a daemon
//! restarted during a trial boot must complete a comparison again before the boot counts as good.

use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Where the daemon writes the marker on a node.
pub const READY_FILE: &str = "/run/torngat/ready";

/// Removes a marker left by an earlier run of the daemon. A failure to remove one is returned: a stale
/// marker would let the boot check pass for a daemon that has not completed a comparison.
pub fn clear(path: &Path) -> std::io::Result<()> {
    match std::fs::remove_file(path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    }
}

/// Writes the marker: an empty file, mode 0644, put in place by a rename so that it appears whole or
/// not at all.
pub fn mark(path: &Path) -> std::io::Result<()> {
    let mut temp = path.as_os_str().to_owned();
    temp.push(".new");
    let temp = PathBuf::from(temp);
    if let Some(dir) = path.parent() {
        std::fs::create_dir_all(dir)?;
    }
    clear(&temp)?;
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&temp)?
        // Not subject to the umask.
        .set_permissions(std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&temp, path).inspect_err(|_| {
        let _ = std::fs::remove_file(&temp);
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn the_marker_is_an_empty_file_with_mode_0644_and_no_leftover() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("run/torngat/ready");
        mark(&p).unwrap();
        let m = std::fs::metadata(&p).unwrap();
        assert!(m.is_file());
        assert_eq!(m.len(), 0);
        assert_eq!(m.permissions().mode() & 0o7777, 0o644);
        let names: Vec<_> = std::fs::read_dir(p.parent().unwrap())
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names, ["ready"]);
        // Again: still there.
        mark(&p).unwrap();
        assert!(p.exists());
    }

    #[test]
    fn clear_removes_the_marker_and_accepts_none() {
        let t = tempfile::tempdir().unwrap();
        let p = t.path().join("ready");
        clear(&p).unwrap();
        mark(&p).unwrap();
        clear(&p).unwrap();
        assert!(!p.exists());
    }

    #[test]
    fn an_unwritable_place_is_an_error_and_leaves_no_marker() {
        let t = tempfile::tempdir().unwrap();
        // The directory's place is taken by a file.
        std::fs::write(t.path().join("torngat"), b"").unwrap();
        let p = t.path().join("torngat/ready");
        assert!(mark(&p).is_err());
        assert!(!p.exists());
    }
}

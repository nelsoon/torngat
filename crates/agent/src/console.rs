//! Instances' console logs: QEMU appends the serial console to a file in the instance's state
//! directory, which the agent reads the end of and keeps small.
//!
//! - The directory belongs to the instance's user, so a QEMU taken over by its guest controls
//!   what is in it. The agent (root) opens the log without following a symlink and without
//!   blocking, and only uses it if it is a regular file with one link not owned by root: never
//!   another file it would leak or a FIFO it would hang on. The agent runs without
//!   `CAP_DAC_OVERRIDE` (#144 step 1): it reaches the log through its mode (0606, the directory
//!   0711, see [`crate::qemu`]), as "other".
//! - The log keeps its last [`KEEP`] bytes. What is before is cut out of the file (collapsed: it
//!   shrinks, and QEMU appends on at its new end), so it stays small on disk and in size: QEMU's
//!   unit limits its files' size. Where that cannot be done, the log starts over instead. Logs
//!   that older versions punched holes in (their start reads as zeros) are cut the same way.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;
use std::time::Duration;

use rustix::fs::{FallocateFlags, OFlags};

/// The console log's name in the instance's state directory.
pub const LOG: &str = "console.log";
/// What a console log keeps; also the most that is read of one.
pub const KEEP: u64 = 1 << 20;
/// How far over [`KEEP`] a log grows before it is trimmed.
const SLACK: u64 = 256 << 10;
/// Logs are cut in whole blocks (a multiple of the file system's).
const BLOCK: u64 = 64 << 10;
/// How often the logs are trimmed. A guest writes to its serial console at a few MB/s at most.
pub const TRIM_EVERY: Duration = Duration::from_secs(5);

/// Opens a console log, or `None` if there is none.
fn open(path: &Path, write: bool) -> io::Result<Option<File>> {
    let flags = OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
    let f = match std::fs::OpenOptions::new()
        .read(!write)
        .write(write)
        .custom_flags(flags.bits() as i32)
        .open(path)
    {
        Ok(f) => f,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    let m = f.metadata()?;
    if !m.file_type().is_file() || m.nlink() != 1 || m.uid() == 0 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "not a console log: not a regular file of the instance's user with one link",
        ));
    }
    Ok(Some(f))
}

/// The last `max` bytes (at most [`KEEP`]) of the log at `path`; empty if there is none.
pub fn tail(path: &Path, max: u64) -> io::Result<Vec<u8>> {
    let Some(mut f) = open(path, false)? else {
        return Ok(vec![]);
    };
    let max = max.min(KEEP);
    let size = f.metadata()?.len();
    f.seek(SeekFrom::Start(size.saturating_sub(max)))?;
    let mut out = Vec::new();
    f.take(max).read_to_end(&mut out)?;
    // What an older version punched out (read as zeros), until the log is next trimmed.
    let start = out.iter().position(|&b| b != 0).unwrap_or(out.len());
    out.drain(..start);
    Ok(out)
}

/// Trims the log at `path` to about its last [`KEEP`] bytes, if it grew past them.
pub fn trim(path: &Path) -> io::Result<()> {
    let Some(f) = open(path, true)? else {
        return Ok(());
    };
    let len = f.metadata()?.len();
    if len <= KEEP + SLACK {
        return Ok(());
    }
    let end = len.saturating_sub(KEEP) / BLOCK * BLOCK;
    // Safe while QEMU appends (O_APPEND): the cut and each write hold the file's inode lock. Where it cannot be done (or it fails),
    // the log starts over: it must stay under QEMU's file size limit.
    match rustix::fs::fallocate(&f, FallocateFlags::COLLAPSE_RANGE, 0, end) {
        Ok(()) => Ok(()),
        Err(_) => Ok(f.set_len(0)?),
    }
}

/// Trims the console log of every instance under `root` (one directory per instance).
pub fn trim_all(root: &Path) {
    let dirs = match std::fs::read_dir(root) {
        Ok(d) => d,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return,
        Err(e) => {
            tracing::warn!(error = %e, "cannot list the instances' state");
            return;
        }
    };
    for d in dirs.flatten() {
        let path = d.path().join(LOG);
        if let Err(e) = trim(&path) {
            tracing::warn!(path = %path.display(), error = %e, "cannot trim a console log");
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::io::Write;

    // As root the log of a test is root's, which is refused.
    fn skip() -> bool {
        std::fs::metadata("/proc/self").is_ok_and(|m| m.uid() == 0)
    }

    #[test]
    fn the_end_of_a_log_is_read() {
        if skip() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("console.log");
        assert_eq!(tail(&path, 10).unwrap(), b"");
        std::fs::write(&path, b"boot\nlogin: ").unwrap();
        assert_eq!(tail(&path, 7).unwrap(), b"login: ");
        assert_eq!(tail(&path, 1000).unwrap(), b"boot\nlogin: ");
    }

    #[test]
    fn a_symlink_or_fifo_or_hard_link_is_not_read() {
        if skip() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
        let secret = dir.path().join("secret");
        std::fs::write(&secret, b"secret").unwrap();
        let link = dir.path().join("link.log");
        std::os::unix::fs::symlink(&secret, &link).unwrap();
        assert!(tail(&link, 10).is_err());
        assert!(trim(&link).is_err());
        let hard = dir.path().join("hard.log");
        std::fs::hard_link(&secret, &hard).unwrap();
        assert!(tail(&hard, 10).is_err());
        let fifo = dir.path().join("fifo.log");
        rustix::fs::mknodat(
            rustix::fs::CWD,
            &fifo,
            rustix::fs::FileType::Fifo,
            rustix::fs::Mode::from_raw_mode(0o600),
            0,
        )
        .unwrap();
        // Returns at once instead of waiting for a writer.
        assert!(tail(&fifo, 10).is_err());
    }

    /// A regular file of root's is not a console log, even one that all may read.
    #[test]
    fn a_file_of_root_s_is_not_read() {
        if skip() {
            return;
        }
        let path = Path::new("/etc/passwd");
        assert_eq!(std::fs::metadata(path).unwrap().uid(), 0);
        let e = tail(path, 10).unwrap_err();
        assert_eq!(e.kind(), io::ErrorKind::InvalidData, "{e}");
    }

    #[test]
    fn a_long_log_keeps_its_end() {
        if skip() {
            return;
        }
        // Beside this test's program: on a disk's file system, where /tmp may be in memory (tmpfs
        // cannot cut files).
        let target = std::env::current_exe().unwrap();
        let dir = tempfile::tempdir_in(target.parent().unwrap()).unwrap();
        let path = dir.path().join("console.log");
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&path)
            .unwrap();
        let line = b"0123456789abcdef";
        let total = (KEEP + SLACK) * 2;
        for _ in 0..total / line.len() as u64 {
            f.write_all(line).unwrap();
        }
        f.sync_all().unwrap();
        trim(&path).unwrap();
        let m = std::fs::metadata(&path).unwrap();
        // Cut, or started over only where the file system cannot cut files.
        let mut probe = tempfile::tempfile_in(dir.path()).unwrap();
        probe.write_all(&vec![0; 2 * BLOCK as usize]).unwrap();
        let cuts = rustix::fs::fallocate(&probe, FallocateFlags::COLLAPSE_RANGE, 0, BLOCK).is_ok();
        assert!(
            (KEEP..KEEP + BLOCK).contains(&m.len()) && m.blocks() * 512 <= KEEP + 2 * BLOCK
                || !cuts && m.len() == 0,
            "{m:?}"
        );
        if cuts {
            let end = tail(&path, KEEP).unwrap();
            assert_eq!(end.len() as u64, KEEP);
            assert!(end.chunks(line.len()).all(|c| c == line));
            // Appends go on at the end.
            f.write_all(b"login: ").unwrap();
            assert!(tail(&path, 100).unwrap().ends_with(b"login: "));
        }
    }
}

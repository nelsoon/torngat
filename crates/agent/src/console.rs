//! Instances' console logs: QEMU appends the serial console to a file in the instance's state
//! directory, which the agent reads the end of and keeps small.
//!
//! - The directory belongs to the instance's user, so a QEMU taken over by its guest controls
//!   what is in it. The agent (root) opens the log without following a symlink and without
//!   blocking, and only uses it if it is a regular file with one link not owned by root: never
//!   another file it would leak or a FIFO it would hang on.
//! - The log keeps its last [`KEEP`] bytes. What is before is punched out (the file keeps its
//!   size, and its start reads as zeros), so QEMU writes on at its end. Where holes cannot be
//!   punched, the log starts over instead.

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
/// Holes are punched in whole blocks.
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
    // What was punched out, if the read starts there.
    let start = out.iter().position(|&b| b != 0).unwrap_or(out.len());
    out.drain(..start);
    Ok(out)
}

/// Trims the log at `path` to about its last [`KEEP`] bytes, if it grew past them.
pub fn trim(path: &Path) -> io::Result<()> {
    let Some(f) = open(path, true)? else {
        return Ok(());
    };
    let m = f.metadata()?;
    // What the log takes on disk: what was punched out does not count.
    if m.blocks().saturating_mul(512) <= KEEP + SLACK {
        return Ok(());
    }
    let end = m.len().saturating_sub(KEEP) / BLOCK * BLOCK;
    // Preallocated, not written: nothing to punch.
    if end == 0 {
        return Ok(());
    }
    match rustix::fs::fallocate(
        &f,
        FallocateFlags::PUNCH_HOLE | FallocateFlags::KEEP_SIZE,
        0,
        end,
    ) {
        Ok(()) => Ok(()),
        Err(rustix::io::Errno::OPNOTSUPP) => Ok(f.set_len(0)?),
        Err(e) => Err(e.into()),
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

    #[test]
    fn a_long_log_keeps_its_end() {
        if skip() {
            return;
        }
        let dir = tempfile::tempdir().unwrap();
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
        let on_disk = m.blocks() * 512;
        // Punched out, or started over where the file system cannot punch holes.
        assert!(
            m.len() == total && on_disk <= KEEP + 2 * BLOCK || m.len() == 0,
            "{m:?}"
        );
        if m.len() == total {
            let end = tail(&path, KEEP).unwrap();
            assert_eq!(end.len() as u64, KEEP);
            assert!(end.chunks(line.len()).all(|c| c == line));
            // Appends go on at the end.
            f.write_all(b"login: ").unwrap();
            assert!(tail(&path, 100).unwrap().ends_with(b"login: "));
        }
    }
}

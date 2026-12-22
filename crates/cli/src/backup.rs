//! `torngat backup`: the cluster's encrypted backup, saved to a file as the cluster sent it.
//!
//! The backup is written to a temporary file beside the target as it arrives, and takes the
//! target's name only when its SHA-256 is the one the API sent with it (`Repr-Digest`, RFC 9530),
//! both as received and as read back. Nothing of its content is in a message.

use crate::http::{self, Client};
use crate::input::path_arg;
use crate::output::FileArg;
use base64::Engine as _;
use clap::Subcommand;
use sha2::{Digest, Sha256};
use std::fs::File;
use std::io::{Read, Seek, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

#[derive(Subcommand, Debug)]
pub(crate) enum BackupCmd {
    /// Make a backup of the cluster and save it, encrypted, in a new file only you can read; its
    /// SHA-256 is printed. An existing file is never replaced, and the file is there only once it
    /// is whole and is what the cluster sent. It opens with the recovery code alone
    Save {
        /// The new file, in a folder that exists
        #[arg(value_parser = path_arg())]
        file: PathBuf,
    },
}

const BACKUP: &str = "/v1/platform/backup";

/// How long the API may take to make the backup: it answers only once the backup is whole.
const MADE_WITHIN: Duration = Duration::from_secs(600);

/// `backup save`. On any failure, and on Ctrl-C, the temporary file is removed.
pub(crate) async fn save(c: &Client, file: &Path) -> Result<(), String> {
    // A path the user gave is never printed: named by where it was given.
    let file = FileArg::given(file.to_owned(), "backup save");
    let saved = tokio::select! {
        saved = download(c, &file) => saved,
        Ok(()) = tokio::signal::ctrl_c() => Err("interrupted".into()),
    };
    let hash = saved.map_err(|e| format!("{e}. Nothing was saved in {file}"))?;
    println!("{}", torngat_pki::hex(&hash));
    eprintln!(
        "Backup saved in {file} (only you can read it). The line above is its SHA-256: keep it, to \
         check a copy with sha256sum. It proves that the copy is what the cluster sent; only a test \
         restore proves that it opens with the recovery code."
    );
    Ok(())
}

/// The backup in the new file `file`, and its SHA-256. Dropped before its end, it leaves nothing.
async fn download(c: &Client, file: &FileArg) -> Result<[u8; 32], String> {
    let path = file.path();
    let fail = |e: std::io::Error| format!("cannot write {file}: {e}");
    let exists = || format!("{file} exists, and is not replaced: give a new name");
    // Before the backup is made; checked again, by the system, when the file takes its name.
    if path.symlink_metadata().is_ok() {
        return Err(exists());
    }
    let dir = path
        .parent()
        .filter(|d| !d.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    // Mode 0600, and removed when dropped. Its errors name the path: only their kind is shown.
    let tmp = tempfile::Builder::new()
        .prefix(".torngat-backup-")
        .tempfile_in(dir)
        .map_err(|e| format!("cannot make a file in the folder of {file}: {}", e.kind()))?;

    let mut answer = c
        .fetch("GET", BACKUP, None, MADE_WITHIN)
        .await
        .map_err(|e| refused(&e))?;
    let sent = answer.header("repr-digest").and_then(sent_sha256).ok_or(
        "the controller sent no SHA-256 with the backup, so it cannot be checked: it runs an \
         earlier release than this command; update it",
    )?;
    let mut received = Sha256::new();
    while let Some(part) = answer
        .chunk()
        .await
        .map_err(|e| format!("the backup did not arrive whole: {e}"))?
    {
        received.update(&part);
        tmp.as_file().write_all(&part).map_err(fail)?;
    }
    if received.finalize()[..] != sent {
        return Err("what arrived is not the backup the cluster sent (another SHA-256)".into());
    }
    if written_sha256(tmp.as_file()).map_err(fail)? != sent {
        return Err(
            "what was read back from the disk is not what was written (another SHA-256): check \
             the disk"
                .into(),
        );
    }
    tmp.persist_noclobber(path)
        .map_err(|e| match e.error.kind() {
            std::io::ErrorKind::AlreadyExists => exists(),
            _ => fail(e.error),
        })?;
    if let Err(e) = File::open(dir).and_then(|d| d.sync_all()) {
        eprintln!(
            "note: the folder of {file} could not be synced ({e}): the file may be gone after a \
             power loss in the next seconds"
        );
    }
    Ok(sent)
}

/// Why the API gave no backup, and what to do.
fn refused(e: &http::ApiError) -> String {
    match e.status {
        409 => format!("another backup is being made now: try again when it is done ({e})"),
        503 => format!("the cluster cannot make a backup now: try again in a moment ({e})"),
        _ => e.to_string(),
    }
}

/// The SHA-256 in a `Repr-Digest` header (RFC 9530): a dictionary (RFC 8941) that may hold
/// other algorithms, `sha-256=:<base64>:`. `None` without one that can be read.
fn sent_sha256(header: &str) -> Option<[u8; 32]> {
    let text = header
        .split(',')
        .find_map(|d| d.trim().strip_prefix("sha-256=:"))?
        .strip_suffix(':')?;
    let hash = base64::engine::general_purpose::STANDARD
        .decode(text)
        .ok()?;
    hash.try_into().ok()
}

/// The SHA-256 of what is on the disk: synced, then read again, not from memory where the system
/// lets go of its copy.
fn written_sha256(mut file: &File) -> std::io::Result<[u8; 32]> {
    file.sync_all()?;
    // Only advice: where it is not taken, the copy in memory is read.
    let _ = rustix::fs::fadvise(file, 0, None, rustix::fs::Advice::DontNeed);
    file.rewind()?;
    let mut hash = Sha256::new();
    let mut part = vec![0; 1 << 16];
    loop {
        match file.read(&mut part)? {
            0 => return Ok(hash.finalize().into()),
            n => hash.update(&part[..n]),
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    /// SHA-256 of `abc` (FIPS 180-4 example), as `Repr-Digest` has it.
    const ABC: &str = "ungWv48Bz+pBQUDeXa4iI7ADYaOWF3qctBD/YfIAFa0=";

    #[test]
    fn the_digest_header_is_read_strictly() {
        let want: [u8; 32] = Sha256::digest(b"abc").into();
        for good in [
            format!("sha-256=:{ABC}:"),
            format!("sha-512=:AAAA:, sha-256=:{ABC}:"),
        ] {
            assert_eq!(sent_sha256(&good), Some(want), "{good}");
        }
        for bad in [
            String::new(),
            ABC.to_owned(),
            format!("sha-256={ABC}"),
            format!("sha-256=:{ABC}"),
            format!("sha-512=:{ABC}:"),
            "sha-256=::".to_owned(),
            "sha-256=:AAAA:".to_owned(),
            "sha-256=:not base64:".to_owned(),
        ] {
            assert_eq!(sent_sha256(&bad), None, "{bad}");
        }
    }

    /// What is hashed is what the file holds, from its start, wherever the last write ended.
    #[test]
    fn the_file_is_read_back_whole() {
        let f = tempfile::tempfile().unwrap();
        let data: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
        (&f).write_all(&data).unwrap();
        assert_eq!(written_sha256(&f).unwrap()[..], Sha256::digest(&data)[..]);
        (&f).seek(std::io::SeekFrom::Start(100_000)).unwrap();
        (&f).write_all(b"x").unwrap();
        assert_ne!(written_sha256(&f).unwrap()[..], Sha256::digest(&data)[..]);
    }
}

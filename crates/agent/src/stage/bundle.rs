//! The files of one version, as `image/build.sh` writes them and the operator copied them to a
//! directory on the node: the boot image `torngat_V.efi` and the three partitions
//! `torngat_V.<usr-x86-64|usr-x86-64-verity|usr-x86-64-verity-sig>.<UUID>.raw`.
//!
//! The boot image and the signature partition are read into memory (with their size limits): the
//! checks run on these bytes and exactly these bytes are installed. The two big partition files
//! are opened once and read through the open files; what reaches the disk is verified against the
//! signed root hash afterwards, so a file that changes meanwhile is caught there.

use std::fs::File;
use std::io::Read;
use std::path::Path;

use torngat_hostupdate::pe::MAX_UKI_SIZE;
use torngat_hostupdate::verity::VERITY_SIG_SIZE;
use torngat_hostupdate::version::{self, PartitionKind};

use super::StageError;

/// The files of a bundle.
#[derive(Debug)]
pub struct Files {
    pub uki_name: String,
    pub uki: Vec<u8>,
    pub usr_name: String,
    pub usr: File,
    pub usr_len: u64,
    pub verity_name: String,
    pub verity: File,
    pub verity_len: u64,
    pub sig_name: String,
    pub sig: Vec<u8>,
}

fn bad(what: impl std::fmt::Display) -> StageError {
    StageError::Bundle(what.to_string())
}

fn open(dir: &Path, name: &str) -> Result<(File, u64), StageError> {
    let path = dir.join(name);
    // Not a link, not a directory: the file itself.
    let meta = std::fs::symlink_metadata(&path).map_err(|e| bad(format!("{name}: {e}")))?;
    if !meta.is_file() {
        return Err(bad(format!("{name} is not a regular file")));
    }
    let file = File::open(&path).map_err(|e| bad(format!("{name}: {e}")))?;
    let len = file
        .metadata()
        .map_err(|e| bad(format!("{name}: {e}")))?
        .len();
    Ok((file, len))
}

fn read_capped(dir: &Path, name: &str, cap: usize) -> Result<Vec<u8>, StageError> {
    let (file, _) = open(dir, name)?;
    let mut out = Vec::new();
    file.take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| bad(format!("{name}: {e}")))?;
    if out.len() > cap {
        return Err(bad(format!("{name} is larger than {cap} bytes")));
    }
    Ok(out)
}

/// Reads the bundle in `dir`: exactly one boot image and one file of each partition, named as the
/// build names them (other files are ignored; a `.efi` or `.raw` file named otherwise is not).
pub fn load(dir: &Path) -> Result<Files, StageError> {
    let mut uki = None;
    let mut parts: [Option<String>; 3] = [None, None, None];
    let kinds = [
        PartitionKind::Usr,
        PartitionKind::UsrVerity,
        PartitionKind::UsrVeritySig,
    ];
    let entries = std::fs::read_dir(dir).map_err(|e| bad(format!("{}: {e}", dir.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| bad(format!("{}: {e}", dir.display())))?;
        let Ok(name) = entry.file_name().into_string() else {
            continue;
        };
        let slot = if name.ends_with(".efi") {
            version::uki_file(&name)?;
            &mut uki
        } else if name.ends_with(".raw") {
            let k = kinds
                .iter()
                .position(|&k| version::partition_file(&name, k).is_ok());
            let k = k.ok_or_else(|| bad(format!("{name} is not a file the build writes")))?;
            &mut parts[k]
        } else {
            continue;
        };
        if slot.replace(name).is_some() {
            return Err(bad("two files of the same kind"));
        }
    }
    let (Some(uki_name), [Some(usr_name), Some(verity_name), Some(sig_name)]) = (uki, parts) else {
        return Err(bad(
            "the directory does not hold the boot image and the three partitions",
        ));
    };
    let (usr, usr_len) = open(dir, &usr_name)?;
    let (verity, verity_len) = open(dir, &verity_name)?;
    Ok(Files {
        uki: read_capped(dir, &uki_name, MAX_UKI_SIZE)?,
        sig: read_capped(dir, &sig_name, VERITY_SIG_SIZE)?,
        uki_name,
        usr_name,
        usr,
        usr_len,
        verity_name,
        verity,
        verity_len,
        sig_name,
    })
}

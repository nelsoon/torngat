//! Copies of a node's membership set aside by a restore in place, and the store a recovery
//! (`torngatd recover-store`) replaced: `replaced/<cluster uid>-<UTC
//! time>/` in the state directory (0700), holding `store/` and `member/` as they were, and
//! `section.json`, the member section and the mark of a cleared membership that `node.json` held
//! ([`Section`]). A store without a cluster uid file is set aside as `unknown-<UTC time>`. A
//! second copy set aside within the same second takes a suffix, `-2`, then `-3`, and so on. A
//! layout fixed now, because what comes later reads it (a member's stand-down, the salvage of
//! what a backup lacks): known answers `the_set_aside_layout_known_answer`,
//! `a_second_copy_within_the_same_second_gets_its_own_directory`.
//!
//! Nothing deletes them but `torngatd member reset --replaced`, after its confirmation: a restore
//! never does, and a second restore makes a second directory. They hold an old store (wrapped
//! keys, old administrator keys), so `member reset` lists the ones it finds.
//!
//! A restore in place that was cut part-way is run again, and sets aside what it finds then, so a
//! reader of these copies must take them as they come: a copy split across two directories (a cut
//! between the moves: `store/` in one, `member/` in the next, named `unknown-…` as its store is
//! gone), a directory without `section.json` (a cut before it was written) or with nothing else
//! (a cut after the moves: the rerun sets aside the section alone), and a copy whose `section.json`
//! is not its store's (a cut after the restored store was made: that store is set aside with the
//! section `node.json` still held, of the store before it). The cluster uid in a copy's name is
//! its store's, when it has one; the section names the membership `node.json` held.

use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::member::{self, Cleared, MemberConfig};
use crate::{NodeConfig, Res};

/// The directory of the copies set aside, in the state directory.
pub(crate) const DIR: &str = "replaced";

/// The file of a copy that holds what `node.json` held of the membership.
pub(crate) const SECTION_FILE: &str = "section.json";

/// The format version of [`Section`].
const VERSION: u32 = 1;

/// What `node.json` held of the membership set aside (`section.json`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Section {
    pub version: u32,
    /// The member section, if it had one.
    pub member: Option<MemberConfig>,
    /// The mark of a cleared membership, if it had one.
    pub cleared_member: Option<Cleared>,
}

/// The name of a copy of the store of cluster `uid` (`None`: no cluster uid file) set aside at
/// `now`: `<uid>-<YYYYMMDDTHHMMSSZ>`, or `unknown-<…>`.
pub(crate) fn name(uid: Option<torngat_store::ClusterUid>, now: OffsetDateTime) -> Res<String> {
    let format = time::format_description::parse_borrowed::<2>(
        "[year][month][day]T[hour][minute][second]Z",
    )?;
    let when = now.to_offset(time::UtcOffset::UTC).format(&format)?;
    Ok(match uid {
        Some(uid) => format!("{uid}-{when}"),
        None => format!("unknown-{when}"),
    })
}

/// Sets aside this node's membership as `cfg` (its `node.json`) and the state directory `data`
/// hold it: a new directory under [`DIR`] ([`name`], with a suffix `-2`, `-3`, ... when a copy of
/// that name is there already, at most [`SAME_NAME`]), with `section.json` written first, then
/// `store/` and
/// `member/` moved into it (those that exist). Nothing is deleted. `None` when there is nothing
/// to set aside (no store, no member directory, no section and no mark). The directory made.
pub(crate) fn set_aside(
    data: &Path,
    cfg: &NodeConfig,
    now: OffsetDateTime,
) -> Res<Option<PathBuf>> {
    let dirs = member::member_dirs(data);
    let present: Vec<&PathBuf> = dirs.iter().filter(|d| d.exists()).collect();
    if present.is_empty() && cfg.member.is_none() && cfg.cleared_member.is_none() {
        return Ok(None);
    }
    let store = member::store_dir(data);
    let uid = torngat_store::ClusterUid::read(&store).map_err(|e| {
        format!(
            "{}: {e}",
            store.join(torngat_store::cluster::FILE).display()
        )
    })?;
    let to = prepare(data, cfg, uid, now)?;
    move_in(data, &to)?;
    Ok(Some(to))
}

/// The first half of [`set_aside`]: a new directory for a copy of the store of cluster `uid`
/// ([`name`] at `now`, with a suffix when taken) holding `section.json` of `cfg`, durably; nothing
/// moved yet. The directory made.
pub(crate) fn prepare(
    data: &Path,
    cfg: &NodeConfig,
    uid: Option<torngat_store::ClusterUid>,
    now: OffsetDateTime,
) -> Res<PathBuf> {
    let root = data.join(DIR);
    crate::private_dir(&root)?;
    let to = made_dir(&root, &name(uid, now)?)?;
    fill(data, cfg, &to)?;
    Ok(to)
}

/// The name [`prepare`] would give a directory now: [`name`] of `uid` at `now`, with the first
/// suffix not taken. For a caller that records the name before the directory is made
/// ([`prepare_named`]).
pub(crate) fn free_name(
    data: &Path,
    uid: Option<torngat_store::ClusterUid>,
    now: OffsetDateTime,
) -> Res<String> {
    let root = data.join(DIR);
    let base = name(uid, now)?;
    (1..=SAME_NAME)
        .map(|n| suffixed(&base, n))
        .find(|n| !root.join(n).exists())
        .ok_or_else(|| {
            format!(
                "{}: {SAME_NAME} copies of that name are there already",
                root.join(&base).display()
            )
            .into()
        })
}

/// [`prepare`] under `name` (from [`free_name`]), which must not be there yet.
pub(crate) fn prepare_named(data: &Path, cfg: &NodeConfig, name: &str) -> Res<()> {
    let root = data.join(DIR);
    crate::private_dir(&root)?;
    let to = root.join(name);
    std::fs::create_dir(&to).map_err(|e| format!("{}: {e}", to.display()))?;
    fill(data, cfg, &to)
}

/// Writes `section.json` of `cfg` in `to`, a directory just made, and syncs.
fn fill(data: &Path, cfg: &NodeConfig, to: &Path) -> Res<()> {
    crate::private_dir(to)?;
    let section = Section {
        version: VERSION,
        member: cfg.member.clone(),
        cleared_member: cfg.cleared_member.clone(),
    };
    crate::write_private(
        &to.join(SECTION_FILE),
        &serde_json::to_vec_pretty(&section)?,
    )?;
    sync(data, to)
}

/// The second half of [`set_aside`]: moves `store/` and `member/` of `data`, those still there,
/// into `to` (made by [`prepare`]), and syncs. Run again after a cut, it moves what is left.
pub(crate) fn move_in(data: &Path, to: &Path) -> Res<()> {
    for d in member::member_dirs(data).iter().filter(|d| d.exists()) {
        let name = d.file_name().ok_or("a member directory without a name")?;
        std::fs::rename(d, to.join(name)).map_err(|e| format!("{}: {e}", d.display()))?;
    }
    sync(data, to)
}

/// Syncs `to`, the directory of the copies and `data`.
fn sync(data: &Path, to: &Path) -> Res<()> {
    for d in [to, &data.join(DIR), data] {
        std::fs::File::open(d)?.sync_all()?;
    }
    Ok(())
}

/// How many copies of one name [`set_aside`] makes in one second, at most.
const SAME_NAME: u32 = 100;

/// Makes the directory `base`, or `base-2`, `base-3`, ... the first that is not there, in `root`.
fn made_dir(root: &Path, base: &str) -> Res<PathBuf> {
    for n in 1..=SAME_NAME {
        let to = root.join(suffixed(base, n));
        match std::fs::create_dir(&to) {
            Ok(()) => return Ok(to),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("{}: {e}", to.display()).into()),
        }
    }
    Err(format!(
        "{}: {SAME_NAME} copies of that name are there already",
        root.join(base).display()
    )
    .into())
}

/// `base`, or `base-n` from the second on.
fn suffixed(base: &str, n: u32) -> String {
    match n {
        1 => base.to_owned(),
        n => format!("{base}-{n}"),
    }
}

/// The copies set aside in `data`, by name.
pub(crate) fn list(data: &Path) -> Res<Vec<PathBuf>> {
    let root = data.join(DIR);
    let entries = match std::fs::read_dir(&root) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(e) => return Err(format!("{}: {e}", root.display()).into()),
    };
    let mut found = Vec::new();
    for e in entries {
        found.push(e?.path());
    }
    found.sort();
    Ok(found)
}

/// Refuses a `replaced` in `data` that is a symlink: what it points at is not ours to list or
/// delete.
pub(crate) fn refuse_symlink(data: &Path) -> Res<()> {
    let root = data.join(DIR);
    match std::fs::symlink_metadata(&root) {
        Ok(m) if m.file_type().is_symlink() => {
            Err(format!("{} is a symlink: refused", root.display()).into())
        }
        Ok(_) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(format!("{}: {e}", root.display()).into()),
    }
}

/// Deletes every copy set aside in `data` (`torngatd member reset --replaced`), and the directory
/// that held them; refused when `replaced` is a symlink ([`refuse_symlink`]). The copies deleted.
pub(crate) fn remove_all(data: &Path) -> Res<Vec<PathBuf>> {
    refuse_symlink(data)?;
    let found = list(data)?;
    for p in &found {
        let gone = if p.is_dir() {
            std::fs::remove_dir_all(p)
        } else {
            std::fs::remove_file(p)
        };
        gone.map_err(|e| format!("{}: {e}", p.display()))?;
    }
    let root = data.join(DIR);
    match std::fs::remove_dir(&root) {
        Ok(()) => std::fs::File::open(data)?.sync_all()?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", root.display()).into()),
    }
    Ok(found)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Known answers: only ever added to. The names and the section file's form are an at-rest
    /// layout that later releases read.
    #[test]
    fn the_set_aside_layout_known_answer() {
        assert_eq!((DIR, SECTION_FILE), ("replaced", "section.json"));
        let at = OffsetDateTime::from_unix_timestamp(1_798_761_605).unwrap();
        let uid = torngat_store::ClusterUid::from_bytes([0x11; 16]);
        assert_eq!(
            name(Some(uid), at).unwrap(),
            "11111111111111111111111111111111-20270101T000005Z"
        );
        assert_eq!(name(None, at).unwrap(), "unknown-20270101T000005Z");
        let section = Section {
            version: VERSION,
            member: Some(MemberConfig::controller(4, uid)),
            cleared_member: Some(Cleared {
                version: member::VERSION,
                cluster: "22".repeat(16),
                id: 3,
            }),
        };
        let text = r#"{"version":1,"member":{"version":1,"id":4,"cluster":"11111111111111111111111111111111","kind":"controller"},"cleared_member":{"version":1,"cluster":"22222222222222222222222222222222","id":3}}"#;
        assert_eq!(serde_json::to_string(&section).unwrap(), text);
        assert_eq!(serde_json::from_str::<Section>(text).unwrap(), section);
        let none = r#"{"version":1,"member":null,"cleared_member":null}"#;
        let empty = Section {
            version: VERSION,
            member: None,
            cleared_member: None,
        };
        assert_eq!(serde_json::to_string(&empty).unwrap(), none);
    }

    /// Two copies set aside within one second (a restore in place cut, then run again at once)
    /// get two directories: the second name takes a suffix, `-2`, then `-3`, and so on.
    #[test]
    fn a_second_copy_within_the_same_second_gets_its_own_directory() {
        let data = tempfile::tempdir().unwrap();
        let d = data.path();
        let cfg: NodeConfig =
            serde_json::from_str(r#"{"role":"agent","name":"n1","controller":null}"#).unwrap();
        let at = OffsetDateTime::from_unix_timestamp(1_798_761_605).unwrap();
        let mut made = Vec::new();
        for _ in 0..3 {
            std::fs::create_dir(d.join("member")).unwrap();
            made.push(set_aside(d, &cfg, at).unwrap().unwrap());
        }
        let names: Vec<_> = made
            .iter()
            .map(|p| p.file_name().unwrap().to_str().unwrap().to_owned())
            .collect();
        assert_eq!(
            names,
            [
                "unknown-20270101T000005Z",
                "unknown-20270101T000005Z-2",
                "unknown-20270101T000005Z-3"
            ]
        );
        for p in &made {
            assert!(p.join("member").is_dir(), "{}", p.display());
        }
        assert_eq!(list(d).unwrap(), made);
    }
}

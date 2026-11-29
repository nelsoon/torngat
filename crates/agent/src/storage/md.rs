//! md RAID arrays under an LVM volume group: their health, read from `/sys/block/mdN/md`, and their
//! checks (the md word for a scrub).
//!
//! The operator makes the arrays and lists them in `/etc/mdadm/mdadm.conf`; the host assembles only
//! those, at boot, from disks only. An array built on a decrypted volume of an instance or on a zvol
//! (whose content the tenant chose) is refused, however it was assembled.

use std::collections::BTreeSet;
use std::path::PathBuf;

use torngat_proto::storage::v1::{PoolHealth, Scan, pool_health::State, scan};

use super::crypt::tenant_device;

/// What sysfs says of one array.
#[derive(Debug, Default, PartialEq, Eq)]
pub(crate) struct Array {
    pub name: String,
    level: String,
    array_state: String,
    degraded: u64,
    raid_disks: u64,
    sync_action: String,
    /// Done and total sectors of the running sync, if any.
    sync_completed: Option<(u64, u64)>,
    mismatch_cnt: u64,
    /// Read errors that md corrected, over its members.
    errors: u64,
    faulty: u64,
}

/// The array's name (`mdN`) if `dev` (a physical volume's device) is one, or a partition of one.
pub(crate) fn array_of(dev: &str) -> Option<String> {
    let real = std::fs::canonicalize(dev).ok()?;
    let name = real.file_name()?.to_str()?;
    let array = match name.rsplit_once('p') {
        Some((a, part)) if !part.is_empty() && part.bytes().all(|b| b.is_ascii_digit()) => a,
        _ => name,
    };
    is_array(array).then(|| array.to_owned())
}

fn is_array(name: &str) -> bool {
    name.strip_prefix("md")
        .is_some_and(|n| !n.is_empty() && n.bytes().all(|b| b.is_ascii_digit()))
}

/// Where sysfs is: `/sys`, or a copy in tests.
#[derive(Debug, Clone)]
pub(crate) struct Sysfs(pub PathBuf);

impl Default for Sysfs {
    fn default() -> Self {
        Self(PathBuf::from("/sys"))
    }
}

impl Sysfs {
    /// Every block device, partitions included (`/sys/block` has whole devices only).
    fn block(&self, name: &str) -> PathBuf {
        self.0.join("class/block").join(name)
    }

    /// Array `name` as sysfs shows it now.
    pub(crate) fn array(&self, name: &str) -> Array {
        let md = self.block(name).join("md");
        let get = |f: &str| crate::read_trimmed(&md.join(f));
        let int = |f: &str| get(f).parse().unwrap_or_default();
        let mut a = Array {
            name: name.to_owned(),
            level: get("level"),
            array_state: get("array_state"),
            degraded: int("degraded"),
            raid_disks: int("raid_disks"),
            sync_action: get("sync_action"),
            sync_completed: parse_completed(&get("sync_completed")),
            mismatch_cnt: int("mismatch_cnt"),
            ..Default::default()
        };
        for member in std::fs::read_dir(&md).into_iter().flatten().flatten() {
            if !member.file_name().to_string_lossy().starts_with("dev-") {
                continue;
            }
            let p = member.path();
            a.errors = a.errors.saturating_add(
                crate::read_trimmed(&p.join("errors"))
                    .parse()
                    .unwrap_or_default(),
            );
            if crate::read_trimmed(&p.join("state"))
                .split(',')
                .any(|s| s == "faulty")
            {
                a.faulty += 1;
            }
        }
        a
    }

    /// Devices under array `name` (also through nested arrays and mappings) that hold what a tenant
    /// wrote.
    pub(crate) fn foreign(&self, name: &str) -> Vec<String> {
        let mut out = Vec::new();
        let mut seen = BTreeSet::new();
        let mut todo = vec![name.to_owned()];
        while let Some(n) = todo.pop() {
            for slave in std::fs::read_dir(self.block(&n).join("slaves"))
                .into_iter()
                .flatten()
                .flatten()
            {
                let s = slave.file_name().to_string_lossy().into_owned();
                if !seen.insert(s.clone()) {
                    continue;
                }
                let dir = self.block(&s);
                let dm = crate::read_trimmed(&dir.join("dm/name"));
                if tenant_device(&s, Some(&dm)) {
                    out.push(s);
                } else if dir.join("partition").exists() {
                    // A partition has no slaves: what is under the device it is a part of counts.
                    let parent = std::fs::canonicalize(&dir)
                        .ok()
                        .and_then(|p| Some(p.parent()?.file_name()?.to_str()?.to_owned()));
                    if let Some(parent) = parent.filter(|p| seen.insert(p.clone())) {
                        todo.push(parent);
                    }
                } else {
                    // What is under it counts too.
                    todo.push(s);
                }
            }
        }
        out
    }
}

/// `"done / total"` sectors, or `none`.
fn parse_completed(s: &str) -> Option<(u64, u64)> {
    let (done, total) = s.split_once('/')?;
    Some((done.trim().parse().ok()?, total.trim().parse().ok()?))
}

impl Array {
    /// It can be checked now: redundant, complete and idle.
    pub(crate) fn checkable(&self) -> bool {
        self.redundant() && self.degraded == 0 && self.sync_action == "idle"
    }

    /// A check runs.
    pub(crate) fn checking(&self) -> bool {
        matches!(self.sync_action.as_str(), "check" | "repair")
    }

    /// It keeps working with a device gone.
    pub(crate) fn redundant(&self) -> bool {
        matches!(
            self.level.as_str(),
            "raid1" | "raid4" | "raid5" | "raid6" | "raid10"
        )
    }
}

/// Keeps the worse of the two in `w`.
fn worse(w: &mut State, s: State) {
    let rank = |s: State| match s {
        State::Unspecified => 0,
        State::Healthy => 1,
        State::Degraded => 2,
        State::Faulted => 3,
    };
    if rank(s) > rank(*w) {
        *w = s;
    }
}

/// The worst of the arrays, with their counts, on top of `base` (the volume group's own health).
pub(crate) fn health(mut h: PoolHealth, arrays: &[Array]) -> PoolHealth {
    let mut why: Vec<String> = (!h.message.is_empty())
        .then(|| h.message.clone())
        .into_iter()
        .collect();
    let mut worst = h.state();
    for a in arrays {
        let n = &a.name;
        h.read_errors = h.read_errors.saturating_add(a.errors);
        h.last_scrub_errors = h.last_scrub_errors.saturating_add(a.mismatch_cnt);
        let stopped = matches!(a.array_state.as_str(), "" | "clear" | "inactive" | "broken");
        if stopped || (!a.redundant() && (a.faulty > 0 || a.degraded > 0)) {
            worse(&mut worst, State::Faulted);
            why.push(format!(
                "{n}: {}",
                if stopped {
                    "not running"
                } else {
                    "a device failed"
                }
            ));
        } else if a.degraded > 0 {
            worse(&mut worst, State::Degraded);
            why.push(format!(
                "{n}: {} of {} device(s) missing",
                a.degraded, a.raid_disks
            ));
        } else {
            worse(&mut worst, State::Healthy);
        }
        let kind = match a.sync_action.as_str() {
            "resync" | "recover" | "reshape" => scan::Kind::Resilver,
            "check" | "repair" => scan::Kind::Scrub,
            _ => continue,
        };
        let percent = match a.sync_completed {
            Some((done, total)) if total > 0 => {
                u32::try_from((u128::from(done) * 100 / u128::from(total)).min(100)).unwrap_or(100)
            }
            _ => 0,
        };
        // A rebuild is shown first, then the least advanced.
        let shown = h.scan.as_ref().map(|s| (s.kind(), s.percent));
        let replace = match shown {
            None => true,
            Some((k, p)) => {
                (kind == scan::Kind::Resilver && k != scan::Kind::Resilver)
                    || (kind == k && percent < p)
            }
        };
        if replace {
            h.scan = Some(Scan {
                kind: kind.into(),
                percent,
            });
        }
    }
    h.state = worst.into();
    h.message = if worst == State::Healthy {
        String::new()
    } else {
        why.join(", ")
    };
    h
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::storage::driver::healthy;

    /// A sysfs with array `name` and its members (`dev-<m>` state, errors), each a slave.
    fn array(
        root: &std::path::Path,
        name: &str,
        files: &[(&str, &str)],
        members: &[(&str, &str, u64)],
    ) {
        let md = root.join("class/block").join(name).join("md");
        std::fs::create_dir_all(&md).unwrap();
        for (f, v) in files {
            std::fs::write(md.join(f), format!("{v}\n")).unwrap();
        }
        let slaves = root.join("class/block").join(name).join("slaves");
        std::fs::create_dir_all(&slaves).unwrap();
        for (m, state, errors) in members {
            let d = md.join(format!("dev-{m}"));
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("state"), state).unwrap();
            std::fs::write(d.join("errors"), errors.to_string()).unwrap();
            std::fs::create_dir_all(slaves.join(m)).unwrap();
            std::fs::create_dir_all(root.join("class/block").join(m)).unwrap();
        }
    }

    fn mirror(
        root: &std::path::Path,
        name: &str,
        extra: &[(&str, &str)],
        members: &[(&str, &str, u64)],
    ) {
        let mut files = vec![
            ("level", "raid1"),
            ("array_state", "clean"),
            ("degraded", "0"),
            ("raid_disks", "2"),
            ("sync_action", "idle"),
            ("sync_completed", "none"),
            ("mismatch_cnt", "0"),
        ];
        for (k, v) in extra {
            files.retain(|(f, _)| f != k);
            files.push((k, v));
        }
        array(root, name, &files, members);
    }

    #[test]
    fn names() {
        assert!(is_array("md0") && is_array("md127"));
        assert!(!is_array("md") && !is_array("md0p1") && !is_array("dm-0") && !is_array("mdx"));
        assert_eq!(parse_completed("512 / 2048"), Some((512, 2048)));
        assert_eq!(parse_completed("none"), None);
        // Physical volumes on arrays, their partitions, or not.
        let dir = tempfile::tempdir().unwrap();
        for f in ["md0", "md12p3", "sda1", "mdp1"] {
            std::fs::write(dir.path().join(f), "").unwrap();
        }
        let of = |f: &str| array_of(dir.path().join(f).to_str().unwrap());
        assert_eq!(of("md0").as_deref(), Some("md0"));
        assert_eq!(of("md12p3").as_deref(), Some("md12"));
        assert_eq!((of("sda1"), of("mdp1"), of("gone")), (None, None, None));
    }

    #[test]
    fn health_of_arrays() {
        let dir = tempfile::tempdir().unwrap();
        let sys = Sysfs(dir.path().to_owned());
        let ok = [("sda", "in_sync", 0), ("sdb", "in_sync", 2)];
        mirror(dir.path(), "md0", &[], &ok);
        let a = sys.array("md0");
        assert!(a.redundant());
        assert!(a.checkable());
        let h = health(healthy(), &[a]);
        assert_eq!(
            (h.state(), h.read_errors, h.scan),
            (State::Healthy, 2, None)
        );
        assert_eq!(h.message, "");

        // One half gone, rebuilding onto a new one.
        mirror(
            dir.path(),
            "md1",
            &[
                ("degraded", "1"),
                ("sync_action", "recover"),
                ("sync_completed", "300 / 1000"),
            ],
            &[("sdc", "in_sync", 0), ("sdd", "spare", 0)],
        );
        // Another being checked, with mismatches.
        mirror(
            dir.path(),
            "md2",
            &[
                ("sync_action", "check"),
                ("sync_completed", "100 / 1000"),
                ("mismatch_cnt", "8"),
            ],
            &[("sde", "in_sync", 0), ("sdf", "in_sync", 0)],
        );
        assert!(!sys.array("md1").checkable());
        let arrays: Vec<_> = ["md0", "md1", "md2"].iter().map(|n| sys.array(n)).collect();
        let h = health(healthy(), &arrays);
        assert_eq!(h.state(), State::Degraded);
        assert_eq!(h.message, "md1: 1 of 2 device(s) missing");
        let s = h.scan.unwrap();
        assert_eq!((s.kind(), s.percent), (scan::Kind::Resilver, 30));
        assert_eq!(h.last_scrub_errors, 8);

        // Stopped, or a stripe that lost a device; the group's own state stays.
        array(
            dir.path(),
            "md3",
            &[("level", "raid1"), ("array_state", "inactive")],
            &[],
        );
        array(
            dir.path(),
            "md4",
            &[("level", "raid0"), ("array_state", "clean")],
            &[("sdg", "faulty", 0)],
        );
        assert!(!sys.array("md4").checkable());
        let base = PoolHealth {
            state: State::Faulted.into(),
            message: "1 physical volume(s) missing".into(),
            ..Default::default()
        };
        let h = health(base, &[sys.array("md3"), sys.array("md4")]);
        assert_eq!(h.state(), State::Faulted);
        assert_eq!(
            h.message,
            "1 physical volume(s) missing, md3: not running, md4: a device failed"
        );
        // Gone from sysfs.
        let h = health(healthy(), &[sys.array("md9")]);
        assert_eq!(
            (h.state(), h.message.as_str()),
            (State::Faulted, "md9: not running")
        );
    }

    #[test]
    fn arrays_on_volumes_of_instances_are_found() {
        let dir = tempfile::tempdir().unwrap();
        let sys = Sysfs(dir.path().to_owned());
        let dm = |n: &str, name: &str| {
            let d = dir.path().join("class/block").join(n).join("dm");
            std::fs::create_dir_all(&d).unwrap();
            std::fs::write(d.join("name"), format!("{name}\n")).unwrap();
        };
        mirror(
            dir.path(),
            "md0",
            &[],
            &[("sda", "in_sync", 0), ("dm-3", "in_sync", 0)],
        );
        dm("dm-3", "torngat-vol-0190");
        assert_eq!(sys.foreign("md0"), vec!["dm-3".to_owned()]);
        // Through another array, or under a mapping of the operator's.
        mirror(
            dir.path(),
            "md1",
            &[],
            &[("sdb", "in_sync", 0), ("zd16", "in_sync", 0)],
        );
        mirror(
            dir.path(),
            "md2",
            &[],
            &[("md1", "in_sync", 0), ("dm-1", "in_sync", 0)],
        );
        dm("dm-1", "data-cache");
        let under = dir.path().join("class/block/dm-1/slaves/dm-4");
        std::fs::create_dir_all(under).unwrap();
        dm("dm-4", "torngat-vol-0191");
        let mut f = sys.foreign("md2");
        f.sort();
        assert_eq!(f, vec!["dm-4".to_owned(), "zd16".to_owned()]);
        // On a partition of an array that is on a decrypted volume: sysfs links the partition
        // under its device.
        mirror(
            dir.path(),
            "md6",
            &[],
            &[("sdh", "in_sync", 0), ("dm-7", "in_sync", 0)],
        );
        dm("dm-7", "torngat-vol-0192");
        let devices = dir.path().join("devices/md6");
        std::fs::create_dir_all(devices.join("md6p1")).unwrap();
        std::fs::write(devices.join("md6p1/partition"), "1\n").unwrap();
        std::os::unix::fs::symlink(devices.join("md6p1"), dir.path().join("class/block/md6p1"))
            .unwrap();
        mirror(dir.path(), "md7", &[], &[("sdi", "in_sync", 0)]);
        std::fs::create_dir_all(dir.path().join("class/block/md7/slaves/md6p1")).unwrap();
        assert_eq!(sys.foreign("md7"), vec!["dm-7".to_owned()]);
        mirror(
            dir.path(),
            "md5",
            &[],
            &[("sdc", "in_sync", 0), ("nvme0n1", "in_sync", 0)],
        );
        assert!(sys.foreign("md5").is_empty());
    }
}

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use super::*;

/// A serving program's directory in `dir`, both of its parts filled.
fn filled(dir: &Path) -> PathBuf {
    let data = dir.join("serve");
    for f in [
        "tls/controller.key",
        "tls/controller.pem",
        "tls/api.key",
        "tls/api.pem",
        "tls/platform-api.key",
        "tls/platform-api.pem",
        "uploads/0b/part",
    ] {
        let p = data.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "x").unwrap();
    }
    data
}

fn entries(dir: &Path) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

/// S6-N5 (#144 S2-6f): the wipe leaves nothing of the serving program's three server keys and
/// uploads; run again it finds nothing and succeeds; it refuses as busy while a serving program
/// holds the directory, removing nothing.
#[test]
fn the_serving_wipe_empties_the_directory_only_while_no_one_holds_it() {
    let dir = tempfile::tempdir().unwrap();
    let data = filled(dir.path());
    assert_eq!(left(&data), ["tls", "uploads"].map(|d| data.join(d)));
    let serving = crate::hold(&data, BUSY).unwrap();
    let e = wipe(&data).unwrap_err();
    assert_eq!(crate::exit_status(&*e), crate::EXIT_BUSY, "{e}");
    assert!(data.join("tls/api.key").exists() && data.join("uploads/0b/part").exists());
    drop(serving);
    wipe(&data).unwrap();
    assert_eq!(entries(&data), 0);
    assert!(left(&data).is_empty());
    wipe(&data).unwrap();
}

/// S6-N5: cut at each of its steps (a sync that fails stands for a process gone before it), the
/// wipe does not succeed, and the next run finishes it. The keys go first; the directory is synced
/// after each removal, and also by a run that finds nothing left (the one before may have been cut
/// before its sync).
#[test]
fn a_serving_wipe_cut_at_any_step_is_finished_by_the_next() {
    let dir = tempfile::tempdir().unwrap();
    for cut in 1..=2 {
        let data = filled(dir.path());
        let mut syncs = 0;
        let cut_there = empty(&data, || {
            syncs += 1;
            assert!(!data.join("tls").exists(), "synced with the keys there");
            if syncs == cut {
                return Err(std::io::Error::other("cut"));
            }
            Ok(())
        });
        assert!(cut_there.is_err(), "{cut}");
        assert_eq!(data.join("uploads").exists(), cut == 1);
        wipe(&data).unwrap();
        assert_eq!(entries(&data), 0);
    }
    // Cut inside `tls/`: a key gone, its chain left.
    let data = filled(dir.path());
    std::fs::remove_file(data.join("tls/api.key")).unwrap();
    wipe(&data).unwrap();
    assert_eq!(entries(&data), 0);
    let mut syncs = 0;
    empty(&data, || {
        syncs += 1;
        Ok(())
    })
    .unwrap();
    assert_eq!(syncs, 2, "nothing left, still synced");
}

/// S6-N5: no removal goes through a symbolic link: one in place of a directory, or inside one, is
/// removed itself, and what it points to stays.
#[test]
fn the_serving_wipe_follows_no_link_out_of_the_directory() {
    use std::os::unix::fs::symlink;
    let dir = tempfile::tempdir().unwrap();
    let out = dir.path().join("elsewhere");
    std::fs::create_dir(&out).unwrap();
    std::fs::write(out.join("kept"), "x").unwrap();
    let data = filled(dir.path());
    symlink(&out, data.join("uploads/0b/link")).unwrap();
    symlink(out.join("kept"), data.join("uploads/file")).unwrap();
    std::fs::remove_dir_all(data.join("tls")).unwrap();
    symlink(&out, data.join("tls")).unwrap();
    wipe(&data).unwrap();
    assert_eq!(entries(&data), 0);
    assert_eq!(std::fs::read(out.join("kept")).unwrap(), b"x");
    // A link to nothing, and a file, in place of a directory.
    symlink(dir.path().join("nowhere"), data.join("tls")).unwrap();
    std::fs::write(data.join("uploads"), "x").unwrap();
    assert_eq!(left(&data).len(), 2);
    wipe(&data).unwrap();
    assert_eq!(entries(&data), 0);
}

/// S6-N5: a part that cannot be removed fails the wipe: the membership is not cleared.
#[test]
fn a_serving_wipe_that_cannot_remove_a_part_fails() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let data = filled(dir.path());
    let mode = |m| {
        std::fs::set_permissions(data.join("tls"), std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(0o500);
    let e = wipe(&data).unwrap_err();
    mode(0o700);
    assert_eq!(crate::exit_status(&*e), 1, "{e}");
    assert!(data.join("tls/api.key").exists());
}

/// #571 (fails first: the membership was never `cleared`): a disk mounted on the uploads is emptied,
/// and its mount point, which cannot be removed, does not fail the wipe. Anything else that is left
/// does: an empty directory that is no mount point, a mount point with a file left in it, a file. No
/// mount can be made here: the directory above lets nothing go, and the test says what is mounted.
#[test]
fn an_emptied_mount_point_of_the_uploads_does_not_fail_the_wipe() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let data = filled(dir.path());
    let uploads = data.join("uploads");
    let mode = |d: &Path, m| {
        std::fs::set_permissions(d, std::fs::Permissions::from_mode(m)).unwrap();
    };
    mode(&data, 0o500);
    let kept = uploads.join("0b");
    mode(&kept, 0o500);
    let not_empty = remove_or_empty_mount(&uploads, |_| true);
    mode(&kept, 0o700);
    assert!(not_empty.is_err() && kept.join("part").exists());

    let no_mount = remove_or_empty_mount(&uploads, |_| false);
    assert!(no_mount.is_err());
    assert_eq!(entries(&uploads), 0);
    remove_or_empty_mount(&uploads, |p| p == uploads).unwrap();
    assert!(remove_or_empty_mount(&data.join("tls/api.key"), |_| true).is_ok());

    mode(&data, 0o700);
    std::fs::remove_dir(&uploads).unwrap();
    std::fs::write(&uploads, "x").unwrap();
    mode(&data, 0o500);
    let a_file = remove_or_empty_mount(&uploads, |_| true);
    mode(&data, 0o700);
    assert!(a_file.is_err());
}

/// What the kernel says is mounted, and not a directory in it, a link to it or nothing.
#[test]
fn a_mount_point_is_known_by_the_kernel_s_word() {
    let dir = tempfile::tempdir().unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink("/proc", &link).unwrap();
    assert!(is_mount_point(Path::new("/proc")));
    for not in [
        Path::new("/proc/self"),
        dir.path(),
        &link,
        &dir.path().join("none"),
    ] {
        assert!(!is_mount_point(not), "{}", not.display());
    }
}

/// The settings of `unit`, in order.
pub(crate) fn settings(unit: &str) -> Vec<(&str, &str)> {
    unit.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .collect()
}

/// The values of `key` in `unit`, in order.
pub(crate) fn values<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
    let found = settings(unit).into_iter().filter(|(k, _)| *k == key);
    found.map(|(_, v)| v).collect()
}

/// The words of the values of `key` in `unit`.
pub(crate) fn words<'a>(unit: &'a str, key: &str) -> std::collections::BTreeSet<&'a str> {
    let values = values(unit, key).into_iter();
    values.flat_map(str::split_whitespace).collect()
}

/// S6-N5: the units the agent starts by name are files of the platform extension, and each runs
/// the wipe it stands for: a wrong name would be a wipe that never runs, or the other one twice.
#[test]
fn each_wipe_unit_the_agent_starts_runs_its_own_wipe() {
    use crate::Cmd;
    use clap::Parser;
    let units = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../image/sysext/tree/usr/lib/systemd/system");
    let runs = |name: &str| {
        let unit = std::fs::read_to_string(units.join(name)).expect(name);
        let exec = values(&unit, "ExecStart").join("\n");
        let args = exec.strip_prefix("/usr/bin/").expect(name);
        crate::Cli::try_parse_from(args.split(' ')).expect(name).cmd
    };
    assert!(matches!(
        runs(crate::agent_side::WIPE_UNIT),
        Cmd::ControllerWipe { .. }
    ));
    assert!(matches!(
        runs(crate::agent_side::SERVE_WIPE_UNIT),
        Cmd::ServeWipe { .. }
    ));
    assert!(matches!(
        runs(crate::agent_side::PLATFORM_WIPE_UNIT),
        Cmd::PlatformWipe { .. }
    ));
    assert!(matches!(
        runs(crate::agent_side::TENANT_WIPE_UNIT),
        Cmd::TenantWipe { .. }
    ));
}

/// S6-N5 (#144 S2-6f), on the files: the serving wipe's unit runs it as the serving program's user
/// with the controller's wipe's sandbox, line by line, but for what each hides: this one hides all
/// the serving program's unit does, the controller program's directory among them. Both keep
/// `/run` read-only. It stops the serving program and the controller program and starts after
/// them, nothing enables it, and it fails (`Assert`: a `Condition` that does not hold would count
/// as a wipe that ran) while the controller program's member directory is there. The command
/// refuses root first of all, as the serving program does.
#[test]
fn the_serving_wipe_s_unit_is_the_serving_user_s_and_waits_for_the_controller_s_wipe() {
    macro_rules! unit {
        ($name:literal) => {
            include_str!(concat!(
                "../../../../image/sysext/tree/usr/lib/systemd/system/",
                $name
            ))
        };
    }
    let unit = unit!("torngat-controller-serve-wipe.service");
    let controller_s = unit!("torngat-controller-wipe.service");
    let serving = unit!("torngat-controller-serve.service");
    assert!(!unit.lines().any(|l| l.trim() == "[Install]"));
    for (key, want) in [
        ("Type", "oneshot"),
        ("User", "torngat-serving"),
        ("Group", "torngat-serving"),
        ("StateDirectory", "torngat-controller-serve"),
        ("StateDirectoryMode", "0700"),
        ("ExecStart", "/usr/bin/torngatd serve-wipe"),
        ("ReadOnlyPaths", "/run"),
        ("PrivateNetwork", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("CapabilityBoundingSet", ""),
        ("AssertPathExists", "!/var/lib/torngat-controller/member"),
    ] {
        assert_eq!(values(unit, key), [want], "{key}");
    }
    assert_eq!(crate::member::MEMBER_DIR, "member");
    for key in ["Conflicts", "After"] {
        for other in [
            "torngat-controller-serve.service",
            "torngat-controller.service",
        ] {
            assert!(words(unit, key).contains(&other), "{key}={other}");
        }
    }
    assert!(words(unit, "After").contains("torngat-controller-wipe.service"));
    let sandbox = |unit| -> Vec<(&str, &str)> {
        settings(unit)
            .into_iter()
            .skip_while(|(k, _)| *k != "TimeoutStartSec")
            .filter(|(k, _)| *k != "InaccessiblePaths")
            .collect()
    };
    assert!(sandbox(unit).len() > 20);
    assert_eq!(sandbox(unit), sandbox(controller_s));
    assert_eq!(
        words(unit, "InaccessiblePaths"),
        words(serving, "InaccessiblePaths")
    );

    let text = include_str!("../serve_wipe.rs");
    let start = "pub(crate) fn wipe(data: &Path) -> Res<()> \u{7b}";
    let body = text.split_once(start).unwrap().1.lines().map(str::trim);
    let first: Vec<&str> = body
        .filter(|l| !l.is_empty() && !l.starts_with("//"))
        .take(2)
        .collect();
    assert_eq!(
        first,
        [
            "crate::program::not_dumpable(\"serving\")?;",
            "crate::program::never_root(rustix::process::geteuid(), \"serving\", SERVING_USER)?;",
        ]
    );
}

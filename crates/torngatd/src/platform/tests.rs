#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;

use super::*;
use crate::seam_sockets::{CONSOLES, SEAM_DIR};
use crate::serve_wipe::tests::{settings, values, words};

macro_rules! unit {
    ($name:literal) => {
        include_str!(concat!(
            "../../../../image/sysext/tree/usr/lib/systemd/system/",
            $name,
            ".service"
        ))
    };
}

const UNIT: &str = unit!("torngat-controller-platform");

/// #571: the operators' program refuses to run as root, whatever starts it, before it opens
/// anything, and makes itself not dumpable first; so does its wipe.
#[test]
fn the_operators_program_never_runs_as_root() {
    let refused = |uid| crate::program::never_root(uid, "operators'", PLATFORM_USER);
    let e = refused(rustix::process::Uid::ROOT).unwrap_err().to_string();
    let never = "the operators' program never runs as root";
    assert!(e.contains(never) && e.contains("torngat-platform"), "{e}");
    // What each does first.
    let dumpable = "crate::program::not_dumpable(\"operators'\")?;";
    let root =
        "crate::program::never_root(rustix::process::geteuid(), \"operators'\", PLATFORM_USER)";
    let program = include_str!("../platform.rs");
    let wipe = include_str!("../serve_wipe.rs");
    for (text, start, first) in [
        (
            program,
            "pub(crate) async fn platform(a: Args) -> Res<()>",
            vec!["refuse_root()?;".into()],
        ),
        (
            program,
            "\nfn refuse_root() -> Res<()>",
            vec![dumpable.to_owned(), root.to_owned()],
        ),
        (
            wipe,
            "pub(crate) fn wipe_platform(data: &Path) -> Res<()>",
            vec![dumpable.to_owned(), format!("{root}?;")],
        ),
    ] {
        let body = text.split_once(start).expect(start).1.lines().skip(1);
        let does: Vec<&str> = body.map(str::trim).take(first.len()).collect();
        assert_eq!(does, first, "{start}");
    }
}

/// #571: it asks the serving program's node index which instances are on a node, on the socket of its
/// consoles, in place of a read of every instance; the serving program tells it and no other.
#[test]
fn the_operators_program_asks_the_node_index() {
    let asks = "on_nodes: on_nodes::Client::beside(&consoles).tells(),";
    assert!(include_str!("../platform.rs").contains(asks));
    let serve = include_str!("../serve.rs");
    let tells = "Side::Operators => server.with_on_nodes(on_nodes.clone()),";
    assert!(serve.contains(tells) && serve.contains("Side::Customers => server,"));
}

/// #571: its unit runs it as its own user, with no capability, no root step, a directory of its own
/// and none it may write in but that, its uploads' socket's and its private `/tmp`. The directories
/// and sockets of the other programs, the agent's socket and the node's state are hidden from it, and
/// its own from the others. Its sandbox is the serving program's, line by line, but for the socket
/// directory that one binds in and what each hides. The base image makes its user.
#[test]
fn the_operators_unit_runs_it_as_its_own_user_with_its_own_directory_only() {
    let serving = unit!("torngat-controller-serve");
    assert!(
        !UNIT.lines().any(|l| l == "[Install]"),
        "enabled by nothing"
    );
    let uploads = format!("-{SEAM_DIR}/uploads-platform");
    for (key, want) in [
        ("User", PLATFORM_USER),
        ("Group", PLATFORM_USER),
        ("StateDirectory", DATA.strip_prefix("/var/lib/").unwrap()),
        ("StateDirectoryMode", "0700"),
        ("CapabilityBoundingSet", ""),
        ("AmbientCapabilities", ""),
        ("NoNewPrivileges", "yes"),
        ("UMask", "0077"),
        ("LimitCORE", "0"),
        ("ProtectSystem", "strict"),
        ("ReadOnlyPaths", "/run"),
        ("PrivateIPC", "yes"),
        ("ExecStart", "/usr/bin/torngatd platform"),
        ("ReadWritePaths", &uploads),
        // Restarted after each failure, whatever its status, and never given up on.
        ("Restart", "on-failure"),
        ("RestartSec", "2s"),
        ("StartLimitIntervalSec", "0"),
        ("PartOf", "torngat-controller.service"),
    ] {
        assert_eq!(values(UNIT, key), [want], "{key}");
    }
    let widens = ["BindPaths", "SupplementaryGroups", "EnvironmentFile"];
    for (key, _) in settings(UNIT) {
        let other = key.starts_with("Exec") && key != "ExecStart";
        // Nothing keeps it from starting: its user is on every node that can run it.
        let held = key.starts_with("Condition") || key.starts_with("Assert");
        assert!(!other && !held && !widens.contains(&key), "{key}");
    }
    for no in ["RestartPreventExitStatus", "SuccessExitStatus"] {
        assert!(values(UNIT, no).is_empty(), "{no}");
    }
    assert!(words(UNIT, "After").contains("torngat-controller.service"));

    let its = words(UNIT, "InaccessiblePaths");
    for p in [
        "-/var/lib/torngat-controller",
        "-/var/lib/torngat-controller-serve",
        "-/var/lib/torngat-controller-tenant",
        "-/run/torngat-controller/serve",
        "-/run/torngat-controller/schedule",
        "-/run/torngat-controller/tenant",
        "-/run/torngat-controller/heard",
        "-/run/torngat-controller/uploads-tenant",
        "-/run/torngat",
        "-/var/lib/torngat",
    ] {
        assert!(its.contains(p), "{p}");
    }
    // The customers' consoles are not its own.
    assert!(its.contains(format!("-{SEAM_DIR}/{CONSOLES}").as_str()));
    let own = [
        "-/var/lib/torngat-controller-platform",
        "-/run/torngat-controller/platform",
    ];
    let hidden: BTreeSet<&str> = &words(serving, "InaccessiblePaths") - &BTreeSet::from(own);
    assert!(hidden.is_subset(&its), "{hidden:?}");
    let scheduling = unit!("torngat-controller-schedule");
    let tenant = unit!("torngat-controller-tenant");
    for unit in [serving, scheduling, tenant] {
        for p in own {
            assert!(words(unit, "InaccessiblePaths").contains(p), "{p}");
        }
    }
    // The channel's two sockets are between this program and the serving one.
    for unit in [scheduling, tenant] {
        for dir in ["console-platform", "uploads-platform"] {
            let p = format!("-{SEAM_DIR}/{dir}");
            assert!(words(unit, "InaccessiblePaths").contains(p.as_str()), "{p}");
        }
    }
    // From `UMask=` on, the sandbox.
    let sandbox = |unit| -> Vec<(&str, &str)> {
        let own = ["ReadWritePaths", "InaccessiblePaths"];
        let from = settings(unit)
            .into_iter()
            .skip_while(|(k, _)| *k != "UMask");
        from.filter(|(k, _)| !own.contains(k)).collect()
    };
    assert!(sandbox(UNIT).len() > 20);
    assert_eq!(sandbox(UNIT), sandbox(serving));
    let users = include_str!("../../../../image/mkosi.extra/usr/lib/sysusers.d/torngat.conf");
    let made = format!("u! {PLATFORM_USER} ");
    assert!(users.lines().any(|l| l.starts_with(&made)));
}

/// #571: when the machine is short of memory the operators' program outlives the customers' program
/// and the instances, as the serving program: operators need it then. Of the processor it is given
/// half of that program's share, which nodes need.
#[test]
fn the_operators_unit_is_killed_after_the_customers_program_and_the_instances() {
    let serving = unit!("torngat-controller-serve");
    assert_eq!(values(UNIT, "OOMScoreAdjust"), ["-500"]);
    assert_eq!(values(serving, "OOMScoreAdjust"), ["-500"]);
    assert_eq!(values(UNIT, "CPUWeight"), ["100"]);
    assert_eq!(values(serving, "CPUWeight"), ["200"]);
    assert_eq!(values(UNIT, "TasksMax"), ["1024"]);
}

/// #571, S6-N5 of this program: its wipe's unit is the serving program's wipe's, line by line, but
/// for the user, the directory, the command, what it stops and starts after, and what it hides: it
/// hides what the program's unit does. The customers' program's starts after it.
#[test]
fn the_operators_wipe_s_unit_is_the_serving_one_s_for_its_own_user() {
    let unit = unit!("torngat-controller-platform-wipe");
    let serving = unit!("torngat-controller-serve-wipe");
    for (key, want) in [
        ("User", PLATFORM_USER),
        ("Group", PLATFORM_USER),
        ("StateDirectory", "torngat-controller-platform"),
        ("ExecStart", "/usr/bin/torngatd platform-wipe"),
        ("AssertPathExists", "!/var/lib/torngat-controller/member"),
    ] {
        assert_eq!(values(unit, key), [want], "{key}");
    }
    let own = [
        "Description",
        "After",
        "Conflicts",
        "User",
        "Group",
        "StateDirectory",
        "ExecStart",
        "InaccessiblePaths",
    ];
    let rest = |unit| -> Vec<(&str, &str)> {
        let all = settings(unit).into_iter();
        all.filter(|(k, _)| !own.contains(k)).collect()
    };
    assert!(rest(unit).len() > 25);
    assert_eq!(rest(unit), rest(serving));
    assert_eq!(
        words(unit, "InaccessiblePaths"),
        words(UNIT, "InaccessiblePaths")
    );
    let stops = [
        "torngat-controller-platform.service",
        "torngat-controller.service",
    ];
    assert_eq!(words(unit, "Conflicts"), BTreeSet::from(stops));
    let after = words(unit, "After");
    let wipes = [
        "torngat-controller-wipe.service",
        "torngat-controller-serve-wipe.service",
    ];
    assert!(
        stops.iter().chain(&wipes).all(|u| after.contains(u)),
        "{after:?}"
    );
    let last = words(unit!("torngat-controller-tenant-wipe"), "After");
    assert!(last.contains(crate::agent_side::PLATFORM_WIPE_UNIT));
}

/// #571: the wipe leaves nothing of the program's key and uploads, and refuses as busy while an
/// operators' program holds the directory, removing nothing.
#[test]
fn the_operators_wipe_empties_the_directory_only_while_no_one_holds_it() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("platform");
    for f in ["tls/platform-api.key", "uploads/0b/part"] {
        let p = data.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "x").unwrap();
    }
    let held = crate::hold(&data, BUSY).unwrap();
    let e = crate::serve_wipe::wipe_platform(&data).unwrap_err();
    assert_eq!(crate::exit_status(&*e), crate::EXIT_BUSY, "{e}");
    assert!(data.join("tls/platform-api.key").exists() && data.join("uploads/0b/part").exists());
    drop(held);
    crate::serve_wipe::wipe_platform(&data).unwrap();
    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);
}

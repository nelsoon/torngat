#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::BTreeSet;
use std::path::Path;

use super::*;
use crate::seam_sockets::{CONSOLES, SEAM_DIR, TENANT_UPLOADS};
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

const UNIT: &str = unit!("torngat-controller-tenant");

/// #571: the customers' program refuses to run as root, whatever starts it, before it opens
/// anything, and makes itself not dumpable first; so does its wipe.
#[test]
fn the_customers_program_never_runs_as_root() {
    let refused = |uid| crate::program::never_root(uid, "customers'", TENANT_USER);
    let e = refused(rustix::process::Uid::ROOT).unwrap_err().to_string();
    assert!(
        e.contains("the customers' program never runs as root"),
        "{e}"
    );
    assert!(e.contains("torngat-tenant"), "{e}");
    // What each does first.
    let dumpable = "crate::program::not_dumpable(\"customers'\")?;";
    let root =
        "crate::program::never_root(rustix::process::geteuid(), \"customers'\", TENANT_USER)";
    let program = include_str!("../tenant.rs");
    let wipe = include_str!("../serve_wipe.rs");
    for (text, start, first) in [
        (
            program,
            "pub(crate) async fn tenant(a: Args) -> Res<()>",
            vec!["refuse_root()?;".into()],
        ),
        (
            program,
            "\nfn refuse_root() -> Res<()>",
            vec![dumpable.to_owned(), root.to_owned()],
        ),
        (
            wipe,
            "pub(crate) fn wipe_tenant(data: &Path) -> Res<()>",
            vec![dumpable.to_owned(), format!("{root}?;")],
        ),
    ] {
        let body = text.split_once(start).expect(start).1.lines().skip(1);
        let does: Vec<&str> = body.map(str::trim).take(first.len()).collect();
        assert_eq!(does, first, "{start}");
    }
}

/// #571: its unit runs it as its own user, with no capability, no root step, a directory of its own
/// and none it may write in but that, its uploads' socket's and its private `/tmp`; the other
/// programs' directories and sockets, the agent's socket and the node's state are hidden from it,
/// and its own from the other two client programs. Its sandbox is the serving program's, line by
/// line, but for the socket directory that one binds in and what each hides. The base image makes
/// its user, and the operators' program's.
#[test]
fn the_customers_unit_runs_it_as_its_own_user_with_its_own_directory_only() {
    let serving = unit!("torngat-controller-serve");
    assert!(
        !UNIT.lines().any(|l| l == "[Install]"),
        "enabled by nothing"
    );
    for (key, want) in [
        ("User", TENANT_USER),
        ("Group", TENANT_USER),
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
        ("ExecStart", "/usr/bin/torngatd tenant"),
        ("ReadWritePaths", "-/run/torngat-controller/uploads-tenant"),
        // Restarted after each failure, whatever its status, and never given up on.
        ("Restart", "on-failure"),
        ("RestartSec", "2s"),
        ("StartLimitIntervalSec", "0"),
    ] {
        assert_eq!(values(UNIT, key), [want], "{key}");
    }
    for (key, _) in settings(UNIT) {
        let other = key.starts_with("Exec") && key != "ExecStart";
        let widens = ["BindPaths", "SupplementaryGroups", "EnvironmentFile"];
        assert!(!other && !widens.contains(&key), "{key}");
    }
    let its = words(UNIT, "InaccessiblePaths");
    for p in [
        "-/var/lib/torngat-controller",
        "-/var/lib/torngat-controller-serve",
        "-/run/torngat-controller/serve",
        "-/run/torngat-controller/schedule",
        "-/run/torngat-controller/heard",
        "-/run/torngat",
        "-/var/lib/torngat",
    ] {
        assert!(its.contains(p), "{p}");
    }
    let own = [
        "-/var/lib/torngat-controller-tenant",
        "-/run/torngat-controller/tenant",
    ];
    let hidden: BTreeSet<&str> = &words(serving, "InaccessiblePaths") - &BTreeSet::from(own);
    assert!(hidden.is_subset(&its), "{hidden:?}");
    let scheduling = unit!("torngat-controller-schedule");
    for unit in [serving, scheduling] {
        for p in own {
            assert!(words(unit, "InaccessiblePaths").contains(p), "{p}");
        }
    }
    // The channel's two sockets are between the other two programs.
    for dir in [CONSOLES, TENANT_UPLOADS] {
        let p = format!("-{SEAM_DIR}/{dir}");
        assert!(words(scheduling, "InaccessiblePaths").contains(p.as_str()));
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
    for user in [TENANT_USER, "torngat-platform"] {
        let made = format!("u! {user} ");
        assert!(users.lines().any(|l| l.starts_with(&made)), "{user}");
    }
}

/// #571 (P4, D3): on a host image without its user the customers' program is not started, so it does
/// not fail and is not tried again every 2 s: its unit waits for the directory that the controller
/// program's root step makes for that user's group, which cannot be made without it (seen on systemd
/// 257). With the user no failure is the last one, one that ends with 217 as the others.
#[test]
fn the_customers_unit_is_not_started_without_its_user_and_else_always_started_again() {
    let dir = format!("{SEAM_DIR}/{TENANT}");
    assert_eq!(values(UNIT, "ConditionPathExists"), [&dir]);
    let steps = values(unit!("torngat-controller"), "ExecStartPre");
    let made: Vec<_> = steps.iter().filter(|s| s.ends_with(&dir)).collect();
    // "-": without the user the step fails and the controller program starts all the same.
    let step =
        format!("-+/usr/bin/install -d -m 2750 -o torngat-controller -g {TENANT_USER} {dir}");
    assert_eq!(made, [&step]);
    assert!(words(UNIT, "After").contains("torngat-controller.service"));
    for no in ["RestartPreventExitStatus", "SuccessExitStatus"] {
        assert!(values(UNIT, no).is_empty(), "{no}");
    }
    // The one condition: nothing else keeps it from starting.
    let mut other = settings(UNIT).into_iter().map(|(k, _)| k);
    assert!(!other.any(
        |k| k.starts_with("Assert") || k.starts_with("Condition") && k != "ConditionPathExists"
    ));
}

/// #571 (plan 8.3, 16): when the machine is short of memory only `OOMScoreAdjust=` decides between
/// units, so the customers' program goes first and the controller program last. The serving program
/// outlives the instances, as the scheduling program: it holds no customer's request. Of the
/// processor the customers' program is given half of the serving program's share. Its memory is not
/// bounded yet: the limit comes from a load run.
#[test]
fn the_customers_unit_is_bounded_and_killed_first() {
    let number = |unit, key| values(unit, key)[0].parse::<i32>().unwrap();
    assert_eq!(values(UNIT, "TasksMax"), ["1024"]);
    let others = [
        unit!("torngat-controller"),
        unit!("torngat-controller-serve"),
        unit!("torngat-controller-schedule"),
    ];
    assert_eq!(number(UNIT, "CPUWeight"), 100);
    assert_eq!(others.map(|u| number(u, "CPUWeight")), [400, 200, 100]);
    assert_eq!(values(UNIT, "OOMScoreAdjust"), ["300"]);
    let scores = others.map(|u| values(u, "OOMScoreAdjust"));
    assert_eq!(scores, [["-900"], ["-500"], ["-500"]]);
    assert!(!UNIT.lines().any(|l| l.starts_with("Memory")
        && !l.starts_with("MemorySwapMax=")
        && !l.starts_with("MemoryDenyWriteExecute=")));
}

/// #571, S6-N5 of this program: its wipe's unit is the serving program's wipe's, line by line, but
/// for the user, the directory, the command, what it stops and starts after, and what it hides: it
/// hides what the program's unit does. It starts after the other two wipes.
#[test]
fn the_customers_wipe_s_unit_is_the_serving_one_s_for_its_own_user() {
    let unit = unit!("torngat-controller-tenant-wipe");
    let serving = unit!("torngat-controller-serve-wipe");
    for (key, want) in [
        ("User", TENANT_USER),
        ("Group", TENANT_USER),
        ("StateDirectory", "torngat-controller-tenant"),
        ("ExecStart", "/usr/bin/torngatd tenant-wipe"),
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
        "torngat-controller-tenant.service",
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
}

/// #571 (fails first: nothing here recorded the leader's confirmations): on the controller that
/// leads the customers' program is confirmed as the leader through its own handle, and one cut off
/// from its quorum, though it still takes itself for the leader, has lost the lead after the grace.
/// That ends its consoles (`a_console_on_a_cut_off_leader_ends_within_its_grace`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_customers_program_of_a_cut_off_leader_loses_the_lead() {
    use torngat_members::leader::Lead;
    use torngat_seam::testing::{LeaderReads, over_socket};
    use torngat_store::{ClusterUid, Leadership, Node, Store};
    async fn until(what: &str, mut is: impl FnMut() -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while !is() {
            assert!(std::time::Instant::now() < end, "not in time: {what}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
    let dir = tempfile::tempdir().unwrap();
    let net = torngat_store::testnet::TestNet::default();
    let mut stores = Vec::new();
    for id in 1..=3 {
        let at = dir.path().join(id.to_string());
        let config = torngat_store::default_config();
        let store = Store::open(&at, id, config, net.factory(id)).await.unwrap();
        net.register(id, store.raft().clone());
        stores.push(store);
    }
    let voters = (1..=3).map(|id| (id, Node::default())).collect();
    stores[0].initialize(voters).await.unwrap();
    until("a leader", || stores.iter().any(|s| s.believes_leader())).await;
    let leader = stores.iter().find(|s| s.believes_leader()).unwrap();
    let over = over_socket(
        Seam::serving(leader.clone(), None).for_customers(),
        Arc::new(LeaderReads(leader.clone())),
        Arc::new(|_| None),
        ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await;
    let client = over.seam.client().unwrap().clone();
    let grace = Duration::from_secs(3);
    let current = Current::with_bounds(client.clone(), Duration::from_millis(2500), grace);
    let opened = std::time::Instant::now();
    let following = tokio::spawn(follow(client.clone(), current.clone()));

    until("confirmed", || current.lead() == Lead::Serving).await;
    tokio::time::sleep(grace + Duration::from_millis(500)).await;
    assert!(!current.lost_since(opened), "confirmed all along");

    leader.raft().runtime_config().elect(false);
    net.isolate(leader.id());
    until("lost", || current.lost_since(opened)).await;
    assert!(
        client.believes_leader(),
        "what ended it is the confirmation"
    );
    following.abort();
    drop(over);
    for store in stores {
        store.shutdown().await.unwrap();
    }
}

/// #571: the wipe leaves nothing of the program's key and uploads, and refuses as busy while a
/// customers' program holds the directory, removing nothing.
#[test]
fn the_customers_wipe_empties_the_directory_only_while_no_one_holds_it() {
    let dir = tempfile::tempdir().unwrap();
    let data = dir.path().join("tenant");
    for f in ["tls/api.key", "uploads/0b/part"] {
        let p = data.join(f);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, "x").unwrap();
    }
    let held = crate::hold(&data, BUSY).unwrap();
    let e = crate::serve_wipe::wipe_tenant(&data).unwrap_err();
    assert_eq!(crate::exit_status(&*e), crate::EXIT_BUSY, "{e}");
    assert!(data.join("tls/api.key").exists() && data.join("uploads/0b/part").exists());
    drop(held);
    crate::serve_wipe::wipe_tenant(&data).unwrap();
    assert_eq!(std::fs::read_dir(&data).unwrap().count(), 0);
}

/// #561: the formula program's unit runs what customers write as a user of its own that has nothing:
/// no capability, no network, no file of the node, no place to write in but its socket's directory,
/// and the kernel's limit on its memory. Its sandbox is the customers' program's, line by line, but for
/// those that are narrower. It has no root step. It comes back whenever it ends, but not without its
/// user.
#[test]
fn the_formula_program_s_unit_gives_it_nothing_but_its_socket() {
    let unit = unit!("torngat-formulas");
    // What is not the customers' unit's, or is not there at all.
    let own = [
        ("PrivateNetwork", "yes"),
        ("RestrictAddressFamilies", "AF_UNIX"),
        ("ReadWritePaths", "-/run/torngat-formulas"),
        // Every socket at a path is in `/run`, the name resolver's too: none is there but its own.
        ("TemporaryFileSystem", "/run:ro"),
        ("BindPaths", "-/run/torngat-formulas"),
        ("ProcSubset", "pid"),
        (
            "SystemCallFilter",
            "@default @basic-io @io-event @file-system @network-io @signal clone madvise prctl tgkill",
        ),
        (
            "InaccessiblePaths",
            "-/var -/etc -/efi -/boot -/dev/shm -/dev/mqueue",
        ),
    ];
    for (key, want) in own.into_iter().chain([
        ("User", "torngat-formulas"),
        ("Group", "torngat-formulas"),
        (
            "ExecStart",
            "/usr/bin/torngat-formulas /run/torngat-formulas/s",
        ),
        ("Restart", "always"),
        ("RestartPreventExitStatus", "217"),
        ("RestartSec", "200ms"),
        ("StartLimitIntervalSec", "0"),
        ("MemoryMax", "256M"),
        ("MemorySwapMax", "0"),
        ("TasksMax", "64"),
        // `TestItsThreadsStayUnderItsLimit` of `formulas/` runs it with this.
        ("Environment", "GOMAXPROCS=8"),
        ("CPUWeight", "50"),
        ("LimitNOFILE", "256"),
        ("LimitCORE", "0"),
        ("OOMScoreAdjust", "300"),
    ]) {
        assert_eq!(values(unit, key), [want], "{key}");
    }
    // The customers' program asks it there.
    assert_eq!(
        values(unit, "ExecStart"),
        [format!("/usr/bin/torngat-formulas {}", FORMULAS[0])]
    );
    assert_eq!(
        values(unit!("torngat-formulas-conditions"), "ExecStart"),
        [format!(
            "/usr/bin/torngat-formulas {} conditions",
            FORMULAS[1]
        )]
    );
    // Its unit hides neither socket from it: every condition would be without an answer.
    for (key, hidden) in settings(UNIT) {
        if ["InaccessiblePaths", "TemporaryFileSystem"].contains(&key) {
            let mut paths = hidden.split_whitespace().map(|p| {
                let p = p.trim_start_matches(['-', '+']);
                p.split(':').next().unwrap()
            });
            let hides = |p: &str| FORMULAS.iter().any(|s| Path::new(s).starts_with(p));
            assert!(!paths.any(hides), "{key}={hidden}");
        }
    }
    let sandbox = |unit| -> Vec<(&str, &str)> {
        let from = settings(unit)
            .into_iter()
            .skip_while(|(k, _)| *k != "UMask");
        from.filter(|(k, _)| *k != "ReadOnlyPaths" && own.iter().all(|(o, _)| o != k))
            .collect()
    };
    assert!(sandbox(unit).len() > 20);
    assert_eq!(sandbox(unit), sandbox(UNIT));
    // Beside `TemporaryFileSystem=/run` it would be the one that systemd keeps.
    assert!(values(unit, "ReadOnlyPaths").is_empty());
    for (key, _) in settings(unit) {
        let other = key.starts_with("Exec") && key != "ExecStart";
        let widens = [
            "BindReadOnlyPaths",
            "SupplementaryGroups",
            "EnvironmentFile",
            "StateDirectory",
        ];
        assert!(!other && !widens.contains(&key), "{key}");
    }
}

/// #559: the unit that judges the conditions of access is the first one, line by line, so all that
/// `the_formula_program_s_unit_gives_it_nothing_but_its_socket` says holds for it. Only its name, its
/// user, its socket's directory and the word that has it serve conditions alone are others.
#[test]
fn the_unit_for_conditions_is_the_first_but_for_its_name_and_its_view() {
    let lines = |unit: &'static str| {
        let all = unit.lines().map(str::trim);
        all.filter(|l| !l.is_empty() && !l.starts_with('#'))
    };
    let want = lines(unit!("torngat-formulas")).map(|line| match line {
        "Description=Torngat formula program" => format!("{line}, for conditions"),
        "User=torngat-formulas" | "Group=torngat-formulas" => format!("{line}-conditions"),
        _ => {
            let line = line.replace("/run/torngat-formulas", "/run/torngat-formulas-conditions");
            let word = if line.starts_with("ExecStart=") {
                " conditions"
            } else {
                ""
            };
            line + word
        }
    });
    let unit = lines(unit!("torngat-formulas-conditions"));
    assert_eq!(unit.collect::<Vec<_>>(), want.collect::<Vec<_>>());
}

/// The two origins of the web interface's pages come together, each as a browser writes it, with the
/// API's: the program does not start with less. Without the operator's file there is none.
#[test]
fn the_web_interface_has_two_origins_or_none() {
    let dir = tempfile::tempdir().unwrap();
    let args = Args {
        data: dir.path().join("data"),
        api: ([127, 0, 0, 1], 0).into(),
        api_tls: ([127, 0, 0, 1], 0).into(),
        api_browsers: ([127, 0, 0, 1], 0).into(),
        sites: dir.path().to_owned(),
        with_parent: false,
        seam_dir: None,
        #[cfg(feature = "test-util")]
        providers_at: None,
    };
    assert!(args.web().unwrap().is_none());
    let start = |names: &[&str]| {
        let text = [&["API=https://api.example"], names].concat().join("\n");
        std::fs::write(dir.path().join("names"), text).unwrap();
        args.web().map(|web| web.is_some())
    };
    let web = "APPLICATION=https://console.example";
    let sign_in = "SIGN_IN=https://login.example";
    assert!(start(&[web, sign_in]).unwrap());
    assert!(start(&[web]).is_err());
    assert!(start(&[sign_in]).is_err());
    assert!(start(&[web, "SIGN_IN=https://console.example:8443"]).is_err());
    for bad in [
        "*",
        "null",
        "http://console.example",
        "https://console.example/",
    ] {
        let bad = format!("APPLICATION={bad}");
        assert!(start(&[&bad, sign_in]).is_err(), "{bad}");
    }
}

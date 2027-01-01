//! The scheduling program (#144 S2-8c): `torngatd schedule`, run by
//! `torngat-controller-schedule.service` as the user `torngat-scheduling`, never as root. It runs
//! the leader's passes over resources and the scheduler ([`torngat_controller::Sched`]) on the
//! controller program's scheduling socket, whose every call is checked against its lists, and
//! reads which nodes are heard from the serving program's liveness stream. It holds no key and no
//! store file, has no directory of its own and no network, and listens on nothing.
//!
//! - **It lives as long as one run of its controller program**, as the serving program does. Until
//!   that program answered its first `Describe` it opens nothing else, and on a member without the
//!   controller's services, which has no such socket, it waits for good. It ends, with a failure
//!   its unit starts again, on a fault of either socket's client, once another scheduling
//!   program took its liveness stream or its state's call, and when its loops end.
//! - **The liveness stream may come later, and break**: until it is open, and while it is not, the
//!   source cannot tell ([`torngat_controller::Streamed`]): nothing is placed, no import is given a
//!   node and no node is called offline; the other passes go on.
//! - **It says its scheduler's state to its controller program** (#571 AS-3), for `status.scheduler`,
//!   on a call kept open on the same socket.
//! - **Nothing to close in order**: on SIGTERM it ends at once. Its writes in progress run to their
//!   end in the controller program, and the first barrier of the next run waits for them (the
//!   fence).

use std::path::PathBuf;
use std::time::{Duration, Instant};

use torngat_controller::Sched;
use torngat_seam::client::{Client, Ended};
use torngat_seam::{Caller, SchedulerStatusHandle, Seam, heard};

use crate::Res;
use crate::seam_sockets::{
    HEARD, Reach, SCHEDULE, SCHEDULING_USER, SERVING_USER, fault, server_uid,
};

/// A round of its two loops.
const ROUND: Duration = Duration::from_millis(500);
/// How often it says that it waits for its controller program: for good on a member that does not
/// run the controller's services.
const WAIT_SAID_EVERY: Duration = Duration::from_secs(60 * 60);

/// The wait before its state's call is opened again: short, as nothing is shown meanwhile.
const SAY_AGAIN: Duration = Duration::from_millis(50);
/// How often it says that its state's call fails.
const SAID_FAILED_EVERY: Duration = Duration::from_secs(60);

/// `torngatd schedule`'s arguments.
pub(crate) struct Args {
    /// Child form (tests): it ends when its standard input closes, the agent that started it
    /// gone.
    pub with_parent: bool,
    /// Child form: the directory its controller program binds its sockets in (`--seam-dir`), the
    /// liveness stream's beside them, all run by its own user. `None`: a node.
    pub seam_dir: Option<PathBuf>,
}

/// Makes the process not dumpable, then refuses root, as the other two programs do.
fn refuse_root() -> Res<()> {
    crate::program::not_dumpable("scheduling")?;
    crate::program::never_root(rustix::process::geteuid(), "scheduling", SCHEDULING_USER)
}

/// `torngatd schedule`.
pub(crate) async fn schedule(a: Args) -> Res<()> {
    refuse_root()?;
    if a.with_parent {
        crate::program::exit_with_parent();
    }
    let why = tokio::select! {
        why = run(a.seam_dir) => why?,
        () = crate::stop_signal() => {
            tracing::info!("shutting down");
            crate::exit_now(Ok(()))
        }
    };
    tracing::error!(error = %why, "the scheduling program ends (its unit starts it again)");
    crate::exit_now(Err(why.into()))
}

/// Says the scheduler's `state` to the controller program, on a call opened again when it ends (its
/// connection lost: a stall of the same run; warned of once a minute while it fails), until another
/// scheduling program's replaced it.
async fn says(client: Client, state: SchedulerStatusHandle) {
    let mut warned: Option<Instant> = None;
    loop {
        match client.report_scheduler(state.clone()).await {
            Ok(Ended::Replaced) => return,
            Err(e) if warned.is_none_or(|w| w.elapsed() >= SAID_FAILED_EVERY) => {
                tracing::warn!(error = %e,
                    "the controller program does not take the scheduler's state: tried again (said \
                     once a minute)");
                warned = Some(Instant::now());
            }
            Ok(Ended::Closed) | Err(_) => {}
        }
        tokio::time::sleep(SAY_AGAIN).await;
    }
}

/// Waits for its controller program, then runs what that program's run is for: why it ended.
pub(crate) async fn run(seam_dir: Option<PathBuf>) -> Res<String> {
    let reach = Reach::of(seam_dir.clone())?;
    let server_uid = server_uid(SERVING_USER, seam_dir.is_some())?;
    let client = reach
        .connect(SCHEDULE, Caller::Scheduling, WAIT_SAID_EVERY)
        .await?;
    let stream = heard::Config {
        path: reach.dir().join(HEARD).join(heard::SOCKET_NAME),
        server_uid,
    };
    let (sched, listener) = Sched::streamed(Seam::connected(client.clone()), stream);
    let sched = sched.with_placement_hold(torngat_controller::PLACEMENT_HOLD);
    let said = says(client.clone(), sched.status());
    tracing::info!("torngatd scheduling");
    // A task of its own: a panic of its loops ends the program as any other end does.
    let loops = tokio::spawn(sched.run(ROUND));
    Ok(tokio::select! {
        why = fault(client) => why,
        why = listener.ended() => match why {
            heard::Ended::Fault(f) => f.to_string(),
            heard::Ended::Replaced => "another scheduling program took the liveness stream".into(),
        },
        () = said => {
            "another scheduling program took the call of the scheduler's state".into()
        }
        r = loops => format!("the scheduling loops stopped: {r:?}"),
    })
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;

    /// This file without its tests.
    fn code() -> &'static str {
        let code = include_str!("schedule.rs");
        code.split("#[cfg(test)]\nmod tests").next().unwrap()
    }

    /// S8-N1 (#144 S2-8c): the scheduling program refuses to run as root, whatever starts it,
    /// before it opens anything, and makes itself not dumpable first; any other user is let
    /// through.
    #[test]
    fn the_scheduling_program_never_runs_as_root() {
        let refused = |uid| crate::program::never_root(uid, "scheduling", SCHEDULING_USER);
        let e = refused(rustix::process::Uid::ROOT).unwrap_err().to_string();
        assert!(e.contains("never runs as root"), "{e}");
        assert!(e.contains("torngat-scheduling"), "{e}");
        assert!(refused(rustix::process::Uid::from_raw(64_000)).is_ok());
        // What each does first. (Signatures without their opening brace: the source scans of other
        // tests count braces.)
        for (start, first) in [
            (
                "pub(crate) async fn schedule(a: Args) -> Res<()>",
                "refuse_root()?;",
            ),
            (
                "\nfn refuse_root() -> Res<()>",
                "crate::program::not_dumpable(\"scheduling\")?;",
            ),
        ] {
            let at = code().find(start).expect(start) + start.len();
            let body = code()[at..]
                .trim_start()
                .strip_prefix('\u{7b}')
                .expect(start);
            assert!(body.trim_start().starts_with(first), "{start}");
        }
        let call = "crate::program::never_root(rustix::process::geteuid(), \"scheduling\", \
                    SCHEDULING_USER)\n";
        assert_eq!(code().matches(call).count(), 1);
    }

    /// #571 AS-3b (fails first without the loop: nothing is shown after the first end): the state's
    /// call, ended with its server while the controller program stays, is opened again, and the
    /// state is there again without a change of it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn the_state_s_call_is_opened_again_after_it_ended() {
        use torngat_api::node::{SchedulerRunState, SchedulerStatus};
        let dir = tempfile::tempdir().unwrap();
        let net = torngat_store::testnet::TestNet::default();
        let config = torngat_store::default_config();
        let store = torngat_store::Store::open(dir.path(), 1, config, net.factory(1))
            .await
            .unwrap();
        net.register(1, store.raft().clone());
        let voters = std::collections::BTreeMap::from([(1, torngat_store::Node::default())]);
        store.initialize(voters).await.unwrap();
        let known = torngat_seam::SchedulerSays::default();
        let mut schedules = torngat_seam::testing::over_socket(
            Seam::scheduling(store.clone()).with_scheduler_says(known.clone()),
            std::sync::Arc::new(torngat_seam::testing::LeaderReads(store.clone())),
            std::sync::Arc::new(|_| None),
            torngat_store::ClusterUid::from_bytes([7; 16]),
            "the CA's certificate".into(),
        )
        .await;
        let operators = Seam::serving(store.clone(), None)
            .of_caller(Caller::Platform)
            .with_scheduler_says(known);
        let placing = Some(SchedulerStatus {
            state: SchedulerRunState::Placing,
            reason: None,
            since: None,
        });
        let shows = async |want: &Option<SchedulerStatus>| {
            let end = Instant::now() + Duration::from_secs(30);
            while operators.scheduler_state().await.unwrap() != *want {
                assert!(Instant::now() < end, "never {want:?}");
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        };
        let state = SchedulerStatusHandle::default();
        state.set(placing.clone());
        let said = tokio::spawn(says(schedules.seam.client().unwrap().clone(), state));
        shows(&placing).await;
        schedules.stop_server().await;
        shows(&None).await;
        schedules.start_server();
        shows(&placing).await;
        assert!(!said.is_finished());
        said.abort();
        drop(schedules);
        store.shutdown().await.unwrap();
    }

    /// The settings of a unit, comments left out.
    fn settings(unit: &str) -> Vec<(&str, &str)> {
        unit.lines()
            .filter(|l| !l.starts_with('#'))
            .filter_map(|l| l.split_once('='))
            .collect()
    }

    /// The values of `key` in `unit`, in order.
    fn values<'a>(unit: &'a str, key: &str) -> Vec<&'a str> {
        let found = settings(unit).into_iter().filter(|(k, _)| *k == key);
        found.map(|(_, v)| v).collect()
    }

    /// S8-N1 (#144 S2-8c): its unit runs it as its own user, with no capability, no network (a
    /// network namespace of its own, Unix sockets only, every address denied), no shared memory or
    /// message queue of the host's, no directory of its own and none it may write in but its
    /// private `/tmp` and `/var/tmp`, no root step, and no access to the other two programs'
    /// directories, the agent's socket nor the serving program's socket directory. Nothing enables
    /// it. Its sandbox is the serving program's, line by line, but for those three network lines,
    /// the directory the serving program writes in, and what each hides.
    #[test]
    fn the_scheduling_unit_has_no_network_no_state_and_no_capability() {
        let unit = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-schedule.service"
        );
        let serving = include_str!(
            "../../../image/sysext/tree/usr/lib/systemd/system/torngat-controller-serve.service"
        );
        assert!(
            !unit.lines().any(|l| l == "[Install]"),
            "enabled by nothing"
        );
        for (key, want) in [
            ("User", SCHEDULING_USER),
            ("Group", SCHEDULING_USER),
            ("CapabilityBoundingSet", ""),
            ("AmbientCapabilities", ""),
            ("NoNewPrivileges", "yes"),
            ("PrivateNetwork", "yes"),
            ("PrivateTmp", "yes"),
            ("PrivateIPC", "yes"),
            ("IPAddressDeny", "any"),
            ("RestrictAddressFamilies", "AF_UNIX"),
            ("UMask", "0077"),
            ("LimitCORE", "0"),
            ("ProtectSystem", "strict"),
            ("ReadOnlyPaths", "/run"),
            ("ExecStart", "/usr/bin/torngatd schedule"),
            // Restarted after each failure, never given up on.
            ("Restart", "on-failure"),
            ("RestartSec", "2s"),
            ("StartLimitIntervalSec", "0"),
        ] {
            assert_eq!(values(unit, key), [want], "{key}");
        }
        for (key, _) in settings(unit) {
            let other = key.starts_with("Exec") && key != "ExecStart";
            let directory = key.ends_with("Directory") || key.ends_with("DirectoryMode");
            let widens = [
                "ReadWritePaths",
                "BindPaths",
                "SupplementaryGroups",
                "EnvironmentFile",
                "LoadCredential",
                "IPAddressAllow",
                "JoinsNamespaceOf",
                "NetworkNamespacePath",
            ];
            assert!(!other && !directory && !widens.contains(&key), "{key}");
        }
        let hidden = |unit| -> std::collections::BTreeSet<&str> {
            let paths = values(unit, "InaccessiblePaths").into_iter();
            paths.flat_map(str::split_whitespace).collect()
        };
        let its = hidden(unit);
        assert!(hidden(serving).is_subset(&its), "{its:?}");
        for p in [
            "-/var/lib/torngat-controller",
            "-/var/lib/torngat-controller-serve",
            "-/run/torngat",
            "-/run/torngat-controller/serve",
            // `PrivateNetwork=` does not hold for a socket at a path: those that lead to the network.
            "-/run/systemd/resolve",
            "-/run/systemd/netif",
            "-/run/systemd/io.systemd.Import",
            "-/run/systemd/machine",
            "-/run/systemd/io.systemd.NamespaceResource",
            "-/run/dbus",
            "-/run/ssh-unix-local",
            "-/dev/shm",
            "-/dev/mqueue",
        ] {
            assert!(its.contains(p), "{p}");
        }
        // With all of it hidden the unit does not start (systemd 257).
        assert!(!its.contains("-/run/systemd"));
        // From `UMask=` on, the sandbox.
        let sandbox = |unit| -> Vec<(&str, &str)> {
            let own = [
                "ReadWritePaths",
                "InaccessiblePaths",
                "PrivateNetwork",
                "IPAddressDeny",
                "RestrictAddressFamilies",
            ];
            settings(unit)
                .into_iter()
                .skip_while(|(k, _)| *k != "UMask")
                .filter(|(k, _)| !own.contains(k))
                .collect()
        };
        assert!(sandbox(unit).len() > 20);
        assert_eq!(sandbox(unit), sandbox(serving));
        let users = include_str!("../../../image/mkosi.extra/usr/lib/sysusers.d/torngat.conf");
        let made = format!("u! {SCHEDULING_USER} ");
        assert!(users.lines().any(|l| l.starts_with(&made)));
    }
}

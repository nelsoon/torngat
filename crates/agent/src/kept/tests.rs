#![allow(clippy::unwrap_used)]
use std::collections::BTreeSet;

use super::*;
use crate::testing::{Renewing, started};
use crate::{Connector, FakeRuntime, FakeSweeper};
use torngat_proto::protocol::Speaks;

fn follow(dir: &std::path::Path) -> controllers::Follow {
    controllers::Follow {
        node: "n1".into(),
        dir: dir.to_path_buf(),
        own: None,
        loopback: false,
        member: false,
        speaks: Speaks::THIS_RELEASE,
    }
}

const COMPUTE: &[u8] = br#"{"version":1,"roles":["compute"]}"#;
const NONE: &[u8] = br#"{"version":1,"roles":[]}"#;

/// A controller that sends no roles (an earlier release, or one that cannot read the node's
/// record) changes nothing: the node keeps the roles it has on disk, and with none it keeps
/// none (no guest path, without an instance).
#[test]
fn roles_not_sent_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = Kept::default();
    kept.take_roles(&f, None);
    assert!(kept.roles().none_sent, "warned");
    assert!(!kept.must_restart(&None::<FakeRuntime>));
    assert!(!dir.path().join(roles::ROLES_FILE).exists());
    assert!(!roles::compute(dir.path()));
    roles::write(dir.path(), &roles::take(COMPUTE).unwrap()).unwrap();
    let kept = Kept::default();
    kept.load_roles(dir.path());
    kept.take_roles(&f, None);
    assert!(!kept.roles().none_sent, "it keeps roles: not warned");
    assert!(!kept.must_restart(&Some(FakeRuntime::default())));
    assert!(roles::compute(dir.path()));
}

/// Roles are kept when they differ from those on disk; the agent starts again when whether it
/// is to run its guest paths (`compute`, or an instance of its own) is not whether it does.
/// The same roles sent again are looked at once.
#[tokio::test]
async fn a_change_of_compute_is_kept_then_restarts_the_agent() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = Kept::default();
    let (none, runtime) = (None::<FakeRuntime>, Some(FakeRuntime::default()));
    // A new node: none kept, no guest path; told none: kept, nothing to start again for.
    kept.take_roles(&f, Some(NONE));
    assert_eq!(roles::read(dir.path()), roles::take(NONE).ok());
    assert!(!kept.must_restart(&none));
    // Told `compute`: kept, then started again.
    kept.take_roles(&f, Some(COMPUTE));
    assert!(roles::compute(dir.path()));
    assert!(kept.must_restart(&none));
    // Another role beside `compute`, for an agent that runs guests: kept, no restart.
    let more = br#"{"version":1,"roles":["compute","storage"]}"#;
    kept.take_roles(&f, Some(more));
    assert!(!kept.must_restart(&runtime));
    assert_eq!(
        std::fs::read(dir.path().join(roles::ROLES_FILE)).unwrap(),
        more
    );
    // `compute` lost with an instance on the node: kept, and its guest paths with it.
    let inst = started(runtime.as_ref().unwrap()).await;
    kept.take_roles(&f, Some(NONE));
    assert!(!roles::compute(dir.path()));
    // Held as soon as kept, before the restart check decides the guest paths again (Q462 a).
    assert!(kept.holds_starts(), "roles without `compute` kept: held");
    assert!(kept.begin_start().is_none());
    assert!(!kept.must_restart(&runtime), "an instance remains");
    assert_eq!(kept.roles().guests, Some(roles::Guests::Held(Some(1))));
    assert!(
        kept.holds_starts(),
        "`compute` being removed: it starts none"
    );
    // Stopped, it is still the node's (its state stays): still no restart.
    runtime.stop(inst.metadata.uid).await.unwrap();
    assert!(!kept.must_restart(&runtime));
    // Gone (forgotten): started again without them.
    runtime.forget(&BTreeSet::new()).await;
    assert!(kept.must_restart(&runtime));
    assert!(!kept.holds_starts());
    // The same value again is not looked at again, nor written again.
    let file = || {
        use std::os::unix::fs::MetadataExt;
        std::fs::metadata(dir.path().join(roles::ROLES_FILE))
            .unwrap()
            .ino()
    };
    let before = file();
    kept.take_roles(&f, Some(NONE));
    assert_eq!(kept.roles().seen.as_deref(), Some(NONE));
    assert_eq!(file(), before, "not written again");
    // The same roles in another form are looked at, and not written again either.
    let spaced = br#"{"version":1,"roles":[ ]}"#;
    kept.take_roles(&f, Some(spaced));
    assert_eq!(kept.roles().seen.as_deref(), Some(&spaced[..]));
    assert_eq!(file(), before, "the same roles: not written again");
}

/// A roles file that exists but cannot be used (damaged, or failing its checks) holds the
/// node's starts: with an instance of its own it keeps its guest paths (no `compute` from such
/// a file) and starts none until a controller's roles replace the file. Only a node with no
/// file at all is never told.
#[tokio::test]
async fn a_roles_file_that_cannot_be_used_holds_the_starts() {
    let runtime = Some(FakeRuntime::default());
    started(runtime.as_ref().unwrap()).await;
    for bad in [&b"{"[..], br#"{"version":2,"roles":["compute"]}"#] {
        let dir = tempfile::tempdir().unwrap();
        let f = follow(dir.path());
        std::fs::write(dir.path().join(roles::ROLES_FILE), bad).unwrap();
        // As `run_with` reads it at its start; then a controller that sends none.
        let kept = Kept::default();
        kept.load_roles(dir.path());
        kept.take_roles(&f, None);
        assert!(
            !kept.must_restart(&runtime),
            "an instance: guest paths kept"
        );
        assert!(kept.holds_starts(), "{}", String::from_utf8_lossy(bad));
        // Rewritten by a controller's roles, it decides as they say.
        kept.take_roles(&f, Some(COMPUTE));
        assert!(!kept.must_restart(&runtime));
        assert!(!kept.holds_starts());
    }
}

/// Roles without `compute` that cannot be written (a full or read-only disk) hold the node's
/// starts, and only that: its guest paths are decided by the roles on disk, so a node whose
/// unwritten roles are lost at each start does not start its agent again and again. Roles
/// with `compute` that cannot be written release no hold. Written later, they are no longer
/// kept aside.
#[tokio::test]
async fn roles_without_compute_that_cannot_be_kept_still_hold_the_starts() {
    let dir = tempfile::tempdir().unwrap();
    roles::write(dir.path(), &roles::take(COMPUTE).unwrap()).unwrap();
    let unwritable = follow(&dir.path().join("missing"));
    let runtime = Some(FakeRuntime::default());
    let inst = started(runtime.as_ref().unwrap()).await;
    let kept = Kept::default();
    kept.load_roles(dir.path());
    kept.take_roles(&unwritable, Some(NONE));
    assert!(roles::compute(dir.path()), "not written");
    assert!(!kept.must_restart(&runtime), "guest paths kept");
    assert!(kept.holds_starts(), "told no `compute`: held");
    // No instance left: still no restart (the agent started again would lose what it was
    // told and start again, and again), and nothing starts.
    runtime.stop(inst.metadata.uid).await.unwrap();
    runtime.forget(&BTreeSet::new()).await;
    assert!(!kept.must_restart(&runtime), "no restart loop");
    assert!(kept.holds_starts());

    // Never told, then told no `compute` that cannot be written: held while an instance
    // remains.
    let none = tempfile::tempdir().unwrap();
    let runtime = Some(FakeRuntime::default());
    started(runtime.as_ref().unwrap()).await;
    let kept = Kept::default();
    kept.load_roles(none.path());
    kept.take_roles(&unwritable, Some(NONE));
    assert!(!kept.must_restart(&runtime));
    assert!(kept.holds_starts());

    // Held for `compute` being removed, then told `compute` that cannot be written: still
    // held.
    let without = tempfile::tempdir().unwrap();
    roles::write(without.path(), &roles::take(NONE).unwrap()).unwrap();
    let kept = Kept::default();
    kept.load_roles(without.path());
    assert!(!kept.must_restart(&runtime));
    assert!(kept.holds_starts());
    kept.take_roles(&unwritable, Some(COMPUTE));
    assert!(!kept.must_restart(&runtime));
    assert!(kept.holds_starts(), "unwritten `compute` releases nothing");

    // `compute` that cannot be written, on a node that keeps no roles: it starts nothing
    // more (no guest paths, no restart) and holds nothing either.
    let kept = Kept::default();
    kept.load_roles(none.path());
    kept.take_roles(&unwritable, Some(COMPUTE));
    assert!(!kept.must_restart(&None::<FakeRuntime>));
    assert!(!kept.holds_starts());

    // Written once the disk takes it: no longer kept aside.
    let kept = Kept::default();
    kept.load_roles(none.path());
    kept.take_roles(&unwritable, Some(NONE));
    assert!(kept.roles().unkept.is_some());
    std::fs::create_dir(dir.path().join("missing")).unwrap();
    kept.take_roles(&unwritable, Some(NONE));
    assert!(kept.roles().unkept.is_none(), "written: cleared");
    assert_eq!(
        roles::read(&dir.path().join("missing")),
        roles::take(NONE).ok()
    );
}

/// A node that keeps no roles at all (never told them, under controllers that send none) and
/// still has instances runs its guest paths and is not held: it starts its instances again
/// after a restart. Given `compute` back, a held node starts them again too.
#[tokio::test]
async fn only_a_node_whose_compute_is_being_removed_is_held() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = Kept::default();
    let runtime = Some(FakeRuntime::default());
    started(runtime.as_ref().unwrap()).await;
    kept.take_roles(&f, None);
    assert!(!kept.must_restart(&runtime));
    assert_eq!(kept.roles().guests, Some(roles::Guests::Held(Some(1))));
    assert!(!kept.holds_starts(), "never told: not held");
    kept.take_roles(&f, Some(NONE));
    assert!(!kept.must_restart(&runtime));
    assert!(kept.holds_starts());
    kept.take_roles(&f, Some(COMPUTE));
    assert!(!kept.must_restart(&runtime));
    assert!(!kept.holds_starts(), "`compute` given back");
}

/// #167 PR 6 (owner's decision Q255 b): while the roles kept hold `compute`, a host without
/// hardware acceleration (no `dev/kvm` under its root, the test of the trait `kvm`) reports
/// `active` with the error `no_acceleration`; with it, no error. Without `compute`, no error.
#[test]
fn the_compute_report_says_when_the_host_has_no_acceleration() {
    use torngat_api::node::{COMPUTE_ERROR_NO_ACCELERATION, ComputeState};
    let dir = tempfile::tempdir().unwrap();
    let root = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = Kept::with_host_root(root.path().to_path_buf());
    let runtime = Some(FakeRuntime::default());
    kept.take_roles(&f, Some(COMPUTE));
    assert!(!kept.must_restart(&runtime));
    assert!(!inventory::accelerated(root.path()));
    let r = kept.compute_report().unwrap();
    assert_eq!(r.state, ComputeState::Active);
    assert_eq!(r.error.as_deref(), Some(COMPUTE_ERROR_NO_ACCELERATION));
    std::fs::create_dir(root.path().join("dev")).unwrap();
    std::fs::write(root.path().join("dev/kvm"), b"").unwrap();
    assert!(inventory::accelerated(root.path()));
    let r = kept.compute_report().unwrap();
    assert_eq!((r.state, r.error), (ComputeState::Active, None));
    std::fs::remove_file(root.path().join("dev/kvm")).unwrap();
    kept.take_roles(&f, Some(NONE));
    let r = kept.compute_report().unwrap();
    assert_ne!(r.state, ComputeState::Active);
    assert_eq!(r.error, None);
}

/// Roles that carry the removal of `compute` number 3, its force started.
const FORCED: &[u8] =
    br#"{"version":1,"roles":[],"removals":[{"role":"compute","number":3,"forced":true}]}"#;
/// The same removal, its force not started (or withdrawn).
const UNFORCED: &[u8] =
    br#"{"version":1,"roles":[],"removals":[{"role":"compute","number":3,"forced":false}]}"#;

/// What the agent keeps, sweeping with `fake`.
fn sweeping(fake: &FakeSweeper) -> Kept {
    Kept::with_sweeper(std::sync::Arc::new(fake.clone()))
}

/// Waits until a sweep of `kept` ends (at most 10 minutes of the test's clock).
async fn sweep_ends(kept: &Kept) {
    tokio::time::timeout(Duration::from_secs(600), kept.0.sweeps.ended())
        .await
        .unwrap();
}

/// What `kept` reports of its compute side: (state, instances, removal, swept, unfinished).
fn compute_of(
    kept: &Kept,
) -> (
    torngat_api::node::ComputeState,
    Option<u64>,
    Option<u64>,
    Option<u64>,
    Option<String>,
) {
    let r = kept.compute_report().unwrap();
    (r.state, r.instances, r.removal, r.swept, r.unfinished)
}

/// RR-5 (#240): the sweep stops the VMs systemd lists, not those of the node's own list of
/// instance state: a unit whose instance the node keeps no state of is stopped too, and the
/// removal is reported swept once the slice is empty.
#[tokio::test(start_paused = true)]
async fn the_sweep_stops_a_vm_its_state_list_does_not_have() {
    use torngat_api::node::ComputeState::Held;
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let runtime = Some(FakeRuntime::default());
    let inst = started(runtime.as_ref().unwrap()).await;
    let other = Uuid::now_v7();
    assert!(!runtime.as_ref().unwrap().keeps_state(other));
    let units = [qemu::unit(inst.metadata.uid), qemu::unit(other)];
    let fake = FakeSweeper::with_units(units.iter().map(String::as_str));
    let kept = sweeping(&fake);
    kept.take_roles(&f, Some(FORCED));
    assert!(
        !kept.must_restart(&runtime),
        "an instance: guest paths kept"
    );
    sweep_ends(&kept).await;
    assert!(fake.units().is_empty(), "both stopped: {:?}", fake.units());
    assert_eq!(
        compute_of(&kept),
        (Held, Some(1), Some(3), Some(3), None),
        "its state stays: only the controller releases it"
    );
    assert!(runtime.as_ref().unwrap().keeps_state(inst.metadata.uid));
}

/// Owner's decision Q462 a: a start counted by `begin_start` before roles that carry the
/// removal forced are kept keeps the sweep those roles begin from being clean while it runs;
/// once they are kept, no start begins; the start ended, the next sweep is clean. The check of
/// the hold and the count are one step under the roles' lock, which the roles are written
/// under before the sweep is noted.
#[tokio::test(start_paused = true)]
async fn a_start_begun_before_forced_roles_keeps_their_sweep_unclean() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let runtime = Some(FakeRuntime::default());
    started(runtime.as_ref().unwrap()).await;
    let fake = FakeSweeper::default();
    let kept = sweeping(&fake);
    kept.take_roles(&f, Some(COMPUTE));
    assert!(!kept.must_restart(&runtime));
    // `compute`: not held.
    let begun = kept.begin_start().unwrap();
    kept.take_roles(&f, Some(FORCED));
    assert!(kept.begin_start().is_none(), "forced roles kept: held");
    assert!(!kept.must_restart(&runtime), "an instance remains");
    sweep_ends(&kept).await;
    let (_, _, removal, swept, unfinished) = compute_of(&kept);
    assert_eq!(
        (removal, swept, unfinished.as_deref()),
        (Some(3), None, Some("units")),
        "a start in flight: not swept"
    );
    begun.end();
    sweep_ends(&kept).await;
    let (_, _, _, swept, unfinished) = compute_of(&kept);
    assert_eq!((swept, unfinished), (Some(3), None), "swept once it ended");
}

/// RR-5 (#240, owner's decision Q233 b): every guest is asked first and given 120 s (a pinned
/// constant), then the units and the slice are stopped, then the slice is read.
#[tokio::test(start_paused = true)]
async fn a_forced_stop_gives_each_guest_120_s_then_stops_the_units() {
    use sweep::FakeStep::{Ask, Left, Stop};
    assert_eq!(sweep::FORCED_STOP_GRACE, Duration::from_secs(120));
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeSweeper::with_units(["torngat-vm-a.service", "torngat-vm-b.service"]);
    let kept = sweeping(&fake);
    kept.take_roles(&follow(dir.path()), Some(FORCED));
    sweep_ends(&kept).await;
    assert_eq!(fake.steps(), [Ask(Duration::from_secs(120)), Stop, Left]);
}

/// RR-5 (#240): taking roles that carry a removal forced begins the sweep and returns at once:
/// the session's loop goes on (other roles are taken) while the guests' 120 s run.
#[tokio::test(start_paused = true)]
async fn roles_that_begin_a_sweep_do_not_wait_for_it() {
    use sweep::FakeStep::Ask;
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
    fake.hold();
    let kept = sweeping(&fake);
    kept.take_roles(&f, Some(FORCED));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(fake.steps(), [Ask(sweep::FORCED_STOP_GRACE)], "it runs");
    kept.take_roles(&f, Some(NONE));
    assert_eq!(roles::read(dir.path()), roles::take(NONE).ok());
    assert_eq!(fake.steps().len(), 1, "still in its guests' step");
    fake.release();
    sweep_ends(&kept).await;
    assert!(
        fake.units().is_empty(),
        "a sweep that began runs to its end"
    );
}

/// RR-5 (#240): `swept` only once the kernel lists no process in the slice; before that
/// `unfinished: units`, and the sweep is tried again (after `SWEEP_RETRY`).
#[tokio::test(start_paused = true)]
async fn swept_is_reported_only_when_the_slice_is_empty() {
    use torngat_api::node::ComputeState::Off;
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
    fake.leaving([2]);
    let kept = sweeping(&fake);
    kept.take_roles(&follow(dir.path()), Some(FORCED));
    assert!(!kept.must_restart(&None::<FakeRuntime>));
    sweep_ends(&kept).await;
    assert_eq!(
        compute_of(&kept),
        (Off, Some(0), Some(3), None, Some("units".into()))
    );
    let before = tokio::time::Instant::now();
    sweep_ends(&kept).await;
    assert!(before.elapsed() >= sweep::SWEEP_RETRY, "tried again later");
    assert_eq!(fake.sweeps(), 2);
    assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), Some(3), None));
}

/// RR-5 (#240, round 1): a slice that cannot be read is never an empty one: no `swept`,
/// `unfinished: units`, the sweep done again, and `swept` once a read finds it empty.
#[tokio::test(start_paused = true)]
async fn a_slice_that_cannot_be_read_is_never_swept() {
    use torngat_api::node::ComputeState::Off;
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
    fake.unreadable(2);
    let kept = sweeping(&fake);
    kept.take_roles(&follow(dir.path()), Some(FORCED));
    assert!(!kept.must_restart(&None::<FakeRuntime>));
    for _ in 0..2 {
        sweep_ends(&kept).await;
        assert_eq!(
            compute_of(&kept),
            (Off, Some(0), Some(3), None, Some("units".into()))
        );
    }
    sweep_ends(&kept).await;
    assert_eq!(fake.sweeps(), 3);
    assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), Some(3), None));
}

/// RR-5 (#240, round 1): the wait before a sweep is done again doubles at each one that is
/// not clean, up to `MAX_SWEEP_RETRY`; a removal newly told forced during the wait ends it at
/// once and starts the waits again.
#[tokio::test(start_paused = true)]
async fn the_sweep_waits_longer_each_time_and_a_new_force_wakes_it() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let fake = FakeSweeper::default();
    fake.unreadable(8);
    let kept = sweeping(&fake);
    kept.take_roles(&f, Some(FORCED));
    sweep_ends(&kept).await;
    let mut waits = Vec::new();
    for _ in 0..6 {
        let before = tokio::time::Instant::now();
        sweep_ends(&kept).await;
        waits.push(before.elapsed().as_secs());
    }
    assert_eq!(waits, [10, 20, 40, 80, 160, 300]);
    assert_eq!(sweep::MAX_SWEEP_RETRY, Duration::from_secs(300));
    // Waiting 300 s: newly told forced, it sweeps at once.
    tokio::time::sleep(Duration::from_secs(1)).await;
    kept.take_roles(&f, Some(UNFORCED));
    kept.take_roles(&f, Some(FORCED));
    let before = tokio::time::Instant::now();
    sweep_ends(&kept).await;
    assert_eq!(before.elapsed(), Duration::ZERO, "woken");
    // The waits start again from the first.
    let before = tokio::time::Instant::now();
    sweep_ends(&kept).await;
    assert_eq!(before.elapsed(), sweep::SWEEP_RETRY);
}

/// RR-5 (#240, round 2): roles taken again unchanged (as each message of the controller
/// brings them) do not wake the status loop (`refresh_inventory`); new roles on disk do.
#[tokio::test(start_paused = true)]
async fn unchanged_roles_do_not_wake_the_status_loop() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = sweeping(&FakeSweeper::default());
    let woken = async || {
        tokio::time::timeout(Duration::from_secs(1), kept.0.sweeps.changed())
            .await
            .is_ok()
    };
    kept.take_roles(&f, Some(COMPUTE));
    assert!(woken().await, "new roles");
    for _ in 0..3 {
        kept.take_roles(&f, Some(COMPUTE));
    }
    kept.take_roles(&f, None);
    assert!(!woken().await, "the same roles again");
    kept.take_roles(&f, Some(NONE));
    assert!(woken().await, "new roles");
}

/// RR-5 (#240, round 1): the report is whole between new roles and the next decision on the
/// guest paths: roles that drop `compute` and carry its removal forced, taken after a
/// decision made with `compute`, give a report that passes its checks (not `active` with a
/// removal).
#[tokio::test(start_paused = true)]
async fn the_report_is_whole_between_new_roles_and_the_next_decision() {
    use torngat_api::node::ComputeState::{Active, Held};
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let fake = FakeSweeper::default();
    fake.hold();
    let kept = sweeping(&fake);
    let runtime = Some(FakeRuntime::default());
    kept.take_roles(&f, Some(COMPUTE));
    assert!(!kept.must_restart(&runtime));
    assert_eq!(compute_of(&kept), (Active, Some(0), None, None, None));
    kept.take_roles(&f, Some(FORCED));
    assert_eq!(compute_of(&kept), (Held, Some(0), Some(3), None, None));
}

/// RR-5 (#240): a node that runs no guest path (no instance of its own as far as it knows)
/// still sweeps through systemd when told a removal forced, then reports it swept.
#[tokio::test(start_paused = true)]
async fn a_node_without_guest_paths_still_sweeps() {
    use torngat_api::node::ComputeState::Off;
    let dir = tempfile::tempdir().unwrap();
    let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
    let kept = sweeping(&fake);
    let none = None::<FakeRuntime>;
    kept.take_roles(&follow(dir.path()), Some(FORCED));
    assert!(!kept.must_restart(&none), "no guest path, none to run");
    sweep_ends(&kept).await;
    assert!(fake.units().is_empty());
    assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), Some(3), None));
}

/// RR-5 (#240): the node sweeps each time it is newly told a removal forced (after roles that
/// did not carry it forced), and again when the agent starts with such roles kept.
#[tokio::test(start_paused = true)]
async fn a_node_told_forced_again_sweeps_again() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let fake = FakeSweeper::default();
    let kept = sweeping(&fake);
    kept.take_roles(&f, Some(FORCED));
    sweep_ends(&kept).await;
    assert_eq!(fake.sweeps(), 1);
    // The same roles in another form: not newly told.
    let spaced =
        br#"{"version":1,"roles":[ ],"removals":[{"role":"compute","number":3,"forced":true}]}"#;
    kept.take_roles(&f, Some(spaced));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(fake.sweeps(), 1);
    kept.take_roles(&f, Some(UNFORCED));
    kept.take_roles(&f, Some(FORCED));
    sweep_ends(&kept).await;
    assert_eq!(fake.sweeps(), 2, "newly told: swept again");
    // The agent started again, with the roles kept: it sweeps before it reports.
    let again = sweeping(&fake);
    again.load_roles(dir.path());
    sweep_ends(&again).await;
    assert_eq!(fake.sweeps(), 3);
}

/// RR-5 (#240): `swept` is reported only while the roles kept carry that removal forced, and
/// only from a sweep begun since the node was last newly told it.
#[tokio::test(start_paused = true)]
async fn swept_is_not_reported_for_a_removal_not_forced() {
    use torngat_api::node::ComputeState::Off;
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let fake = FakeSweeper::default();
    let kept = sweeping(&fake);
    assert!(!kept.must_restart(&None::<FakeRuntime>));
    kept.take_roles(&f, Some(FORCED));
    sweep_ends(&kept).await;
    assert_eq!(compute_of(&kept).3, Some(3));
    // No longer forced: the removal is reported, not swept.
    kept.take_roles(&f, Some(UNFORCED));
    assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), None, None));
    // Forced again: not swept until the new sweep ends.
    fake.hold();
    kept.take_roles(&f, Some(FORCED));
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(compute_of(&kept).3, None, "an earlier sweep does not count");
    // Unforced while that sweep runs: it ends, and reports nothing swept.
    kept.take_roles(&f, Some(UNFORCED));
    fake.release();
    sweep_ends(&kept).await;
    assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), None, None));
}

/// RR-5 (#240): roles that carry a removal of `compute` not forced, or `compute` itself,
/// begin no sweep; the removal is reported.
#[tokio::test(start_paused = true)]
async fn nothing_is_swept_for_a_removal_that_is_not_forced() {
    use torngat_api::node::ComputeState::{Active, Off};
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let fake = FakeSweeper::with_units(["torngat-vm-a.service"]);
    let kept = sweeping(&fake);
    kept.take_roles(&f, Some(UNFORCED));
    assert!(!kept.must_restart(&None::<FakeRuntime>));
    tokio::time::sleep(sweep::FORCED_STOP_GRACE * 2).await;
    assert!(fake.steps().is_empty(), "{:?}", fake.steps());
    assert_eq!(compute_of(&kept), (Off, Some(0), Some(3), None, None));
    let runtime = Some(FakeRuntime::default());
    kept.take_roles(&f, Some(COMPUTE));
    assert!(!kept.must_restart(&runtime));
    tokio::time::sleep(sweep::FORCED_STOP_GRACE * 2).await;
    assert!(fake.steps().is_empty());
    assert_eq!(compute_of(&kept), (Active, Some(0), None, None, None));
    assert_eq!(fake.units(), ["torngat-vm-a.service"]);
}

/// A restart is asked for again until the agent runs what its roles say: it is decided from
/// what is kept, not from whether the value was looked at before.
#[test]
fn a_restart_is_asked_until_it_happens() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = Kept::default();
    kept.take_roles(&f, Some(COMPUTE));
    assert!(kept.must_restart(&None::<FakeRuntime>));
    kept.take_roles(&f, Some(COMPUTE));
    assert!(
        kept.must_restart(&None::<FakeRuntime>),
        "no restart in between: still asked"
    );
}

/// Roles that fail their checks change nothing (the file stays, no restart); roles that
/// cannot be kept change nothing and are tried again with the next message.
#[test]
fn roles_that_fail_or_cannot_be_kept_change_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let f = follow(dir.path());
    let kept = Kept::default();
    let none = None::<FakeRuntime>;
    kept.take_roles(&f, Some(br#"{"version":2,"roles":[]}"#));
    kept.take_roles(&f, Some(b"{"));
    assert!(!kept.must_restart(&none));
    assert!(!dir.path().join(roles::ROLES_FILE).exists());
    let gone = follow(&dir.path().join("missing"));
    kept.take_roles(&gone, Some(COMPUTE));
    assert!(!kept.must_restart(&none));
    std::fs::create_dir(dir.path().join("missing")).unwrap();
    kept.take_roles(&gone, Some(COMPUTE));
    assert!(kept.must_restart(&none), "tried again");
    assert!(roles::compute(&dir.path().join("missing")));
}

/// The ready marker is written by `mark_ready` (a stream's first completed comparison), once
/// per run: not before, and a later call does not write it again.
#[test]
fn the_ready_marker_is_written_once_by_the_first_comparison() {
    let dir = tempfile::tempdir().unwrap();
    let marker = dir.path().join("run/ready");
    let kept = Kept::with_ready_file(dir.path().to_path_buf(), marker.clone());
    kept.clear_ready();
    // Registered, not compared: nothing.
    kept.reported(&torngat_api::node::NodeStatus::default());
    assert!(!marker.exists());
    kept.mark_ready();
    assert!(marker.exists());
    // A later comparison does nothing: a marker removed meanwhile is not put back.
    std::fs::remove_file(&marker).unwrap();
    kept.mark_ready();
    assert!(!marker.exists());
    // A new run of the daemon starts with `clear_ready`.
    kept.clear_ready();
    kept.mark_ready();
    assert!(marker.exists());
}

/// A marker that cannot be written is not an error for the daemon, and the next comparison
/// tries again.
#[test]
fn a_failed_marker_write_is_tried_again_at_the_next_comparison() {
    let dir = tempfile::tempdir().unwrap();
    // The directory's place is taken by a file.
    std::fs::write(dir.path().join("run"), b"").unwrap();
    let marker = dir.path().join("run/ready");
    let kept = Kept::with_ready_file(dir.path().to_path_buf(), marker.clone());
    kept.mark_ready();
    assert!(!marker.exists());
    std::fs::remove_file(dir.path().join("run")).unwrap();
    kept.mark_ready();
    assert!(marker.exists());
}

/// #144 7d-2, S1 of the pre-PR review: a session dialed by host name (as `node.json` may
/// name its controller) never takes its stream from its own controller, the leader, as a
/// voter: it is compared by the socket address the connection reached, not by the name.
#[tokio::test]
async fn a_session_dialed_by_name_never_chooses_its_own_controller_as_voter() {
    let r = Renewing::new();
    // The leader listens at the first address `localhost` resolves to here (127.0.0.1, or
    // ::1 on a host that names only that), which a dial of the name tries first.
    let first = tokio::net::lookup_host("localhost:0")
        .await
        .unwrap()
        .next()
        .unwrap();
    let l = tokio::net::TcpListener::bind(first).await.unwrap();
    let leader = l.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((s, _)) = l.accept().await {
            drop(s);
        }
    });
    let c = Connector::new(&r.cfg)
        .unwrap()
        .at(&format!("localhost:{}", leader.port()));
    assert!(c.connect().await.is_err(), "no TLS there");
    assert_eq!(c.peer(), Some(leader), "the name reached the leader");
    // Its list marks the leader at the place this node's name chooses, and another voter.
    let other: std::net::SocketAddr = "127.0.0.2:7443".parse().unwrap();
    let mut entries = [other, other];
    entries[controllers::start_of("n1", 2)] = leader;
    let listed: Vec<String> = entries
        .iter()
        .enumerate()
        .map(|(i, a)| {
            format!(
                r#"{{"node":"ctl-{n}","id":{n},"kind":"controller","address":"{a}","streams":true}}"#,
                n = i + 1
            )
        })
        .collect();
    let json = format!(r#"{{"version":1,"controllers":[{}]}}"#, listed.join(","));
    let dir = tempfile::TempDir::new().unwrap();
    let f = controllers::Follow {
        loopback: true,
        ..follow(dir.path())
    };
    let kept = Kept::default();
    kept.take_list(&f, Some(json.as_bytes()));
    assert_eq!(
        kept.choose(&f, Some(other)),
        Some(leader),
        "its name's voter"
    );
    assert_eq!(kept.choose(&f, c.peer()), None);
    assert_eq!(
        kept.choose(&f, None),
        None,
        "the session's address not known"
    );
}

/// Q206 b: the leader's word that the node is to join the store holds for the rest of the
/// agent's run, until the agent starts again: a later comparison without it, or with another
/// instruction, does not undo it.
#[test]
fn a_comparison_without_the_join_instruction_keeps_told() {
    let dir = tempfile::TempDir::new().unwrap();
    let f = follow(dir.path());
    let kept = Kept::default();
    let json = br#"{"version":1,"controllers":[{"node":"ctl-1","id":1,"kind":"controller","address":"192.0.2.1:7443","streams":true}]}"#;
    kept.take_list(&f, Some(json));
    let session: std::net::SocketAddr = "192.0.2.9:7443".parse().unwrap();
    assert!(kept.choose(&f, Some(session)).is_some(), "not told");
    kept.told(None);
    let leave = br#"{"id":4,"cluster_uid":"abababababababababababababababab","kind":"non_voting","action":"leave"}"#;
    kept.told(Some(leave));
    assert!(kept.choose(&f, Some(session)).is_some(), "not told yet");
    let join = br#"{"id":4,"cluster_uid":"abababababababababababababababab","kind":"non_voting","action":"join"}"#;
    kept.told(Some(join));
    assert_eq!(kept.choose(&f, Some(session)), None, "told");
    kept.told(None);
    kept.told(Some(leave));
    assert_eq!(kept.choose(&f, Some(session)), None, "still told");
}

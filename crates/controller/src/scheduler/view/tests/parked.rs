//! A stopped instance gives its node's memory back, and a start takes it again or fails (#145).

use torngat_api::compute::{InstancePhase, PowerState};

use super::starts::{asked, ended};
use super::*;
use crate::node_index::tests::{projects, suspension};

/// Puts [`instance`] `name` on n1, changed by `change`.
async fn put(ctl: &Controller, name: &str, change: impl FnOnce(&mut Value)) {
    let mut v: Value = serde_json::from_slice(&instance(name, Some("n1"), &[])).unwrap();
    change(&mut v);
    put_instance(ctl, name, v.to_string().into_bytes()).await;
}

/// Stopped at the generation 2, its node having said `phase` of the generation `said`.
fn stopped(v: &mut Value, phase: &str, said: u64) {
    v["metadata"]["generation"] = json!(2);
    v["spec"]["power_state"] = json!("stopped");
    v["status"]["phase"] = json!(phase);
    v["status"]["observed_generation"] = json!(said);
}

/// The instance `name`, parked on n1, whose start `op` is asked.
async fn parked(ctl: &Controller, name: &str, op: Uuid) -> Instance {
    let mut inst = asked(ctl, name, Some("n1"), op).await;
    inst.status.parked = true;
    put_instance(ctl, name, serde_json::to_vec(&inst).unwrap()).await;
    inst
}

/// The memory counted on n1, MiB, and its instances, as the scheduler's view says.
fn on_n1(ctl: &Controller) -> (u64, usize) {
    let (number, ..) = ctl.sched.views.current().unwrap();
    let (_, tally) = ctl.sched.views.snapshot(number, None).unwrap();
    let uid = node_uid("n1");
    let of = |m: &HashMap<Uuid, u64>| m.get(&uid).copied().unwrap_or(0);
    (of(&tally.used), tally.count.get(&uid).copied().unwrap_or(0))
}

const NO_ROOM: (&str, &str) = ("UNAVAILABLE", "NO_CAPACITY");

fn no_room() -> Option<Option<(String, String)>> {
    Some(Some((NO_ROOM.0.to_owned(), NO_ROOM.1.to_owned())))
}

/// It is parked by what its node said of its present generation, never by the wish; and then it holds
/// its place on the node and none of the memory, which the next instance gets.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_is_parked_once_its_node_says_it_is_stopped() {
    type Change = fn(&mut Value);
    let rows: [(&str, Change, bool); 8] = [
        ("stopped", |v| stopped(v, "stopped", 2), true),
        ("still runs", |v| stopped(v, "running", 2), false),
        ("of before", |v| stopped(v, "stopped", 1), false),
        ("failed to stop", |v| stopped(v, "failed", 2), false),
        ("not heard of", |v| stopped(v, "scheduled", 0), false),
        (
            "being deleted",
            |v| {
                stopped(v, "stopped", 2);
                v["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z");
            },
            false,
        ),
        (
            "suspended",
            |v| {
                stopped(v, "stopped", 2);
                v["spec"]["power_state"] = json!("running");
            },
            false,
        ),
        (
            "on no node",
            |v| {
                stopped(v, "stopped", 2);
                v["status"]["node"] = Value::Null;
                v["status"]["node_uid"] = Value::Null;
            },
            false,
        ),
    ];
    for (what, change, parks) in rows {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", 64, true).await;
        if what == "suspended" {
            suspension(&ctl.store, &projects()[0]).await;
        }
        put(&ctl, "a", change).await;
        let before = get(&ctl, "a").await;
        loop_pass(&ctl, Instant::now()).await.unwrap();
        let mut want = before;
        want.status.parked = parks;
        assert_eq!(get(&ctl, "a").await, want, "{what}");
        loop_pass(&ctl, Instant::now()).await.unwrap();
        let held = match (parks, what) {
            (true, _) => (0, 1),
            (false, "on no node") => (0, 0),
            (false, _) => (64, 1),
        };
        assert_eq!(on_n1(&ctl), held, "{what}");
        if parks {
            put_instance(&ctl, "b", instance("b", None, &[])).await;
            assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 1);
            assert_eq!(on(&ctl, "b").await, Some(n("n1")), "in its room");
        }
        ctl.store.shutdown().await.unwrap();
    }
}

/// The write that ends its stop parks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_end_of_a_stop_parks_the_instance() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, true).await;
    let op = Uuid::now_v7();
    let mut inst = asked(&ctl, "a", Some("n1"), op).await;
    inst.status.start_asked = false;
    put_instance(&ctl, "a", serde_json::to_vec(&inst).unwrap()).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(ended(&ctl, op).await, Some(None));
    inst.status.pending_operation = None;
    inst.status.parked = true;
    assert_eq!(get(&ctl, "a").await, inst);
    ctl.store.shutdown().await.unwrap();
}

/// A start with room is granted and counted on its node before anything else is placed there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_takes_its_memory_back_before_anything_is_placed() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, true).await;
    let op = Uuid::now_v7();
    let mut want = parked(&ctl, "z", op).await;
    // First in the order of the keys.
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    want.status.parked = false;
    want.status.start_asked = false;
    want.status.phase = InstancePhase::Scheduled;
    want.spec.power_state = PowerState::Running;
    want.metadata.generation = 3;
    assert_eq!(get(&ctl, "z").await, want);
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert_eq!(on(&ctl, "a").await, None);
    assert_eq!(on_n1(&ctl), (64, 1));
    ctl.store.shutdown().await.unwrap();
}

/// The pass that grants a start leaves its room alone though its view does not hold the grant yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_that_the_view_does_not_hold_yet_keeps_its_room() {
    let (_dir, st) = store().await;
    let ctl = controller_of(st).with_placement_hold(Duration::from_secs(3600));
    put_node(&ctl, "n1", 64, false).await;
    parked(&ctl, "z", Uuid::now_v7()).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    // The view is built, and nothing is answered while no node is heard.
    loop_pass(&ctl, Instant::now()).await.unwrap();
    ctl.sched.views.hold_feed(true);
    ctl.live.touch(&caller("n1"));
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert_eq!(get(&ctl, "z").await.spec.power_state, PowerState::Running);
    assert_eq!(on(&ctl, "a").await, None);
    assert_eq!(on_n1(&ctl), (0, 1), "the view is as before the grant");
    ctl.sched.views.hold_feed(false);
    ctl.store.shutdown().await.unwrap();
}

/// A start asked before the instance was parked, which was made larger than its node since: refused, as
/// its memory is counted already and is too much. At the size that fits it is granted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_that_is_not_parked_is_held_to_its_node_too() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 128, true).await;
    put(&ctl, "b", |_| ()).await;
    for (memory, fits) in [(65, false), (64, true)] {
        let op = Uuid::now_v7();
        let mut inst = asked(&ctl, "a", Some("n1"), op).await;
        inst.spec.memory_mib = memory;
        put_instance(&ctl, "a", serde_json::to_vec(&inst).unwrap()).await;
        loop_pass(&ctl, Instant::now()).await.unwrap();
        let runs = get(&ctl, "a").await.spec.power_state == PowerState::Running;
        assert_eq!(runs, fits, "{memory}");
        assert_eq!(ended(&ctl, op).await, if fits { None } else { no_room() });
    }
    ctl.store.shutdown().await.unwrap();
}

/// A start without room fails, says so without the node's name, and leaves the instance as it was. Asked
/// again once there is room, it is granted, at the size that it has then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_without_room_fails() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 127, true).await;
    put(&ctl, "b", |_| ()).await;
    let (first, second, third) = (Uuid::now_v7(), Uuid::now_v7(), Uuid::now_v7());
    let mut want = parked(&ctl, "a", first).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(ended(&ctl, first).await, no_room());
    let now = get(&ctl, "a").await;
    let said = now.status.message.clone().unwrap();
    assert!(!said.contains("n1") && !said.contains("127"), "{said}");
    want.status.start_asked = false;
    want.status.pending_operation = None;
    want.status.message = Some(said);
    assert_eq!(now, want);

    // Its room is there, and not for what it was made since.
    put(&ctl, "b", |v| stopped(v, "stopped", 2)).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    let mut larger = parked(&ctl, "a", second).await;
    larger.spec.memory_mib = 128;
    put_instance(&ctl, "a", serde_json::to_vec(&larger).unwrap()).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(ended(&ctl, second).await, no_room());
    parked(&ctl, "a", third).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(get(&ctl, "a").await.spec.power_state, PowerState::Running);
    ctl.store.shutdown().await.unwrap();
}

/// Two starts for the last room of a node: one has it. The other is refused only by a pass that knows
/// that the first landed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn of_two_starts_for_the_last_room_one_is_granted() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, true).await;
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
    parked(&ctl, "a", a).await;
    parked(&ctl, "b", b).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(get(&ctl, "a").await.spec.power_state, PowerState::Running);
    assert_eq!(ended(&ctl, b).await, None);
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(ended(&ctl, b).await, no_room());
    assert_eq!(get(&ctl, "b").await.spec.power_state, PowerState::Stopped);
    assert_eq!(on_n1(&ctl), (64, 2));
    ctl.store.shutdown().await.unwrap();
}

/// A start asked before the instance was parked: its memory never left the books, so it is granted on a
/// node that is full with it, and it is not parked meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_asked_before_the_park_keeps_its_room() {
    let (_dir, st) = store().await;
    let ctl = controller_of(st).with_placement_hold(Duration::from_secs(3600));
    put_node(&ctl, "n1", 64, false).await;
    let op = Uuid::now_v7();
    let before = asked(&ctl, "a", Some("n1"), op).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(get(&ctl, "a").await, before, "held, and not parked");
    ctl.live.touch(&caller("n1"));
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(get(&ctl, "a").await.spec.power_state, PowerState::Running);
    assert_eq!(ended(&ctl, op).await, None);
    ctl.store.shutdown().await.unwrap();
}

/// A pass is dropped while the grant that it wrote is not answered: the next pass does not go by a view
/// without it, and gives its room to nobody else.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_in_flight_of_a_dropped_pass_keeps_its_room() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, true).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    parked(&ctl, "z", Uuid::now_v7()).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let writes = ctl.store.op_counts().1;
    let until_then = tokio::time::Instant::now() + Duration::from_secs(3);
    ctl.store.stall_apply_until(until_then).unwrap();
    let pass = tokio::spawn({
        let ctl = ctl.clone();
        async move { loop_pass(&ctl, Instant::now()).await }
    });
    let sent = until(Duration::from_secs(10), || ctl.store.op_counts().1 > writes).await;
    assert!(sent, "the grant is written");
    pass.abort();
    let _ = pass.await;
    assert!(
        !ctl.sched.views.current().unwrap().2,
        "the view is not settled"
    );
    ctl.live.touch(&caller("n1"));
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert_eq!(get(&ctl, "z").await.spec.power_state, PowerState::Running);
    assert_eq!(on(&ctl, "a").await, None);
    assert_eq!(settles(&ctl, Why::Dropped).await, 1);
    ctl.store.shutdown().await.unwrap();
}

/// The store gives no answer to a grant that lands all the same, and a new instance waits for the same
/// room: the pass places nothing, and the next one sees the grant and does not place it either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_grant_whose_answer_is_unknown_keeps_its_room() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 64, true).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    parked(&ctl, "z", Uuid::now_v7()).await;
    put_instance(&ctl, "a", instance("a", None, &[])).await;
    let short = hurried(&ctl);
    ctl.live.touch(&caller("n1"));
    let until_then = tokio::time::Instant::now() + Duration::from_secs(4);
    ctl.store.stall_apply_until(until_then).unwrap();
    let r = loop_pass_on(&short, Instant::now()).await;
    assert!(
        matches!(r, Err(ScheduleError::Store(StoreError::Unavailable))),
        "{r:?}"
    );
    assert!(
        !ctl.sched.views.current().unwrap().2,
        "the view is not settled"
    );
    // The grant is in the log before the next pass confirms its view.
    (ctl.store.raft().wait(Some(Duration::from_secs(3))))
        .metrics(
            |m| m.local_committed.map(|l| l.index) > m.last_applied.map(|l| l.index),
            "the grant committed, not applied",
        )
        .await
        .unwrap();
    ctl.live.touch(&caller("n1"));
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert_eq!(get(&ctl, "z").await.spec.power_state, PowerState::Running);
    assert_eq!(on(&ctl, "a").await, None);
    assert_eq!(on_n1(&ctl), (64, 1));
    assert_eq!(settles(&ctl, Why::Unknown).await, 1);
    ctl.store.shutdown().await.unwrap();
}

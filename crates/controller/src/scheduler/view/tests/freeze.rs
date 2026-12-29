//! The operator's freezes in the scheduler (#552 R3-12): nothing frozen is placed, a lift places
//! it again, and a create under a freeze ends.

use torngat_api::Scope;
use torngat_store::Key;

use super::*;
use crate::node_index::tests::{
    freeze, freeze_at, freeze_key, freeze_with, in_project, lift, projects,
};

fn acme() -> Scope {
    Scope::Organization { org: n("acme") }
}

/// A lift writes no instance: the one that waited for no other reason is placed at the next pass,
/// from the view it was kept in. Its record, its wish included, is not written meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_lifted_instance_on_no_node_is_placed() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    for scope in [acme(), projects()[0].clone()] {
        freeze(&ctl.store, &scope).await;
        let rev = put_instance(&ctl, "a", instance("a", None, &[])).await;
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        let stored = ctl.store.get(&ikey("a")).await.unwrap().unwrap();
        assert_eq!(stored.revision, rev, "{scope:?}: not written");
        lift(&ctl.store, &scope).await;
        ctl.live.touch(&caller("n1"));
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    }
    assert_eq!(
        settles(&ctl, Why::First).await,
        1,
        "one view, never rebuilt"
    );
    ctl.store.shutdown().await.unwrap();
}

/// A freeze whose record does not decode, or is of another version, freezes what its key names:
/// read at the view's build, and seen by its feed. Another project's instances are placed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freeze_record_that_does_not_decode_freezes_its_scope() {
    for built_before in [false, true] {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", 1024, true).await;
        if built_before {
            assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        }
        let web = &projects()[0];
        freeze_with(&ctl.store, web, b"{\"v\": 7".to_vec()).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        let other = keys::instance(&projects()[1], &n("b")).unwrap();
        let b = in_project(&projects()[1], instance("b", None, &[]));
        ctl.store
            .put(other.clone(), b, Precondition::None)
            .await
            .unwrap();
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 1);
        assert_eq!(on(&ctl, "a").await, None, "built before: {built_before}");
        let b = ctl.store.get(&other).await.unwrap().unwrap();
        let b: Instance = serde_json::from_slice(&b.value).unwrap();
        assert_eq!(b.status.node, Some(n("n1")));
        ctl.store.shutdown().await.unwrap();
    }
}

/// A create under a freeze ends `done` though its instance never starts: its operation would
/// otherwise wait without end. The same for one placed as the freeze landed, once its node
/// reports it stopped, and not before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_create_under_a_freeze_ends_done_and_never_starts() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    let pending = |name: &str, node: Option<&str>, phase: &str, op: Uuid| {
        let mut v: Value = serde_json::from_slice(&instance(name, node, &[])).unwrap();
        v["status"]["phase"] = json!(phase);
        v["status"]["pending_operation"] = json!(op);
        serde_json::to_vec(&v).unwrap()
    };
    let (a, b) = (Uuid::now_v7(), Uuid::now_v7());
    put_instance(&ctl, "b", pending("b", Some("n1"), "scheduled", b)).await;
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    // The view holds both before the freeze or after it: what is due is asked at each pass.
    freeze(&ctl.store, &acme()).await;
    put_instance(&ctl, "a", pending("a", None, "pending", a)).await;
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert!(completed(&ctl, "a", a).await);
    let stored = get(&ctl, "a").await;
    assert_eq!(stored.status.node, None);
    assert_eq!(
        stored.spec.power_state,
        torngat_api::compute::PowerState::Running,
        "the wish stays the customer's"
    );
    assert!(!completed(&ctl, "b", b).await, "its node may still run it");
    put_instance(&ctl, "b", pending("b", Some("n1"), "stopped", b)).await;
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
    assert!(completed(&ctl, "b", b).await);
    ctl.store.shutdown().await.unwrap();
}

/// A controller that leads after the freeze reads it with the instances, in its first view:
/// nothing frozen is placed by it, and a lift it sees places it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_leader_starts_nothing_frozen() {
    let (_dirs, stores) = three().await;
    let first = ready(&stores).await;
    let a = controller_of(first.clone());
    put_node(&a, "n1", 1024, true).await;
    put_instance(&a, "a", instance("a", None, &[])).await;
    freeze(&first, &acme()).await;
    assert_eq!(schedule_once(a.sched(), None).await.unwrap(), 0);
    let other = stores.iter().find(|s| s.id() != first.id()).unwrap();
    hand(&stores, &first, other.id()).await;
    let b = controller_of(other.clone());
    b.live.touch(&caller("n1"));
    assert_eq!(schedule_once(b.sched(), None).await.unwrap(), 0);
    assert_eq!(on(&b, "a").await, None);
    lift(other, &acme()).await;
    b.live.touch(&caller("n1"));
    assert_eq!(schedule_once(b.sched(), None).await.unwrap(), 1);
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}

/// After every step of generated histories (those of [`the_view_equals_a_full_read`], in two
/// projects) with freezes and lifts of an organization and of each project between them, some of
/// changes alone, some of records that do not decode, the view gives what a full read gives: what is to be placed (the
/// tally without the instances under a freeze) and the operations due.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_view_under_freezes_equals_a_full_read() {
    let scopes = [acme(), projects()[0].clone(), projects()[1].clone()];
    let (mut some_frozen, mut some_left, mut some_to_park) = (0, 0, 0);
    for seed in 0..4 {
        let mut r = torngat_store::testnet::SplitMix64::new(seed);
        let (_dir, ctl) = controller().await;
        let mut m = Model::default();
        assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), 0);
        let (number, ..) = ctl.sched.views.current().unwrap();
        // One that is to be parked, which the generator does not make here. No pass parks it.
        let mut v: Value = serde_json::from_slice(&instance("p", Some("n1"), &[])).unwrap();
        v["spec"]["power_state"] = json!("stopped");
        v["status"]["phase"] = json!("stopped");
        v["status"]["observed_generation"] = json!(1);
        put_instance(&ctl, "p", v.to_string().into_bytes()).await;
        for step in 0..40 {
            event(&ctl, &mut r, &mut m).await;
            let name = format!("j{}", r.below(8));
            let key = keys::instance(&projects()[1], &n(&name)).unwrap();
            let value = in_project(&projects()[1], any_instance(&mut r, &name, &m));
            let mut rev = ctl.store.put(key, value, Precondition::None).await.unwrap();
            let scope = &scopes[r.below(3) as usize];
            let there = ctl.store.get(&freeze_key(scope)).await.unwrap().is_some();
            match r.below(6) {
                0 => rev = freeze(&ctl.store, scope).await,
                1 => rev = freeze_with(&ctl.store, scope, b"no record".to_vec()).await,
                4 => rev = freeze_at(&ctl.store, scope, "changes").await,
                // A delete of nothing is no change, which no feed tells.
                2 | 3 if there => rev = lift(&ctl.store, scope).await,
                _ => {}
            }
            let by = tokio::time::Instant::now() + Duration::from_secs(10);
            assert!(ctl.sched.views.caught_up(number, rev, by).await);
            let at = format!("seed {seed} step {step}");
            // The full read: a freeze's record is there, whatever it says, but that it does not stop.
            let mut frozen = Vec::new();
            for (s, below) in scopes.iter().zip([
                "compute/orgs/acme/",
                "compute/orgs/acme/projects/web/",
                "compute/orgs/acme/projects/db/",
            ]) {
                let there = ctl.store.get(&freeze_key(s)).await.unwrap();
                let runs = |v: &torngat_store::Versioned| {
                    serde_json::from_slice::<Value>(&v.value).is_ok_and(|v| v["level"] == "changes")
                };
                frozen.extend(there.filter(|v| !runs(v)).map(|_| below));
            }
            let is_frozen = |k: &Key| frozen.iter().any(|f| k.as_str().starts_with(f));
            let rows = list_all(&ctl.store, &keys::all_instances().unwrap())
                .await
                .unwrap();
            let nodes = ctl.sched.views.nodes(number).unwrap();
            let all = tally(&nodes, rows.clone());
            let want: Vec<(Key, u64)> = all
                .pending
                .iter()
                .filter(|(k, ..)| !is_frozen(k))
                .map(|(k, rev, _)| (k.clone(), *rev))
                .collect();
            let (_, got) = ctl.sched.views.snapshot(number, Some(nodes)).unwrap();
            let got_pending: Vec<(Key, u64)> = got
                .pending
                .iter()
                .map(|(k, rev, _)| (k.clone(), *rev))
                .collect();
            assert_eq!(got_pending, want, "{at}: pending");
            assert_eq!(
                (got.used, got.count),
                (all.used, all.count),
                "{at}: counted"
            );
            some_frozen += usize::from(want.len() < all.pending.len());
            some_left += usize::from(!frozen.is_empty() && !want.is_empty());
            // The operations due: under a freeze, those of the instances stopped or on no node. And what is
            // to be parked, which a freeze does not change: it goes by the customer's own wish.
            let due_now: Vec<Key> = rows
                .iter()
                .filter_map(|(k, v)| {
                    let i: Instance = serde_json::from_slice(&v.value).ok()?;
                    let mut i = i;
                    let parks = crate::ops::to_park(&i);
                    if is_frozen(k) {
                        i.spec.power_state = torngat_api::compute::PowerState::Stopped;
                        some_to_park += usize::from(parks);
                    }
                    (parks || crate::ops::is_due(&i, false)).then(|| k.clone())
                })
                .collect();
            assert_eq!(held_due(&ctl, number), due_now, "{at}: due");
        }
        ctl.store.shutdown().await.unwrap();
    }
    assert!(some_frozen >= 20, "{some_frozen} steps with some left out");
    assert!(
        some_left >= 10,
        "{some_left} steps with a freeze and some left in"
    );
    assert!(
        some_to_park >= 20,
        "{some_to_park} steps with one to park under a freeze"
    );
}

/// Under a freeze of changes alone an instance is placed, and its create ends once it runs, not
/// before. Another freeze over it that stops, of its project or its organization, holds it; so does
/// one made to stop, until it refuses changes alone again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_freeze_of_changes_places_what_should_run() {
    let web = projects()[0].clone();
    for (runs, stops) in [(acme(), web.clone()), (web, acme())] {
        let (_dir, ctl) = controller().await;
        put_node(&ctl, "n1", 1024, true).await;
        let op = Uuid::now_v7();
        let pending = |node: Option<&str>, phase: &str| {
            let mut v: Value = serde_json::from_slice(&instance("a", node, &[])).unwrap();
            v["status"]["phase"] = json!(phase);
            v["status"]["pending_operation"] = json!(op);
            serde_json::to_vec(&v).unwrap()
        };
        let placed = async |many| {
            ctl.live.touch(&caller("n1"));
            assert_eq!(schedule_once(ctl.sched(), None).await.unwrap(), many);
        };
        freeze_at(&ctl.store, &runs, "changes").await;
        freeze(&ctl.store, &stops).await;
        put_instance(&ctl, "a", instance("a", None, &[])).await;
        placed(0).await;
        lift(&ctl.store, &stops).await;
        freeze(&ctl.store, &runs).await;
        placed(0).await;
        freeze_at(&ctl.store, &runs, "changes").await;
        placed(1).await;
        assert_eq!(on(&ctl, "a").await, Some(n("n1")));

        for (phase, done) in [("stopped", false), ("running", true)] {
            put_instance(&ctl, "a", pending(Some("n1"), phase)).await;
            assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
            assert_eq!(completed(&ctl, "a", op).await, done, "{phase}");
        }
        ctl.store.shutdown().await.unwrap();
    }
}

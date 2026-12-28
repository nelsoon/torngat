//! The starts that customers ask (#145): a pass grants each or refuses it with why, and neither
//! while a hold holds it.

use torngat_api::compute::{InstancePhase, PowerState};
use torngat_api::operation::{Operation as Record, OperationVerb};

use super::*;
use crate::node_index::tests::{freeze, projects};

/// The instance `name`, stopped on `node` at its second generation, whose start is asked, and the record
/// of its operation `op`.
async fn asked(ctl: &Controller, name: &str, node: Option<&str>, op: Uuid) -> Instance {
    let mut v: Value = serde_json::from_slice(&instance(name, node, &[])).unwrap();
    v["metadata"]["generation"] = json!(2);
    v["spec"]["power_state"] = json!("stopped");
    let phase = if node.is_some() { "stopped" } else { "pending" };
    v["status"]["phase"] = json!(phase);
    v["status"]["observed_generation"] = json!(2);
    v["status"]["start_asked"] = json!(true);
    v["status"]["pending_operation"] = json!(op);
    let target = format!("orgs/o/projects/p/instances/{name}");
    let at = time::OffsetDateTime::UNIX_EPOCH;
    let verb = OperationVerb::Start;
    let record = Record::in_project(&projects()[0], Uuid::now_v7(), op, verb, target, at);
    let record = serde_json::to_vec(&record).unwrap();
    let put = plain(ctl).put(okey(op), record, Precondition::None).await;
    put.unwrap();
    let v = v.to_string().into_bytes();
    let read = serde_json::from_slice(&v).unwrap();
    put_instance(ctl, name, v).await;
    read
}

/// What the operation `op` ended with: its error's code and reason; none while it is open.
async fn ended(ctl: &Controller, op: Uuid) -> Option<Option<(String, String)>> {
    let v = plain(ctl).get(&okey(op)).await.unwrap().unwrap();
    let op: Record = serde_json::from_slice(&v.value).unwrap();
    assert_eq!(op.verb, Some(OperationVerb::Start));
    let error = op.error.map(|e| (e.code, e.reason.unwrap()));
    op.done.then_some(error)
}

/// As its node reports it: `phase`, at the generation `of`.
async fn reported(ctl: &Controller, name: &str, phase: InstancePhase, of: u64) {
    let mut inst = get(ctl, name).await;
    inst.status.phase = phase;
    inst.status.observed_generation = of;
    put_instance(ctl, name, serde_json::to_vec(&inst).unwrap()).await;
}

/// A granted start is wanted running, on its node, at its next generation. Its operation is done once
/// the node runs it, and not by what the node said of the stop before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_is_granted_on_its_node() {
    let (_dir, ctl) = controller().await;
    put_node(&ctl, "n1", 1024, true).await;
    let op = Uuid::now_v7();
    let before = asked(&ctl, "a", Some("n1"), op).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    let mut want = before;
    want.spec.power_state = PowerState::Running;
    want.metadata.generation = 3;
    want.status.start_asked = false;
    want.status.phase = InstancePhase::Scheduled;
    assert_eq!(get(&ctl, "a").await, want, "the grant, and nothing else");
    for late in [InstancePhase::Stopped, InstancePhase::Failed] {
        reported(&ctl, "a", late, 2).await;
        loop_pass(&ctl, Instant::now()).await.unwrap();
        assert_eq!(ended(&ctl, op).await, None, "{late:?}, of before");
    }
    reported(&ctl, "a", InstancePhase::Running, 3).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(ended(&ctl, op).await, Some(None));
    assert_eq!(get(&ctl, "a").await.status.pending_operation, None);
    ctl.store.shutdown().await.unwrap();
}

/// An `ineligible` node is closed to new instances, not to its own: they start there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_is_granted_on_an_ineligible_node() {
    let (_dir, ctl) = controller().await;
    let node = node_value("n1", node_uid("n1"), 1024);
    let mut node: Value = serde_json::from_slice(&node).unwrap();
    node["spec"]["placement"] = json!("ineligible");
    node["spec"]["role_placement"] = json!({"compute": "ineligible"});
    let (key, node) = (keys::node(&n("n1")).unwrap(), node.to_string());
    let put = ctl
        .store
        .put(key, node.into_bytes(), Precondition::None)
        .await;
    put.unwrap();
    ctl.live.touch(&caller("n1"));
    let op = Uuid::now_v7();
    asked(&ctl, "a", Some("n1"), op).await;
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(get(&ctl, "a").await.spec.power_state, PowerState::Running);
    assert_eq!(ended(&ctl, op).await, None);
    ctl.store.shutdown().await.unwrap();
}

/// One on no node is granted, then placed as any other that waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_on_no_node_is_granted_and_placed() {
    let (_dir, ctl) = controller().await;
    let op = Uuid::now_v7();
    asked(&ctl, "a", None, op).await;
    for _ in 0..2 {
        assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 0);
        let a = get(&ctl, "a").await;
        assert_eq!(a.spec.power_state, PowerState::Running);
        assert!(!a.status.start_asked && a.status.node.is_none());
        assert_eq!(
            (a.metadata.generation, a.status.phase),
            (3, InstancePhase::Pending)
        );
        assert_eq!(ended(&ctl, op).await, None, "it waits for a node");
    }
    put_node(&ctl, "n1", 1024, true).await;
    assert_eq!(loop_pass(&ctl, Instant::now()).await.unwrap(), 1);
    assert_eq!(on(&ctl, "a").await, Some(n("n1")));
    ctl.store.shutdown().await.unwrap();
}

/// A start that cannot be is refused with why, and changes nothing of the instance but that it says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_is_refused_with_why() {
    let of_another = |v: &mut Value| v["metadata"]["uid"] = json!(Uuid::now_v7());
    let off = |v: &mut Value| v["status"]["compute"]["state"] = json!("off");
    let left = |v: &mut Value| v["status"]["phase"] = json!("offline");
    type Change<'a> = Option<&'a dyn Fn(&mut Value)>;
    let node = ("UNAVAILABLE", "NODE_UNAVAILABLE");
    let rows: [(&str, Change<'_>, bool, _); 6] = [
        ("not heard", Some(&|_| ()), false, node),
        ("no record", None, true, node),
        ("joined again", Some(&of_another), true, node),
        ("no compute", Some(&off), true, node),
        ("offline", Some(&left), true, node),
        (
            "frozen",
            Some(&|_| ()),
            true,
            ("FAILED_PRECONDITION", "FROZEN"),
        ),
    ];
    for (what, record, live, (code, reason)) in rows {
        let (_dir, ctl) = controller().await;
        if let Some(change) = record {
            let value = node_value("n1", node_uid("n1"), 1024);
            let mut value: Value = serde_json::from_slice(&value).unwrap();
            change(&mut value);
            let (key, value) = (keys::node(&n("n1")).unwrap(), value.to_string());
            let put = ctl.store.put(key, value.into_bytes(), Precondition::None);
            put.await.unwrap();
        }
        if live {
            ctl.live.touch(&caller("n1"));
        }
        if what == "frozen" {
            freeze(&ctl.store, &projects()[0]).await;
        }
        let op = Uuid::now_v7();
        let before = asked(&ctl, "a", Some("n1"), op).await;
        loop_pass(&ctl, Instant::now()).await.unwrap();
        let error = Some((code.to_owned(), reason.to_owned()));
        assert_eq!(ended(&ctl, op).await, Some(error), "{what}");
        let now = get(&ctl, "a").await;
        let said = now.status.message.clone().unwrap();
        assert!(!said.contains("n1"), "{what}: {said}");
        let mut want = before;
        want.status.start_asked = false;
        want.status.pending_operation = None;
        want.status.message = Some(said);
        assert_eq!(now, want, "{what}");
        ctl.store.shutdown().await.unwrap();
    }
}

/// While the hold after a new lead holds the pass, a start is neither granted nor refused: its node may
/// only not be heard yet.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_waits_for_the_hold() {
    let (_dir, st) = store().await;
    let ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    let op = Uuid::now_v7();
    let before = asked(&ctl, "a", Some("n1"), op).await;
    let t0 = Instant::now();
    loop_pass(&ctl, t0).await.unwrap();
    assert_eq!(ctl.scheduler_state(), waiting(t0), "n1 not heard");
    assert_eq!(get(&ctl, "a").await, before);
    assert_eq!(ended(&ctl, op).await, None);
    // Heard, the pass goes on.
    ctl.live.touch(&caller("n1"));
    loop_pass(&ctl, Instant::now()).await.unwrap();
    assert_eq!(get(&ctl, "a").await.spec.power_state, PowerState::Running);
    ctl.store.shutdown().await.unwrap();
}

/// The liveness source opens again as a pass asks it: its answer, from a table that nothing was heard in
/// yet, refuses no start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_start_is_not_refused_from_a_liveness_table_opened_since() {
    let (_dir, st) = store().await;
    let mut ctl = controller_of(st).with_placement_hold(HOLD);
    put_node(&ctl, "n1", 1024, false).await;
    let op = Uuid::now_v7();
    let before = asked(&ctl, "a", Some("n1"), op).await;
    let (first, second) = (crate::Liveness::default(), crate::Liveness::default());
    let t0 = Instant::now();
    first.touch_at(node_uid("n1"), t0);
    /// Heard as `before` says, and asked once whether a node is live, as `after` does from then on.
    #[derive(Debug)]
    struct Opens {
        asked: AtomicBool,
        before: Arc<crate::OpenedAt>,
        after: Arc<crate::OpenedAt>,
    }
    impl Opens {
        fn now(&self) -> &crate::OpenedAt {
            let asked = self.asked.load(SeqCst);
            if asked { &self.after } else { &self.before }
        }
    }
    impl crate::Heard for Opens {
        fn is_live(&self, node: Uuid) -> bool {
            self.asked.store(true, SeqCst);
            self.now().is_live(node)
        }
        fn last_heard(&self, node: Uuid) -> Option<Instant> {
            self.now().last_heard(node)
        }
        fn since(&self) -> Option<Instant> {
            self.now().since()
        }
    }
    ctl.sched.live = Arc::new(Opens {
        asked: false.into(),
        before: crate::OpenedAt::new(&first, Some(t0)),
        after: crate::OpenedAt::new(&second, Some(t0 + Duration::from_secs(1))),
    });
    loop_pass(&ctl, t0).await.unwrap();
    assert_eq!(get(&ctl, "a").await, before);
    assert_eq!(ended(&ctl, op).await, None);
    ctl.store.shutdown().await.unwrap();
}

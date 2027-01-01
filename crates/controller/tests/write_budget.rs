//! The write budget of a node, with the control service enforcing it (#158): what the store's
//! write counter sees of a node that changes its reports in a loop, that other nodes are not
//! slowed by it, and that a node's first registration is never refused. Most tests fix a small
//! budget with the test-only `with_enforced_write_budget`; the product's, which follows the
//! setting `platform/settings/nodewrites`, is tested by
//! `the_setting_changes_the_budget_once_the_index_applies_it`.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{Env, env_enforcing, env_with, n, node_cfg, set_phase};
use serde_json::json;
use tonic::transport::Channel;
use torngat_api::node::NodeStatus;
use torngat_controller::keys;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{InstanceReport, RegisterRequest};
use torngat_store::Precondition;
use uuid::Uuid;

const BURST: u32 = 10;

/// A budget that does not refill in a test.
async fn enforcing() -> Env {
    env_enforcing(BURST, Duration::from_secs(3600)).await
}

fn scope() -> torngat_api::Scope {
    torngat_api::Scope::Project {
        org: n("acme"),
        project: n("web"),
    }
}

async fn instance(e: &Env, name: &str, node: &str) -> Uuid {
    let uid = Uuid::now_v7();
    let o = json!({
        "metadata": {"name": name, "scope": scope(), "uid": uid, "generation": 2},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": node, "node_uid": common::node_uid(node), "phase": "scheduled"},
    });
    e.store
        .put(
            keys::instance(&scope(), &n(name)).unwrap(),
            serde_json::to_vec(&o).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    uid
}

fn report(name: &str, uid: Uuid, message: &str) -> InstanceReport {
    InstanceReport {
        org: "acme".into(),
        project: "web".into(),
        name: name.into(),
        uid: uid.to_string(),
        phase: "running".into(),
        observed_generation: 2,
        runtime: "qemu".into(),
        message: message.into(),
    }
}

async fn client(e: &Env, node: &str) -> ControlClient<Channel> {
    torngat_agent::connect(&node_cfg(e, node, "active").await)
        .await
        .unwrap()
}

/// Reports `calls` messages alternating between two texts, from `node`'s instance `name`: how
/// many were answered, and how many were refused as `RESOURCE_EXHAUSTED`.
async fn alternate(
    c: &mut ControlClient<Channel>,
    name: &str,
    uid: Uuid,
    calls: usize,
) -> (usize, usize) {
    let (mut ok, mut refused) = (0, 0);
    for i in 0..calls {
        let message = if i % 2 == 0 { "a" } else { "b" };
        match c.report_instance(report(name, uid, message)).await {
            Ok(_) => ok += 1,
            Err(s) if s.code() == tonic::Code::ResourceExhausted => refused += 1,
            Err(s) => panic!("{s:?}"),
        }
    }
    (ok, refused)
}

/// A node that changes an instance's message 1,000 times causes at most its burst of writes; the
/// others are refused, with a time to come back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_node_changing_its_reports_is_bounded() {
    let e = enforcing().await;
    let mut c = client(&e, "n1").await;
    let uid = instance(&e, "vm-1", "n1").await;
    let (_, before) = e.store.op_counts();
    let (ok, refused) = alternate(&mut c, "vm-1", uid, 1000).await;
    let (_, after) = e.store.op_counts();
    // A report that repeats what is stored writes nothing and is answered; the others are
    // refused once the burst is spent.
    assert!(ok >= BURST as usize, "{ok}");
    assert_eq!(ok + refused, 1000);
    assert!(refused >= 400, "{refused}");
    assert_eq!(
        after - before,
        u64::from(BURST),
        "writes: the burst, no more"
    );
    let err = c
        .report_instance(report("vm-1", uid, "c"))
        .await
        .unwrap_err();
    let ms: u64 = err
        .metadata()
        .get(torngat_proto::leader::RETRY_AFTER)
        .unwrap()
        .to_str()
        .unwrap()
        .parse()
        .unwrap();
    assert!(ms >= 1000, "{ms}");
    e.store.shutdown().await.unwrap();
}

/// While one node is over its budget the others report as usual.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn another_nodes_reports_all_pass_meanwhile() {
    let e = enforcing().await;
    let mut a = client(&e, "n1").await;
    let mut b = client(&e, "n2").await;
    let (ua, ub) = (
        instance(&e, "vm-1", "n1").await,
        instance(&e, "vm-2", "n2").await,
    );
    let (_, refused) = alternate(&mut a, "vm-1", ua, 50).await;
    assert!(refused > 0, "n1 is over its budget");
    let (ok, refused) = alternate(&mut b, "vm-2", ub, BURST as usize).await;
    assert_eq!((ok, refused), (BURST as usize, 0));
    e.store.shutdown().await.unwrap();
}

/// A volume of the project on node `n1`'s pool `p1`, attached to the instance `user`: its uid.
/// Its key is the project's first: `Volume.Key` makes two records for it.
async fn keyed_volume(e: &Env, user: Uuid) -> Uuid {
    let put = |key, v: serde_json::Value| {
        let store = e.store.clone();
        async move {
            store
                .put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
                .await
                .unwrap();
        }
    };
    let (pool, volume) = (Uuid::now_v7(), Uuid::now_v7());
    put(
        keys::storage_pool(&n("p1")).unwrap(),
        json!({
            "metadata": {"name": "p1", "scope": {"kind": "platform"}, "uid": pool,
                         "generation": 1},
            "spec": {"node": "n1", "driver": "lvm", "source": "vg"},
            "status": {"node_uid": common::node_uid("n1")},
        }),
    )
    .await;
    put(
        keys::volume(&scope(), &n("v1")).unwrap(),
        json!({
            "metadata": {"name": "v1", "scope": scope(), "uid": volume, "generation": 1},
            "spec": {"volume_type": "t", "size_gib": 1},
            "status": {"phase": "ready", "pool": {"name": "p1", "uid": pool},
                       "attached_to": user, "epoch": 1,
                       "grants": common::grants("n1", Some(user))},
        }),
    )
    .await;
    volume
}

/// `GetVolumeKey` for volume `v1` of uid `volume`: its key.
async fn volume_key(c: &mut ControlClient<Channel>, volume: Uuid) -> Vec<u8> {
    c.get_volume_key(torngat_proto::v1::VolumeKeyRequest {
        org: "acme".into(),
        project: "web".into(),
        name: "v1".into(),
        uid: volume.to_string(),
        epoch: 1,
    })
    .await
    .unwrap()
    .into_inner()
    .key
}

/// #144 S2-3b (owner's decision Q367 a): a key request's writes are counted as exempt after the
/// call (#158), so a node over its budget still gets a volume's key (its two writes made by
/// `Volume.Key`, then counted), and its next charged report is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_enforcing_budget_gives_a_key_over_an_empty_bucket() {
    let e = enforcing().await;
    let mut c = client(&e, "n1").await;
    let uid = instance(&e, "vm-1", "n1").await;
    let (_, refused) = alternate(&mut c, "vm-1", uid, 50).await;
    assert!(refused > 0, "n1 is over its budget");
    let volume = keyed_volume(&e, uid).await;
    assert_eq!(volume_key(&mut c, volume).await.len(), 32);
    let err = c
        .report_instance(report("vm-1", uid, "c"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    e.store.shutdown().await.unwrap();
}

/// #144 S2-3b: `GetVolumeKey` charges the node's bucket as many tokens as `Volume.Key` says it
/// proposed, no fewer and no more. With 3 tokens left, a project's first key (2 writes) leaves
/// one: the next changed report is served and the one after it refused. A handler that charged
/// none would serve both; one that charged 3 or more would refuse the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_request_takes_from_the_bucket_the_writes_the_operation_counts() {
    let e = enforcing().await;
    let mut c = client(&e, "n1").await;
    let uid = instance(&e, "vm-1", "n1").await;
    let (ok, refused) = alternate(&mut c, "vm-1", uid, BURST as usize - 3).await;
    assert_eq!((ok, refused), (BURST as usize - 3, 0), "3 tokens left");
    let volume = keyed_volume(&e, uid).await;
    assert_eq!(volume_key(&mut c, volume).await.len(), 32);
    c.report_instance(report("vm-1", uid, "c"))
        .await
        .expect("the one token left");
    let err = c
        .report_instance(report("vm-1", uid, "d"))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
    e.store.shutdown().await.unwrap();
}

/// A node whose bucket is empty still makes its first registration: it is what makes it `active`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_registration_is_never_refused() {
    let e = enforcing().await;
    let mut c = client(&e, "n1").await;
    let uid = instance(&e, "vm-1", "n1").await;
    let (_, refused) = alternate(&mut c, "vm-1", uid, 50).await;
    assert!(refused > 0, "the bucket is empty");
    // The node is made again as a node that has not registered yet.
    set_phase(&e, "n1", "joining").await;
    let status = NodeStatus {
        agent_version: Some("2026.1.0".into()),
        ..Default::default()
    };
    c.register(RegisterRequest {
        api_version: torngat_proto::API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
    let stored: torngat_api::node::Node = serde_json::from_slice(
        &e.store
            .get(&keys::node(&n("n1")).unwrap())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    assert_eq!(stored.status.phase, torngat_api::node::NodePhase::Active);
    e.store.shutdown().await.unwrap();
}

/// A `Register` of the report `status` (a JSON object), as the agent sends it.
async fn register(
    c: &mut ControlClient<Channel>,
    status: serde_json::Value,
) -> Result<(), tonic::Status> {
    c.register(RegisterRequest {
        api_version: torngat_proto::API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
    })
    .await
    .map(|_| ())
}

/// Registers `status(i)` for `i` in `0..calls`: how many were refused.
async fn registrations(
    c: &mut ControlClient<Channel>,
    calls: usize,
    status: impl Fn(usize) -> serde_json::Value,
) -> usize {
    let mut refused = 0;
    for i in 0..calls {
        match register(c, status(i)).await {
            Ok(()) => {}
            Err(s) if s.code() == tonic::Code::ResourceExhausted => refused += 1,
            Err(s) => panic!("{s:?}"),
        }
    }
    refused
}

/// A node that changes its compute report, or its membership report, at every registration is
/// charged like any other write, and refused once it is over its budget: only a removal in
/// progress that the leader holds makes such a write exempt (#158, owner's decision Q319 a).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_repeating_a_compute_or_membership_change_is_charged_and_refused() {
    let e = enforcing().await;
    let mut a = client(&e, "n1").await;
    let mut b = client(&e, "n2").await;
    let (_, before) = e.store.op_counts();
    let compute = registrations(
        &mut a,
        200,
        |i| json!({"compute": {"state": "active", "instances": i % 2}}),
    )
    .await;
    let membership = registrations(&mut b, 200, |i| {
        if i % 2 == 0 {
            json!({"membership": {}})
        } else {
            json!({})
        }
    })
    .await;
    let (_, after) = e.store.op_counts();
    // Past the burst, every second report differs from the stored one and is refused (the others
    // repeat what is stored and write nothing): the burst is spent by reports 0 to 9, then the
    // even reports 10 to 198 differ from the stored one, 95 of them.
    assert_eq!(compute, 95);
    assert_eq!(membership, 95);
    assert!(
        after - before <= 2 * u64::from(BURST),
        "{} writes",
        after - before
    );
    e.store.shutdown().await.unwrap();
}

/// A node whose bucket is empty still takes the step that ends the wait for a removed member of
/// it: the leader holds that removal, and the report is the one its removal pass would act on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_steps_of_a_removal_in_progress_are_never_refused() {
    use torngat_api::node::{MemberKind, MemberState};
    let e = enforcing().await;
    let mut c = client(&e, "n1").await;
    // n1's member is removed, and the leader waits for the node's report.
    let now = time::OffsetDateTime::now_utc();
    let member = |node: &str| torngat_members::NewMember {
        node: n(node),
        kind: MemberKind::NonVoting,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    };
    torngat_members::init_first(&e.store, member("c0"), now)
        .await
        .unwrap();
    let id = torngat_members::create(&e.store, &member("n1"), now)
        .await
        .unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&e.store, id, &[from], to, now)
            .await
            .unwrap();
    }
    // The node uses up its budget with changes of its own choosing.
    let refused = registrations(
        &mut c,
        100,
        |i| json!({"compute": {"state": "active", "instances": i % 2}}),
    )
    .await;
    assert!(refused > 0, "the bucket is empty");
    // The report that ends the wait (nothing held, nothing clearing: the member never joined) is
    // the step: not refused.
    register(&mut c, json!({"membership": {}})).await.unwrap();
    // It is not repeatable for free: once stored, a report that only changes its compute part is
    // charged again, and each of the ten differs from what is stored.
    let again = registrations(
        &mut c,
        10,
        |i| json!({"membership": {}, "compute": {"state": "active", "instances": i % 2}}),
    )
    .await;
    assert_eq!(again, 10);
    e.store.shutdown().await.unwrap();
}

/// A member record of `node`, moved through `states` (from adding); its id.
async fn member_record(e: &Env, node: &str, states: &[torngat_api::node::MemberState]) -> u64 {
    use torngat_api::node::{MemberKind, MemberState};
    let now = time::OffsetDateTime::now_utc();
    let member = |node: &str| torngat_members::NewMember {
        node: n(node),
        kind: MemberKind::NonVoting,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    };
    // Refused when the first controller's record is there already.
    let _ = torngat_members::init_first(&e.store, member("c0"), now).await;
    let id = torngat_members::create(&e.store, &member(node), now)
        .await
        .unwrap();
    let mut from = MemberState::Adding;
    for to in states {
        torngat_members::set_state(&e.store, id, &[from], *to, now)
            .await
            .unwrap();
        from = *to;
    }
    id
}

/// n1 has an empty bucket, registers the report that would end the wait of a removal (nothing
/// held, nothing clearing), and is refused: no removal the leader holds makes it a step.
async fn the_step_report_is_refused(e: &Env) {
    let mut c = client(e, "n1").await;
    let refused = registrations(
        &mut c,
        100,
        |i| json!({"compute": {"state": "active", "instances": i % 2}}),
    )
    .await;
    assert!(refused > 0, "the bucket is empty");
    let err = register(&mut c, json!({"membership": {}}))
        .await
        .unwrap_err();
    assert_eq!(err.code(), tonic::Code::ResourceExhausted);
}

/// What is not the step of a removal of the node's own controller role, held by the leader, is
/// charged: another node's removal, a removal already ended by a cleared mark, a member that is
/// not removed, and a pin that cannot be read (nothing is decided from it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_that_is_not_the_step_of_the_nodes_own_removal_is_refused() {
    use torngat_api::node::MemberState::{Removed, Removing};
    // Another node's removal.
    let e = enforcing().await;
    member_record(&e, "n2", &[Removing, Removed]).await;
    the_step_report_is_refused(&e).await;
    e.store.shutdown().await.unwrap();

    // The node's own, ended: it has a cleared mark.
    let e = enforcing().await;
    let id = member_record(&e, "n1", &[Removing, Removed]).await;
    let mark = torngat_members::cleared::Mark::new(
        torngat_members::cleared::How::Forced,
        time::OffsetDateTime::now_utc(),
    );
    torngat_members::cleared::mark(&e.store, id, &mark)
        .await
        .unwrap();
    the_step_report_is_refused(&e).await;
    e.store.shutdown().await.unwrap();

    // The node's own, not removed: refused by the state check of `clears` itself (members
    // `removal.rs`), not by the controller's `!record.is_current()` guard, which this case does
    // not pin.
    let e = enforcing().await;
    member_record(&e, "n1", &[]).await;
    the_step_report_is_refused(&e).await;
    e.store.shutdown().await.unwrap();

    // The node's own, removed, with a pin that cannot be read.
    let e = enforcing().await;
    let id = member_record(&e, "n1", &[Removing, Removed]).await;
    e.store
        .put(
            torngat_members::pin_key(id).unwrap(),
            b"not a pin".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    the_step_report_is_refused(&e).await;
    e.store.shutdown().await.unwrap();
}

/// Stores the node write budget's setting as `value` (raw bytes: a value that does not decode is
/// stored as is).
async fn set_node_writes(e: &Env, value: &str) {
    e.store
        .put(
            keys::node_writes().unwrap(),
            value.as_bytes().to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// Sends batches of 40 changed reports until one is served whole (`count`) or one is refused in
/// part (`!count`), at most for `within`.
async fn until_mode(c: &mut ControlClient<Channel>, uid: Uuid, count: bool, within: Duration) {
    let deadline = std::time::Instant::now() + within;
    loop {
        let (_, refused) = alternate(c, "vm-1", uid, 40).await;
        if (refused == 0) == count {
            return;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "not {} within {within:?}",
            if count { "count" } else { "enforce" }
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// #158: the product's budget (no test override). With no setting stored it enforces the
/// defaults: a node that changes its reports in a loop makes 200 writes and what refills at 5 a
/// second, no more. The setting `count`, stored, is followed once the node index applies it (its
/// watch): the same node is served whole. A value that does not decode is the defaults again
/// (owner's decision of 2026-12-19): refused again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_setting_changes_the_budget_once_the_index_applies_it() {
    let e = env_with(Vec::new(), false, false).await;
    let mut c = client(&e, "n1").await;
    let uid = instance(&e, "vm-1", "n1").await;
    let (_, before) = e.store.op_counts();
    let started = std::time::Instant::now();
    let (ok, refused) = alternate(&mut c, "vm-1", uid, 600).await;
    let (_, after) = e.store.op_counts();
    let refilled = 5 * started.elapsed().as_secs() + 5;
    assert!(refused > 0, "the default enforces: {ok} served");
    let writes = after - before;
    assert!(
        (200..=200 + refilled).contains(&writes),
        "{writes} writes: the default burst and the refill, no more"
    );
    let within = Duration::from_secs(5);
    set_node_writes(&e, r#"{"version":1,"mode":"count"}"#).await;
    until_mode(&mut c, uid, true, within).await;
    let (ok, refused) = alternate(&mut c, "vm-1", uid, 300).await;
    assert_eq!((ok, refused), (300, 0), "count serves");
    set_node_writes(&e, r#"{"version":1,"mode":"off"}"#).await;
    until_mode(&mut c, uid, false, within).await;
    e.store.shutdown().await.unwrap();
}

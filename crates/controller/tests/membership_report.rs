//! What a node reports of its membership of the store (`status.membership`, RR-2, #240) over
//! `Register`: the agent sends it in its first registration and again at once when the daemon
//! changes it, not at the next look of its status (60 s); the controller stores it with the node,
//! validated with the rest of the status, and the leader's removal pass reads it from there only
//! (RR-3). The member fault (`status.member_fault`, #141) too: sent at once when it changes. A
//! test program of its own: the reports are globals of the agent's process, which another test's
//! sessions would send (each test here reads only the field it sets).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{Env, env, n, node_cfg};
use torngat_agent::{AgentConfig, Kept};
use torngat_api::node::{ClearedMembership, HeldMembership, MembershipReport, Node};

/// The membership node `node` has stored.
async fn stored(e: &Env, node: &str) -> Option<MembershipReport> {
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n(node)).unwrap())
        .await
        .unwrap()?;
    serde_json::from_slice::<Node>(&v.value)
        .unwrap()
        .status
        .membership
}

/// A host image tree as the agent reads it (no disk, no image programs: nothing the session
/// waits on outside the test).
fn host_tree() -> tempfile::TempDir {
    let t = tempfile::tempdir().unwrap();
    let put = |path: &str, text: &str| {
        let p = t.path().join(path);
        std::fs::create_dir_all(p.parent().unwrap()).unwrap();
        std::fs::write(p, text).unwrap();
    };
    put(
        "usr/lib/os-release",
        "VARIANT_ID=torngat-host\nIMAGE_VERSION=2026.1.0\n",
    );
    put(
        "usr/lib/extension-release.d/extension-release.torngat-platform",
        "SYSEXT_VERSION_ID=2026.1.1\n",
    );
    t
}

/// One agent session with `kept`, as `torngat_agent::run` runs them; ended by aborting it.
fn session(cfg: &AgentConfig, kept: &Kept) -> tokio::task::JoinHandle<()> {
    let (cfg, kept) = (cfg.clone(), kept.clone());
    tokio::spawn(async move {
        let connector = torngat_agent::Connector::new(&cfg).unwrap();
        let uid = torngat_agent::cluster_uid(&cfg.ca_pem).unwrap();
        let mut storage = torngat_agent::Storage::new(
            torngat_agent::storage::NoDriver,
            torngat_agent::storage::FakeCrypt::default(),
            uid,
        );
        let mut importer =
            torngat_agent::import::Importer::new(torngat_agent::import::QemuImg::default());
        let mut network = torngat_agent::net::Off;
        let runtime = torngat_agent::FakeRuntime::default();
        let _ = torngat_agent::session(
            &connector,
            &cfg,
            &runtime,
            &mut storage,
            &mut importer,
            &mut network,
            &kept,
        )
        .await;
    })
}

/// Waits up to `within` for node `n1`'s stored membership to be `want`.
async fn until_stored(e: &Env, want: &Option<MembershipReport>, within: std::time::Duration) {
    let deadline = tokio::time::Instant::now() + within;
    loop {
        let got = stored(e, "n1").await;
        if got == *want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "stored {got:?}, not {want:?}"
        );
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
}

/// The tests here that run an agent session hold this, one at a time: the status loop is woken by
/// one process-wide notice (`inventory::changed`), which wakes one session only.
static SESSIONS: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// RR-2 (#240, spec section 6 step 3, M4): the membership the daemon sets is in the session's
/// registration, and a change is sent at once (well within the status loop's 60 s), stored with
/// the node as reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_membership_is_sent_at_once_when_it_changes() {
    let _one = SESSIONS.lock().await;
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let uid = "00112233445566778899aabbccddeeff";
    let held = Some(MembershipReport {
        held: Some(HeldMembership {
            cluster_uid: uid.into(),
            id: 7,
            kind: "non_voting".into(),
        }),
        ..Default::default()
    });
    torngat_agent::inventory::set_membership(held.clone());
    let tree = host_tree();
    let kept = Kept::with_host_root(tree.path().to_path_buf());
    let task = session(&cfg, &kept);
    until_stored(&e, &held, std::time::Duration::from_secs(30)).await;
    // The first look done: the next is a minute away.
    while kept.looks() == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let cleared = Some(MembershipReport {
        cleared: Some(ClearedMembership {
            cluster_uid: uid.into(),
            id: 7,
        }),
        ..Default::default()
    });
    assert!(torngat_agent::inventory::set_membership(cleared.clone()));
    until_stored(&e, &cleared, std::time::Duration::from_secs(10)).await;
    task.abort();
    let _ = task.await;
    e.store.shutdown().await.unwrap();
}

/// #141 PR 2: the member fault the daemon relays is in the session's registration, and a change
/// is sent at once (well within the status loop's 60 s), stored with the node as reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_member_fault_is_sent_at_once_when_it_changes() {
    let _one = SESSIONS.lock().await;
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let fault = || async {
        let v = e
            .store
            .get(&torngat_controller::keys::node(&n("n1")).unwrap())
            .await
            .unwrap()?;
        serde_json::from_slice::<Node>(&v.value)
            .unwrap()
            .status
            .member_fault
    };
    let until = |want: Option<&'static str>, within: std::time::Duration| {
        let fault = &fault;
        async move {
            let deadline = tokio::time::Instant::now() + within;
            loop {
                let got = fault().await;
                if got.as_deref() == want {
                    return;
                }
                assert!(
                    tokio::time::Instant::now() < deadline,
                    "stored {got:?}, not {want:?}"
                );
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
        }
    };
    torngat_agent::inventory::set_member_fault(Some("cannot_catch_up".into()));
    let tree = host_tree();
    let kept = Kept::with_host_root(tree.path().to_path_buf());
    let task = session(&cfg, &kept);
    until(Some("cannot_catch_up"), std::time::Duration::from_secs(30)).await;
    // The first look done: the next is a minute away.
    while kept.looks() == 0 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    torngat_agent::inventory::set_member_fault(None);
    until(None, std::time::Duration::from_secs(10)).await;
    task.abort();
    let _ = task.await;
    e.store.shutdown().await.unwrap();
}

/// RR-2 fix round 2 (#240, owner's decisions Q63 a and Q66 a): a report with a part this release
/// does not know (a later release's agent) is stored, and the record that it had one is kept in
/// the store: read back, the report is not one that holds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_report_with_an_unknown_part_is_stored_as_such() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let mut c = torngat_agent::connect(&cfg).await.unwrap();
    c.register(torngat_proto::v1::RegisterRequest {
        api_version: torngat_proto::API_VERSION.into(),
        node_status_json: br#"{"membership":{"retired":{}}}"#.to_vec(),
        ..Default::default()
    })
    .await
    .unwrap();
    let got = stored(&e, "n1").await.expect("a membership stored");
    assert!(got.has_unknown_parts(), "{got:?}");
    assert_eq!((got.held, got.cleared, got.clearing), (None, None, None));
    e.store.shutdown().await.unwrap();
}

/// Registers `status` (a node status as JSON) for the node of `cfg`, as its agent does.
async fn register(cfg: &AgentConfig, status: serde_json::Value) {
    let mut c = torngat_agent::connect(cfg).await.unwrap();
    c.register(torngat_proto::v1::RegisterRequest {
        api_version: torngat_proto::API_VERSION.into(),
        node_status_json: serde_json::to_vec(&status).unwrap(),
        ..Default::default()
    })
    .await
    .unwrap();
}

/// `status.membership_time` (#240, owner's decision Q116 b) is server-set: `Register` stamps the
/// time a report arrives, whatever the agent sends in its place; a registration without a report
/// leaves no time. The same report again keeps its time and writes nothing, until an
/// administrator ends a wait of the node (a mark `forced` or `forgotten` at or after that time):
/// then it is stamped again (one write), and kept again after that. A stored time ahead of the
/// registration's arrival is stamped again too (owner's decision Q127 b). Without the
/// controller's passes: n1's member is removed here by hand, with a report holding nothing and no
/// pinned key, so the leader's removal pass would end its wait itself (`never_joined`) if it ran
/// before the administrator's end below (#139).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_stamps_when_it_stores_the_report() {
    use torngat_api::node::MemberState::{Adding, Removed, Removing};
    let e = common::env_with(Vec::new(), false, false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    let key = torngat_controller::keys::node(&n("n1")).unwrap();
    let revision = async || e.store.get(&key).await.unwrap().unwrap().revision;
    let time_of = async || {
        let v = e.store.get(&key).await.unwrap().unwrap();
        serde_json::from_slice::<Node>(&v.value)
            .unwrap()
            .status
            .membership_time
    };
    // Whether registering `status` wrote n1's node record (its revision moved).
    let writes = async |status: &serde_json::Value| {
        let before = revision().await;
        register(&cfg, status.clone()).await;
        u64::from(revision().await != before)
    };
    register(&cfg, serde_json::json!({"agent_version": "x"})).await;
    assert_eq!(time_of().await, None, "no report, no time");
    let sent = serde_json::json!({
        "membership": {},
        "membership_time": "2099-01-01T00:00:00Z"
    });
    assert_eq!(writes(&sent).await, 1, "a new report");
    let first = time_of().await.expect("a time");
    let agent_s = time::OffsetDateTime::parse(
        "2099-01-01T00:00:00Z",
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap();
    assert_ne!(first, agent_s, "the controller's time, not the agent's");
    // The same report again: nothing written, its time kept.
    assert_eq!(writes(&sent).await, 0, "unchanged, no mark");
    assert_eq!(time_of().await, Some(first));
    // An administrator forces a removed membership of n1: the same report is stamped again.
    let now = time::OffsetDateTime::now_utc();
    let member = |node: &str| torngat_members::NewMember {
        node: n(node),
        kind: torngat_api::node::MemberKind::NonVoting,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    };
    torngat_members::init_first(&e.store, member("c0"), now)
        .await
        .unwrap();
    let id = torngat_members::create(&e.store, &member("n1"), now)
        .await
        .unwrap();
    for (from, to) in [(Adding, Removing), (Removing, Removed)] {
        torngat_members::set_state(&e.store, id, &[from], to, now)
            .await
            .unwrap();
    }
    // Forced at the stored report's own time: the mark is dated just after it.
    let (_, mark) = torngat_members::cleared::end_wait(
        &e.store,
        &n("n1"),
        id,
        torngat_members::cleared::How::Forced,
        Some(torngat_api::node::MemberKind::NonVoting),
        None,
        first,
    )
    .await
    .unwrap();
    assert!(mark.time > first);
    assert_eq!(writes(&sent).await, 1, "a mark since the stored time");
    let second = time_of().await.expect("a time");
    assert!(second > mark.time, "stamped again: {second}");
    assert_eq!(writes(&sent).await, 0, "the mark is older now");
    assert_eq!(time_of().await, Some(second));
    // A time a leader's clock put ahead (owner's decision Q127 b) is replaced by the next
    // registration, whatever the marks.
    let ahead = second + time::Duration::hours(1);
    let cur = e.store.get(&key).await.unwrap().unwrap();
    let mut node: Node = serde_json::from_slice(&cur.value).unwrap();
    node.status.membership_time = Some(ahead);
    e.store
        .put(
            key.clone(),
            serde_json::to_vec(&node).unwrap(),
            torngat_store::Precondition::Revision(cur.revision),
        )
        .await
        .unwrap();
    assert_eq!(writes(&sent).await, 1, "a time ahead");
    let third = time_of().await.expect("a time");
    assert!(third > second && third < ahead, "stamped again: {third}");
    register(&cfg, serde_json::json!({"agent_version": "x"})).await;
    assert_eq!(time_of().await, None, "the report gone, its time too");
    e.store.shutdown().await.unwrap();
}

/// `torngat_members::cleared::report_time` (which cannot name `torngat_controller::keys::node`:
/// the controller depends on it) reads the node record where `Register` stores it: a change of
/// either key layout fails here.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn report_time_reads_the_node_record_register_writes() {
    let e = env(Vec::new(), false).await;
    let cfg = node_cfg(&e, "n1", "active").await;
    register(&cfg, serde_json::json!({"membership": {}})).await;
    let v = e
        .store
        .get(&torngat_controller::keys::node(&n("n1")).unwrap())
        .await
        .unwrap()
        .unwrap();
    let stored = serde_json::from_slice::<Node>(&v.value)
        .unwrap()
        .status
        .membership_time;
    assert!(stored.is_some());
    assert_eq!(
        torngat_members::cleared::report_time(&e.store, &n("n1"))
            .await
            .unwrap(),
        stored
    );
    e.store.shutdown().await.unwrap();
}

/// RR-3 (#240, spec row 3): a node's report is read only from its own node record, where
/// `Register` stored it, and ends only its own removals' wait. Node n1 reports a membership
/// cleared at n2's removed member's id, in this cluster: the leader's pass writes nothing for n2's
/// record. n2's own report of it, once registered, ends it (`reported`); the mark names no
/// administrator; a later report of a part this release does not know is not read as cleared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn register_cannot_clear_another_node_s_record() {
    use torngat_api::node::MemberState::{Adding, Removed, Removing};
    use torngat_members::cleared::How;
    let e = common::env_with(Vec::new(), false, false).await;
    let uid = torngat_store::ClusterUid::from_bytes([0x42; 16]);
    let now = time::OffsetDateTime::now_utc();
    let member = |node: &str| torngat_members::NewMember {
        node: n(node),
        kind: torngat_api::node::MemberKind::NonVoting,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    };
    torngat_members::init_first(&e.store, member("c0"), now)
        .await
        .unwrap();
    let cfg1 = node_cfg(&e, "n1", "active").await;
    let cfg2 = node_cfg(&e, "n2", "active").await;
    let removed = |node: &'static str| {
        let (store, new) = (e.store.clone(), member(node));
        async move {
            let id = torngat_members::create(&store, &new, now).await.unwrap();
            // It got a peer certificate once: only a report of it cleared ends its wait.
            torngat_members::pin(&store, id, &"ab".repeat(32))
                .await
                .unwrap();
            for (from, to) in [(Adding, Removing), (Removing, Removed)] {
                torngat_members::set_state(&store, id, &[from], to, now)
                    .await
                    .unwrap();
            }
            id
        }
    };
    let gone = removed("n2").await;
    let cleared = |id: u64| serde_json::json!({"membership": {"cleared": {"cluster_uid": uid.to_string(), "id": id}}});
    register(&cfg1, cleared(gone)).await;
    register(&cfg2, serde_json::json!({"membership": {}})).await;
    let pass = || torngat_controller::removals::members_once(&e.store, Some(&uid), now);
    assert_eq!(pass().await.unwrap(), Vec::new());
    let m = torngat_members::read(&e.store).await.unwrap();
    assert_eq!(m.cleared(gone).unwrap(), None);
    // n2's own report.
    register(&cfg2, cleared(gone)).await;
    assert_eq!(pass().await.unwrap(), vec![(gone, How::Reported)]);
    let m = torngat_members::read(&e.store).await.unwrap();
    let mark = m.cleared(gone).unwrap().unwrap();
    assert_eq!((mark.how, mark.by.clone()), (How::Reported, None));
    // Again: nothing more is written.
    assert_eq!(pass().await.unwrap(), Vec::new());
    // A later removal of n2, reported cleared beside a part this release does not know (a later
    // release's report, as stored): not cleared (owner's decision Q66 a).
    let again = removed("n2").await;
    let mut flagged = cleared(again);
    flagged["membership"]["retired"] = serde_json::json!({});
    register(&cfg2, flagged).await;
    assert_eq!(pass().await.unwrap(), Vec::new());
    register(&cfg2, cleared(again)).await;
    assert_eq!(pass().await.unwrap(), vec![(again, How::Reported)]);
    e.store.shutdown().await.unwrap();
}

/// The controller's scheduler runs the removal pass in its rounds (role removal, M1): a removed
/// record that never got a peer key is marked `never_joined` by itself once its node registers a
/// report that holds nothing (this controller is given no cluster uid, so only that rule applies).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_scheduler_s_rounds_run_the_removal_pass() {
    use torngat_api::node::MemberState::{Adding, Removed, Removing};
    let e = env(Vec::new(), false).await;
    let now = time::OffsetDateTime::now_utc();
    let member = |node: &str| torngat_members::NewMember {
        node: n(node),
        kind: torngat_api::node::MemberKind::NonVoting,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    };
    torngat_members::init_first(&e.store, member("c0"), now)
        .await
        .unwrap();
    let cfg = node_cfg(&e, "n1", "active").await;
    let id = torngat_members::create(&e.store, &member("n1"), now)
        .await
        .unwrap();
    for (from, to) in [(Adding, Removing), (Removing, Removed)] {
        torngat_members::set_state(&e.store, id, &[from], to, now)
            .await
            .unwrap();
    }
    register(&cfg, serde_json::json!({"membership": {}})).await;
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let m = torngat_members::read(&e.store).await.unwrap();
        if let Some(mark) = m.cleared(id).unwrap() {
            assert_eq!(
                (mark.how, mark.by.clone()),
                (torngat_members::cleared::How::NeverJoined, None)
            );
            break;
        }
        assert!(tokio::time::Instant::now() < deadline, "no mark written");
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    e.store.shutdown().await.unwrap();
}

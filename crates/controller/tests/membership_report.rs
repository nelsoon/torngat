//! What a node reports of its membership of the store (`status.membership`, RR-2, #240) over
//! `Register`: the agent sends it in its first registration and again at once when the daemon
//! changes it, not at the next look of its status (60 s); the controller stores it with the node,
//! validated with the rest of the status, and decides nothing from it yet. A test program of its
//! own: the report is a global of the agent's process, which another test's sessions would send.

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

/// RR-2 (#240, spec section 6 step 3, M4): the membership the daemon sets is in the session's
/// registration, and a change is sent at once (well within the status loop's 60 s), stored with
/// the node as reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_membership_is_sent_at_once_when_it_changes() {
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

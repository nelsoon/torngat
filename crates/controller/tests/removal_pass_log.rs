//! The leader's removal pass and a cleared mark it cannot read (role removal, RR-3): the removal
//! stays undecided, nothing is written, and it is logged once while it stays so, not at every
//! round. A test program of its own: what the pass logged last is a global of the process, and so
//! is the log subscriber, which other tests' passes would change.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tempfile::TempDir;
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::node::{MemberKind, MemberState};
use torngat_members::NewMember;
use torngat_store::testnet::TestNet;
use torngat_store::{Node, Precondition, Store, default_config};

struct Writer(Arc<Mutex<Vec<u8>>>);

impl std::io::Write for Writer {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_mark_leaves_its_removal_undecided_and_is_logged_once() {
    let logs = Arc::new(Mutex::new(Vec::new()));
    let writer = logs.clone();
    tracing::subscriber::set_global_default(
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::new(
                "torngat_controller=warn",
            ))
            .with_ansi(false)
            .with_writer(move || Writer(writer.clone()))
            .finish(),
    )
    .unwrap();
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let s = Store::open(dir.path(), 1, default_config(), net.factory(1))
        .await
        .unwrap();
    net.register(1, s.raft().clone());
    s.initialize(BTreeMap::from([(1, Node::default())]))
        .await
        .unwrap();
    s.raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    let now = OffsetDateTime::now_utc();
    let member = |node: &str| NewMember {
        node: Name::new(node).unwrap(),
        kind: MemberKind::NonVoting,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
    };
    torngat_members::init_first(&s, member("c0"), now)
        .await
        .unwrap();
    let id = torngat_members::create(&s, &member("n2"), now)
        .await
        .unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&s, id, &[from], to, now)
            .await
            .unwrap();
    }
    // Its mark, in no form this release reads.
    s.put(
        torngat_members::cleared::mark_key(id).unwrap(),
        b"{".to_vec(),
        Precondition::None,
    )
    .await
    .unwrap();
    let (_, writes) = s.op_counts();
    for _ in 0..3 {
        let written = torngat_controller::removals::members_once(&s, None, now)
            .await
            .unwrap();
        assert_eq!(written, Vec::new());
    }
    assert_eq!(s.op_counts().1, writes, "nothing written");
    let m = torngat_members::read(&s).await.unwrap();
    assert!(m.cleared(id).is_err(), "the mark is left as it is");
    let logged = String::from_utf8_lossy(&logs.lock().unwrap()).into_owned();
    let lines: Vec<_> = logged
        .lines()
        .filter(|l| l.contains("the removal of a member role cannot be decided"))
        .collect();
    assert_eq!(lines.len(), 1, "{logged}");
    assert!(lines[0].contains(&format!("member={id}")), "{logged}");
    s.shutdown().await.unwrap();
}

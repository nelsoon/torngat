//! Measures how long the ledger of the quotas (#145) takes to count one large organization for the first
//! time, and to answer after: a store of one replica on this machine's disk, with as many objects as are
//! named (100,000 if none is).
//!
//! Needs a release build, about 1 GB free where temporary files go (`TMPDIR`: on a disk, not in
//! memory), and some minutes; so it is run by hand and by no CI job:
//!
//! `TMPDIR=/var/tmp cargo run --release -p torngat-seam --features test-util --example quota_build -- 100000`

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use serde_json::json;
use torngat_api::{Name, Scope};
use torngat_seam::{QuotaAsk, Seam};
use torngat_store::testnet::TestNet;
use torngat_store::{Key, Precondition, Store, default_config};
use uuid::Uuid;

type Failed = Box<dyn std::error::Error + Send + Sync>;

/// How many are written at once.
const AT_ONCE: usize = 256;

/// Object `i` of the organization: of ten, five instances, three of their boot volumes, an image and a
/// network, in a hundred projects.
fn object(i: usize) -> Result<(Key, Vec<u8>), Failed> {
    let project = format!("p{}", i % 100);
    let name = format!("o{i}");
    let disk = json!({"volume_type": "fast", "size_gib": 20});
    let (keyspace, kind, spec, status) = match i / 100 % 10 {
        0..=4 => {
            let user_data = "x".repeat(2000);
            let spec =
                json!({"vcpus": 2, "memory_mib": 2048, "boot_disk": disk, "user_data": user_data});
            let status = json!({"node": "n1", "phase": "running"});
            ("compute", "instances", spec, status)
        }
        5..=7 => {
            let owner = json!({"instance": Uuid::now_v7(), "delete_with_it": true});
            ("storage", "volumes", disk, json!({"owner": owner}))
        }
        8 => {
            let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
            let spec = json!({"source": source, "volume_type": "fast"});
            ("images", "images", spec, json!({}))
        }
        _ => {
            let spec = json!({"private": {"cidr": "10.0.0.0/24"}});
            ("network", "networks", spec, json!({}))
        }
    };
    let metadata = json!({"name": name, "scope": Scope::Platform, "uid": Uuid::now_v7()});
    let record = json!({"metadata": metadata, "spec": spec, "status": status});
    let segments = ["orgs", "acme", "projects", &project, kind, &name];
    Ok((Key::new(keyspace, segments)?, serde_json::to_vec(&record)?))
}

#[tokio::main]
async fn main() -> Result<(), Failed> {
    let count: usize = match std::env::args().nth(1) {
        Some(count) => count.parse()?,
        None => 100_000,
    };
    let dir = tempfile::tempdir()?;
    let net = TestNet::default();
    let store = Store::open(dir.path(), 1, default_config(), net.factory(1)).await?;
    net.register(1, store.raft().clone());
    let alone = BTreeMap::from([(1, torngat_store::Node::default())]);
    store.initialize(alone).await?;
    while store.confirm_leader().await.is_err() {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    let began = Instant::now();
    let mut writers = tokio::task::JoinSet::new();
    for first in 0..AT_ONCE.min(count) {
        let store = store.clone();
        writers.spawn(async move {
            for i in (first..count).step_by(AT_ONCE) {
                let (key, value) = object(i)?;
                store.put(key, value, Precondition::None).await?;
            }
            Ok::<_, Failed>(())
        });
    }
    while let Some(written) = writers.join_next().await {
        written??;
    }
    println!("{count} objects written in {:?}", began.elapsed());

    let seam = Seam::serving(store.clone(), None).for_operators();
    let acme = Scope::Organization {
        org: Name::new("acme")?,
    };
    for (what, ask) in [
        ("counted for the first time", QuotaAsk::Wait),
        ("asked again", QuotaAsk::Wait),
        ("asked again", QuotaAsk::Wait),
        ("counted again", QuotaAsk::Recount),
    ] {
        let began = Instant::now();
        let used = loop {
            // One question waits for a time only; the count goes on without it.
            match seam.quota_use(&acme, ask).await {
                Ok(used) => break used,
                Err(e) if began.elapsed() > Duration::from_secs(300) => return Err(e.into()),
                Err(_) => {}
            }
        };
        println!("{what}: {:?}", began.elapsed());
        println!("  {used:?}");
    }
    store.shutdown().await?;
    Ok(())
}

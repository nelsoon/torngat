//! Write-budget measurement: how many writes/s a single fsyncing replica sustains under
//! concurrency, e.g. a boot storm creating many instances (64 tasks, 2048-byte values).
//!
//! It asserts nothing; it prints the writes/s figure. Run it in release mode:
//!
//! ```text
//! cargo run -p torngat-store --example write_budget --release
//! STORM_WRITES=2000 cargo run -p torngat-store --example write_budget --release
//! ```
//!
//! `STORM_WRITES` is the total number of writes (default 20000).

// A developer tool, not shipped code: it may unwrap like the tests do.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::time::Instant;

use tempfile::TempDir;
use torngat_store::testnet::TestNet;
use torngat_store::{Key, Precondition};

#[path = "../tests/common/mod.rs"]
mod common;

use common::{members, open, wait_leader};

#[tokio::main(flavor = "multi_thread", worker_threads = 8)]
async fn main() {
    let n: usize = std::env::var("STORM_WRITES")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(20_000);
    let net = TestNet::default();
    let dir = TempDir::new().unwrap();
    let s = open(&net, dir.path(), 1).await;
    s.initialize(members(&[1])).await.unwrap();
    wait_leader(&[&s], None).await;

    let value = vec![b'x'; 2048];
    let start = Instant::now();
    let mut tasks = tokio::task::JoinSet::new();
    let per = n / 64;
    for t in 0..64 {
        let s = s.clone();
        let value = value.clone();
        tasks.spawn(async move {
            for i in 0..per {
                let k = Key::new("compute", ["storm", &format!("vm-{t}-{i}")]).unwrap();
                s.put(k, value.clone(), Precondition::Absent).await.unwrap();
            }
        });
    }
    while let Some(r) = tasks.join_next().await {
        r.unwrap();
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "{} writes in {secs:.2}s = {:.0} writes/s",
        per * 64,
        (per * 64) as f64 / secs
    );
    s.shutdown().await.unwrap();
}

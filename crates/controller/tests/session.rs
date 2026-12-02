//! What `torngat_agent::session` reports when it ends: when its first assignment set arrived,
//! which decides whether the agent's next reconnect wait starts again from the first cap.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::Duration;

use common::{env, node_cfg_valid};
use time::OffsetDateTime;
use torngat_agent::{AgentConfig, Ended};
use torngat_pki::Validity;

/// A certificate valid from now for `secs` seconds, in whole seconds as X.509 holds them.
fn short(secs: i64) -> Validity {
    let now = OffsetDateTime::now_utc();
    let now = now - time::Duration::nanoseconds(now.nanosecond().into());
    Validity::starting(now, time::Duration::seconds(secs))
}

/// One session of the node `cfg`, to its end, at most `within`.
async fn one_session(cfg: &AgentConfig, within: Duration) -> Ended {
    let connector = torngat_agent::Connector::new(cfg).unwrap();
    let cluster = torngat_agent::cluster_uid(&cfg.ca_pem).unwrap();
    let mut storage = torngat_agent::Storage::new(
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
        cluster,
    );
    let mut importer =
        torngat_agent::import::Importer::new(torngat_agent::import::QemuImg::default());
    let disks = std::sync::Arc::default();
    tokio::time::timeout(
        within,
        torngat_agent::session(
            &connector,
            cfg,
            &torngat_agent::FakeRuntime::default(),
            &mut storage,
            &mut importer,
            &mut torngat_agent::net::Off,
            &disks,
        ),
    )
    .await
    .expect("the session must end")
}

/// Connected and given its set, then ended by the controller once its certificate expires (the
/// re-check every 5 seconds): it reports when the set arrived, within the session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_reports_when_its_first_set_arrived() {
    let e = env(Vec::new(), false).await;
    let v = short(15);
    let cfg = node_cfg_valid(&e, "n1", "active", v).await;
    let start = std::time::Instant::now();
    let ended = one_session(&cfg, Duration::from_secs(40)).await;
    let end = std::time::Instant::now();
    let first = ended.first_set.expect("a set arrived");
    assert!(start <= first && first <= end);
    // It lasted until the certificate expired, long after its set.
    assert!(end - first > Duration::from_secs(5), "{:?}", end - first);
    assert!(ended.result.is_err());
    e.store.shutdown().await.unwrap();
}

/// Refused before any set (an expired certificate): none reported.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_refused_before_a_set_reports_none() {
    let e = env(Vec::new(), false).await;
    let day = time::Duration::days(1);
    let now = OffsetDateTime::now_utc();
    let expired = Validity {
        not_before: now - day * 2,
        not_after: now - day,
    };
    let cfg = node_cfg_valid(&e, "n1", "active", expired).await;
    let ended = one_session(&cfg, Duration::from_secs(30)).await;
    assert!(ended.first_set.is_none());
    assert!(ended.result.is_err());
    e.store.shutdown().await.unwrap();
}

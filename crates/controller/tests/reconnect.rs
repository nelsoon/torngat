//! The reconnect waits of a running agent (`torngat_agent::run`), read from its log: a session
//! that got its set and lasted brings the next wait back under the first cap. Alone in its test
//! program, because it installs the process's subscriber.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{env, n, node_cfg_valid};
use time::OffsetDateTime;
use torngat_agent::backoff::Policy;
use torngat_pki::Validity;

/// The waits the agent logs before its connection attempts, in order.
#[derive(Clone, Default)]
struct Waits(Arc<Mutex<Vec<Duration>>>);

impl Waits {
    fn all(&self) -> Vec<Duration> {
        self.0.lock().unwrap().clone()
    }
}

/// The fields of one event that matter here.
#[derive(Default)]
struct Fields {
    message: String,
    wait: Option<String>,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            "wait" => self.wait = Some(format!("{value:?}")),
            _ => {}
        }
    }
}

/// A `Duration` as `Debug` prints it (`850.1µs`, `12.5ms`, `1.2s`, `40ns`).
fn parse_duration(s: &str) -> Duration {
    for (unit, secs) in [("ns", 1e-9), ("µs", 1e-6), ("ms", 1e-3), ("s", 1.0)] {
        if let Some(v) = s.strip_suffix(unit) {
            return Duration::from_secs_f64(v.parse::<f64>().unwrap() * secs);
        }
    }
    panic!("not a duration: {s}")
}

impl tracing::Subscriber for Waits {
    fn enabled(&self, _: &tracing::Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, _: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }
    fn record(&self, _: &tracing::span::Id, _: &tracing::span::Record<'_>) {}
    fn record_follows_from(&self, _: &tracing::span::Id, _: &tracing::span::Id) {}
    fn event(&self, e: &tracing::Event<'_>) {
        let mut f = Fields::default();
        e.record(&mut f);
        if f.message == "connecting to the controller after a wait"
            && let Some(w) = f.wait
        {
            self.0.lock().unwrap().push(parse_duration(&w));
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// A node whose certificate becomes valid only some seconds from now fails its first attempts,
/// so its cap grows; it then connects, gets its set and keeps the session past `healthy`, until
/// the certificate expires and the controller ends it. The wait after that session is drawn
/// under the first cap again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_that_got_its_set_and_lasted_resets_the_reconnect_cap() {
    let waits = Waits::default();
    tracing::subscriber::set_global_default(waits.clone()).unwrap();
    let e = env(Vec::new(), false).await;
    let now = OffsetDateTime::now_utc();
    let now = now - time::Duration::nanoseconds(now.nanosecond().into());
    let v = Validity {
        not_before: now + time::Duration::seconds(5),
        not_after: now + time::Duration::seconds(13),
    };
    let mut cfg = node_cfg_valid(&e, "n1", "active", v).await;
    let policy = Policy {
        first: Duration::from_millis(100),
        max: Duration::from_secs(30),
        healthy: Duration::from_secs(2),
    };
    cfg.reconnect = policy;
    tokio::spawn(torngat_agent::run(
        cfg,
        torngat_agent::FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    let n1 = n("n1");
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while e.links.stream_of(&n1).is_none() {
        assert!(tokio::time::Instant::now() < deadline, "never connected");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The attempts before the certificate was valid: their caps (0.1, 0.2, 0.4, 0.8 s...) add up
    // to less than the few seconds they had, so there were at least five, and without a reset the
    // next cap would be 3.2 s or more.
    let before = waits.all().len();
    assert!(before >= 5, "{:?}", waits.all());
    // Ended by the controller once the certificate expires (re-checked every 5 seconds).
    let deadline = tokio::time::Instant::now() + Duration::from_secs(40);
    while waits.all().len() == before {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the session never ended"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let after = waits.all()[before];
    assert!(after < policy.first, "{after:?} after a healthy session");
    e.store.shutdown().await.unwrap();
}

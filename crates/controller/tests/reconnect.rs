//! The reconnect caps of a running agent (`torngat_agent::run`), read from its log: a session that
//! got its set and lasted brings the next wait back under the first cap; a shorter one does not.
//! The caps are asserted, not the random waits drawn under them. Alone in its test program,
//! because it installs the process's subscriber.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::sync::{Arc, Mutex};
use std::time::Duration;

use common::{Env, env, n, node_cfg_valid};
use time::OffsetDateTime;
use torngat_agent::backoff::Policy;
use torngat_pki::Validity;

/// The caps (in milliseconds) the agent logs before its connection attempts, in order.
#[derive(Clone, Default)]
struct Waits(Arc<Mutex<Vec<u64>>>);

impl Waits {
    fn all(&self) -> Vec<u64> {
        self.0.lock().unwrap().clone()
    }
}

/// The fields of one event that matter here.
#[derive(Default)]
struct Fields {
    message: String,
    cap: Option<String>,
}

impl tracing::field::Visit for Fields {
    fn record_debug(&mut self, field: &tracing::field::Field, value: &dyn std::fmt::Debug) {
        match field.name() {
            "message" => self.message = format!("{value:?}"),
            "cap" => self.cap = Some(format!("{value:?}")),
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
            && let Some(c) = f.cap
        {
            let ms = (parse_duration(&c).as_secs_f64() * 1000.0).round();
            self.0.lock().unwrap().push(ms as u64);
        }
    }
    fn enter(&self, _: &tracing::span::Id) {}
    fn exit(&self, _: &tracing::span::Id) {}
}

/// The cap in milliseconds of attempt `i` (from 0) of a policy that never resets.
fn doubled(policy: Policy, i: usize) -> u64 {
    let ms = policy.first.as_millis() << i.min(20);
    ms.min(policy.max.as_millis()) as u64
}

/// Runs an agent for node `name` whose certificate is valid from 4 s on, so that its first
/// attempts fail and its cap grows. Once it is connected it stays `hold`, then its identity is
/// removed, which the controller notices at its next check (within 5 s) and ends the stream.
/// Returns how many attempts were logged up to the one that connected, and the cap logged for the
/// attempt after the session.
async fn one_session(
    e: &Env,
    waits: &Waits,
    name: &str,
    policy: Policy,
    hold: Duration,
) -> (usize, u64) {
    waits.0.lock().unwrap().clear();
    let now = OffsetDateTime::now_utc();
    let now = now - time::Duration::nanoseconds(now.nanosecond().into());
    let v = Validity {
        not_before: now + time::Duration::seconds(4),
        not_after: now + time::Duration::hours(1),
    };
    let mut cfg = node_cfg_valid(e, name, "active", v).await;
    cfg.reconnect = policy;
    let agent = tokio::spawn(torngat_agent::run(
        cfg,
        torngat_agent::FakeRuntime::default(),
        torngat_agent::storage::NoDriver,
        torngat_agent::storage::FakeCrypt::default(),
    ));
    let node = n(name);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    let uid = e.uid(name).await;
    while e.links.stream_of(uid).is_none() {
        assert!(tokio::time::Instant::now() < deadline, "never connected");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    // The attempts up to the one that connected: each cap doubled the one before, no reset. The
    // first four waits add up to under 1.5 s, so there were at least four.
    let attempts = waits.all();
    assert!(attempts.len() >= 4, "{attempts:?}");
    for (i, cap) in attempts.iter().enumerate() {
        assert_eq!(*cap, doubled(policy, i), "{attempts:?}");
    }
    tokio::time::sleep(hold).await;
    let ikey = torngat_controller::keys::node_identity(&node).unwrap();
    e.store
        .delete(ikey, torngat_store::Precondition::None)
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(30);
    while waits.all().len() == attempts.len() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the session never ended"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    agent.abort();
    (attempts.len(), waits.all()[attempts.len()])
}

/// A session that received its first set and lasted `healthy` brings the next cap back to the
/// first one; one that ended before `healthy` leaves it where the doubling had brought it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_reconnect_cap_resets_only_after_a_session_that_got_its_set_and_lasted() {
    let waits = Waits::default();
    tracing::subscriber::set_global_default(waits.clone()).unwrap();
    let e = env(Vec::new(), false).await;
    let policy = Policy {
        first: Duration::from_millis(100),
        max: Duration::from_secs(2),
        healthy: Duration::from_secs(2),
        refused: Duration::from_secs(60),
    };
    // Held for `healthy` and a second more: healthy.
    let (_, cap) = one_session(&e, &waits, "n1", policy, Duration::from_secs(3)).await;
    assert_eq!(cap, 100, "the cap after a healthy session");

    // Ended by the controller within 5 s of the removal, well before `healthy` (10 s).
    let short = Policy {
        healthy: Duration::from_secs(10),
        ..policy
    };
    let (attempts, cap) = one_session(&e, &waits, "n2", short, Duration::ZERO).await;
    assert_eq!(
        cap,
        doubled(short, attempts),
        "the cap after a short session"
    );
    e.store.shutdown().await.unwrap();
}

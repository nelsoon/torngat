//! The leader's raising of the cluster level (`torngat_controller::level`), through a real store
//! with member records and the nodes' reports.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use common::{env_with, n};
use serde_json::json;
use time::OffsetDateTime;
use torngat_api::node::MemberKind;
use torngat_controller::level::{PassError, level_once};
use torngat_members::level::{self, Level, Stored};
use torngat_store::{Precondition, Store, StoreError};

fn lv(year: u16, release: u16) -> Level {
    Level::new(year, release).unwrap()
}

async fn stored(store: &Store) -> (Stored, u64) {
    level::read(store).await.unwrap().unwrap()
}

/// A node object whose agent reported `version` (none: it reported no version).
async fn node(store: &Store, name: &str, version: Option<&str>) {
    let mut status = json!({});
    if let Some(v) = version {
        status["agent_version"] = json!(v);
    }
    let node = json!({"metadata": {"name": name, "scope": {"kind": "platform"}},
        "spec": {"roles": ["compute"]}, "status": status});
    store
        .put(
            torngat_controller::keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// The node `name` reports `2026.2.0` and `last_update` as its last host update.
async fn node_with_update(store: &Store, name: &str, last_update: serde_json::Value) {
    let node = json!({"metadata": {"name": name, "scope": {"kind": "platform"}},
        "spec": {"roles": ["compute"]},
        "status": {"agent_version": "2026.2.0", "host": {"last_update": last_update}}});
    store
        .put(
            torngat_controller::keys::node(&n(name)).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
}

/// A current member (a record) for the node `name`.
async fn member(store: &Store, name: &str, kind: MemberKind, first: bool) {
    let new = torngat_members::NewMember {
        node: n(name),
        kind,
        address: Some("192.0.2.1:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
    };
    let now = OffsetDateTime::now_utc();
    if first {
        torngat_members::init_first(store, new, now).await.unwrap();
    } else {
        torngat_members::create(store, &new, now).await.unwrap();
    }
}

/// Two members (a controller and a standby) and the level 2026.1, as a cluster that has run it
/// since `init`.
async fn cluster(store: &Store) {
    member(store, "c1", MemberKind::Controller, true).await;
    member(store, "s1", MemberKind::NonVoting, false).await;
    level::write_first(store, lv(2026, 1)).await.unwrap();
}

/// The level is not raised while one member reports an older release or does not report; it is
/// raised once all do; and it is never lowered when a member reports an older one afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_level_rises_only_when_every_member_reports_a_higher_release() {
    let e = env_with(Vec::new(), false, false).await;
    let s = &e.store;
    cluster(s).await;
    let own = lv(2026, 2);
    let (before, rev) = stored(s).await;
    assert_eq!(before.level, lv(2026, 1));

    // No node reports at all, then only the controller's node does; the standby's node reports an
    // older release, then no version, then a text that is not a version.
    assert_eq!(level_once(s, own).await.unwrap(), None);
    node(s, "c1", Some("2026.2.0")).await;
    assert_eq!(level_once(s, own).await.unwrap(), None);
    for bad in [Some("2026.1.3"), None, Some("not-a-version")] {
        node(s, "s1", bad).await;
        assert_eq!(level_once(s, own).await.unwrap(), None, "{bad:?}");
    }
    assert_eq!(stored(s).await, (before, rev), "nothing was written");

    // Both report 2026.2: raised, once.
    node(s, "s1", Some("2026.2.1")).await;
    assert_eq!(level_once(s, own).await.unwrap(), Some(lv(2026, 2)));
    let (after, rev2) = stored(s).await;
    assert_eq!((after.level, after.hold), (lv(2026, 2), false));
    assert!(rev2 > rev);
    assert_eq!(level_once(s, own).await.unwrap(), None, "already there");

    // An older release reported afterwards never lowers it.
    node(s, "s1", Some("2026.1.0")).await;
    assert_eq!(level_once(s, own).await.unwrap(), None);
    assert_eq!(stored(s).await, (after, rev2));
    e.store.shutdown().await.unwrap();
}

/// The target is the lowest release of the members and never above the leader's own; a member
/// that is removed no longer counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_level_rises_to_the_lowest_release_and_not_above_the_leaders() {
    let e = env_with(Vec::new(), false, false).await;
    let s = &e.store;
    cluster(s).await;
    node(s, "c1", Some("2026.5.0")).await;
    node(s, "s1", Some("2026.3.2")).await;
    // The leader runs 2026.4: the lowest report (2026.3) is the target.
    assert_eq!(level_once(s, lv(2026, 4)).await.unwrap(), Some(lv(2026, 3)));
    // A leader that runs less than every report caps it.
    node(s, "s1", Some("2026.9.0")).await;
    assert_eq!(level_once(s, lv(2026, 4)).await.unwrap(), Some(lv(2026, 4)));
    assert_eq!(stored(s).await.0.level, lv(2026, 4));

    // A standby that is removed does not hold it back.
    node(s, "s1", Some("2026.4.0")).await;
    torngat_members::set_state(
        s,
        2,
        &[torngat_api::node::MemberState::Adding],
        torngat_api::node::MemberState::Removed,
        OffsetDateTime::now_utc(),
    )
    .await
    .unwrap();
    assert_eq!(level_once(s, lv(2026, 6)).await.unwrap(), Some(lv(2026, 5)));
    e.store.shutdown().await.unwrap();
}

/// A hold stops a rise, and a rise decided before the hold cannot be written after it; clearing
/// the hold lets it rise.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hold_stops_a_rise() {
    let e = env_with(Vec::new(), false, false).await;
    let s = &e.store;
    cluster(s).await;
    node(s, "c1", Some("2026.2.0")).await;
    node(s, "s1", Some("2026.2.0")).await;
    let own = lv(2026, 2);
    level::set_hold(s, true, &[]).await.unwrap();
    let held = stored(s).await;
    assert!(held.0.hold);
    assert_eq!(level_once(s, own).await.unwrap(), None);
    assert_eq!(stored(s).await, held);

    // A rise that read the value before the hold was set is refused by its revision.
    level::set_hold(s, false, &[]).await.unwrap();
    let (read, rev) = stored(s).await;
    level::set_hold(s, true, &[]).await.unwrap();
    assert!(!level::raise(s, read, rev, own).await.unwrap());
    assert_eq!(stored(s).await.0.level, lv(2026, 1));

    level::set_hold(s, false, &[]).await.unwrap();
    assert_eq!(level_once(s, own).await.unwrap(), Some(own));
    e.store.shutdown().await.unwrap();
}

/// Only the confirmed leader raises it: a replica whose confirmation fails reads and writes
/// nothing; and a store without a level is not given one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_the_confirmed_leader_raises_the_level() {
    let e = env_with(Vec::new(), false, false).await;
    let s = &e.store;
    member(s, "c1", MemberKind::Controller, true).await;
    node(s, "c1", Some("2026.2.0")).await;
    let own = lv(2026, 2);
    assert!(matches!(
        level_once(s, own).await,
        Err(PassError::Level(
            torngat_members::level::LevelError::Missing
        ))
    ));
    assert!(level::read(s).await.unwrap().is_none(), "none was made");

    level::write_first(s, lv(2026, 1)).await.unwrap();
    let before = stored(s).await;
    s.refuse_confirmations(true);
    let r = level_once(s, own).await;
    assert!(
        matches!(r, Err(PassError::Store(StoreError::NotLeader { .. }))),
        "{:?}",
        r.err()
    );
    assert_eq!(stored(s).await, before, "nothing written");
    s.refuse_confirmations(false);
    assert_eq!(level_once(s, own).await.unwrap(), Some(own));
    e.store.shutdown().await.unwrap();
}

/// A node on a trial boot of a new image already reports the new release, but holds the level:
/// the trial may fail and the node go back. The same node confirmed counts. Each other last
/// update as `member_release` decides: failed and unknown hold; none and staged count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_on_a_trial_boot_holds_the_level() {
    let e = env_with(Vec::new(), false, false).await;
    let s = &e.store;
    cluster(s).await;
    node(s, "c1", Some("2026.2.0")).await;
    let own = lv(2026, 2);
    let v = "2026.2.0";
    for update in [
        json!({"state": "trial", "version": v}),
        json!({"state": "failed", "version": v, "reason": "not_marked_good"}),
        json!({"state": "unknown", "reason": "boot_unreadable"}),
    ] {
        node_with_update(s, "s1", update.clone()).await;
        assert_eq!(level_once(s, own).await.unwrap(), None, "{update}");
        assert_eq!(stored(s).await.0.level, lv(2026, 1), "{update}");
    }
    // The same node confirmed, or with nothing to say, or with another version staged: counts.
    for update in [
        json!({"state": "confirmed", "version": v}),
        json!({"state": "none"}),
        json!({"state": "staged", "version": "2026.3.0"}),
    ] {
        node_with_update(s, "s1", update.clone()).await;
        assert_eq!(level_once(s, own).await.unwrap(), Some(own), "{update}");
        // Start again from the lower level, as the next case needs.
        s.delete(level::key().unwrap(), Precondition::None)
            .await
            .unwrap();
        level::write_first(s, lv(2026, 1)).await.unwrap();
    }
    e.store.shutdown().await.unwrap();
}

/// A member record that cannot be read holds the level.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_member_record_holds_the_level() {
    let e = env_with(Vec::new(), false, false).await;
    let s = &e.store;
    cluster(s).await;
    node(s, "c1", Some("2026.2.0")).await;
    node(s, "s1", Some("2026.2.0")).await;
    let own = lv(2026, 2);
    let key = torngat_members::record_key(2).unwrap();
    let good = s.get(&key).await.unwrap().unwrap();
    s.put(key.clone(), b"{}".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(level_once(s, own).await.unwrap(), None);
    assert_eq!(stored(s).await.0.level, lv(2026, 1));
    s.put(key, good.value, Precondition::None).await.unwrap();
    assert_eq!(level_once(s, own).await.unwrap(), Some(own));
    e.store.shutdown().await.unwrap();
}

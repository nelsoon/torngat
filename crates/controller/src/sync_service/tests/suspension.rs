//! What a node is told of the operator's suspensions on its stream (#552 R3-12): `HOLDS`, in its
//! place among the other messages, and never missed by a node that was away.

use std::sync::atomic::Ordering::SeqCst;

use super::*;
use crate::node_index::tests::{
    place_and_suspension, projects, resume, suspension, suspension_with,
};

fn acme() -> torngat_api::Scope {
    torngat_api::Scope::Organization { org: n("acme") }
}

/// What `json` (a node's suspensions) names, short: organizations, then projects.
fn named(json: &[u8]) -> Vec<String> {
    let h: torngat_api::node::NodeHolds = serde_json::from_slice(json).unwrap();
    h.validate().unwrap();
    let orgs = h.orgs.iter().map(|o| o.org.to_string());
    let projects = h
        .projects
        .iter()
        .map(|p| format!("{}/{}", p.org, p.project));
    orgs.chain(projects).collect()
}

/// What a message tells the node is suspended, if it is of the suspensions.
fn told(m: &Msg) -> Option<Vec<String>> {
    match m {
        Msg::Put(p) if p.kind == Kind::Holds as i32 => Some(named(&p.json)),
        _ => None,
    }
}

/// The suspensions the node holds now.
fn holds(p: &Peer) -> Vec<String> {
    named(p.synced.holds().expect("always sent"))
}

/// A node away while its organization is suspended is told at its next comparison, before anything
/// else, though its instance did not change.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_away_at_the_suspension_is_told_at_its_comparison() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    assert!(holds(&p).is_empty());
    let synced = p.synced;
    suspension(&fx.store, &acme()).await;
    fx.put("b", Some("n1")).await;
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    let sent = p.compared().await;
    assert_eq!(told(&sent[0]), Some(vec!["acme".into()]), "first: {sent:?}");
    assert_eq!(instance_puts(&sent), [id("b")]);
    fx.store.shutdown().await.unwrap();
}

/// A node away at the resume is told at its next comparison: an object that names nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_away_at_the_resume_is_told_at_its_comparison() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    suspension(&fx.store, &projects()[0]).await;
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    let first = p.compared().await;
    assert_eq!(told(&first[0]), Some(vec!["acme/web".into()]), "{first:?}");
    let synced = p.synced;
    resume(&fx.store, &projects()[0]).await;
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    let sent = p.compared().await;
    assert_eq!(sent.len(), 1, "{sent:?}");
    assert_eq!(told(&sent[0]), Some(vec![]));
    fx.store.shutdown().await.unwrap();
}

/// On an open stream, in one change: the suspensions go before the instance that comes, and after the
/// instance that leaves (told first that nothing of a suspended project is there, the node would
/// hold its instance free until its `Remove`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_suspensions_go_before_what_comes_and_after_what_leaves() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    // Placed as the suspension lands: one change of the store.
    place_and_suspension(&fx.store, "a", "n1", &acme()).await;
    let first = p.next().await.unwrap();
    assert_eq!(told(&first), Some(vec!["acme".into()]), "{first:?}");
    assert_eq!(instance_puts(&[p.next().await.unwrap()]), [id("a")]);
    // It leaves, its project still suspended.
    fx.put("a", None).await;
    let first = p.next().await.unwrap();
    assert!(
        matches!(&first, Msg::Remove(r) if r.id == id("a")),
        "{first:?}"
    );
    assert_eq!(told(&p.next().await.unwrap()), Some(vec![]));
    // The scheduler places one under a suspension it had not seen: told first again.
    fx.put("b", Some("n1")).await;
    let first = p.next().await.unwrap();
    assert_eq!(told(&first), Some(vec!["acme".into()]), "{first:?}");
    assert_eq!(instance_puts(&[p.next().await.unwrap()]), [id("b")]);
    fx.store.shutdown().await.unwrap();
}

/// This controller's index lost its watch, and is built again, across two changes of a suspension
/// that end where they began: it finds what it had last computed, and keeps the revision it had.
/// The node took the change between from another controller, at a higher revision. It is sent the
/// suspensions again: the revision it lists is not taken for what this controller would send. Both
/// ways: a resume the node would never hear of, and a suspension.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_suspension_or_resume_missed_by_a_rebuilt_index_is_sent_again() {
    for suspended_at_first in [false, true] {
        let faults = Arc::new(Faults::default());
        let fx = Fx::with(faults.clone()).await;
        let cert = fx.node("n1").await;
        fx.put("a", Some("n1")).await;
        let change = async |suspensions: bool| match suspensions {
            true => suspension(&fx.store, &acme()).await,
            false => resume(&fx.store, &acme()).await,
        };
        if suspended_at_first {
            change(true).await;
        }
        assert!(fx.index.sync().await);
        let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
        p.compared().await;
        let at_first = holds(&p);
        assert_eq!(at_first.is_empty(), !suspended_at_first);
        // From here this controller's index hears nothing.
        faults.deaf.store(true, SeqCst);
        change(!suspended_at_first).await;
        // The node takes its stream from another controller of the same store.
        let other = NodeIndex::start_faulty(fx.store.clone(), Arc::default());
        assert!(other.sync().await);
        let seam = torngat_seam::Seam::serving(fx.store.clone(), None);
        let other = SyncCtx::new(other, seam);
        let mut p = Peer::open(&other, "n1", &cert, p.synced);
        p.compared().await;
        assert_ne!(holds(&p), at_first);
        let synced = p.synced;
        change(suspended_at_first).await;
        faults.deaf.store(false, SeqCst);
        faults.lagged.store(true, SeqCst);
        faults.wake.notify_one();
        assert!(fx.index.sync().await);
        let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
        p.compared().await;
        assert_eq!(
            holds(&p),
            at_first,
            "suspended at first: {suspended_at_first}"
        );
        p.quiet(Duration::from_millis(300)).await;
        fx.store.shutdown().await.unwrap();
    }
}

/// A node that does not declare the kind (an agent of the release before) is sent none, and its
/// instances as before: it keeps running what is suspended (a stated limit, pinned).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_agent_without_holds_is_sent_none_and_keeps_running() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].kinds.retain(|k| *k != Kind::Holds as i32);
    });
    let sent = p.compared().await;
    assert_eq!(instance_puts(&sent), [id("a")]);
    assert!(sent.iter().all(|m| told(m).is_none()), "{sent:?}");
    suspension(&fx.store, &acme()).await;
    p.quiet(Duration::from_millis(500)).await;
    assert_eq!(p.instances(), BTreeSet::from([id("a")]));
    fx.store.shutdown().await.unwrap();
}

/// A record that does not decode suspends what its key names on the node, as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_is_told_of_a_suspension_that_does_not_decode() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    suspension_with(&fx.store, &projects()[0], b"{".to_vec()).await;
    let m = p.next().await.unwrap();
    assert_eq!(told(&m), Some(vec!["acme/web".into()]), "{m:?}");
    fx.store.shutdown().await.unwrap();
}

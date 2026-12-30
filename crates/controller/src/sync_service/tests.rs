//! The `Sync` stream end to end inside the controller: a real store and node index, the stream
//! task as the service runs it, and the node's own state machine (`torngat_agent::Synced`) on the
//! other side, which refuses anything out of order, stale or malformed (every message here is
//! applied with `expect`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use tempfile::TempDir;
use tokio::sync::mpsc;
use torngat_agent::Synced;
use torngat_proto::v1::Kind;
use torngat_proto::v1::sync_down::Msg;
use torngat_store::{Precondition, Store};

use super::*;
use crate::keys;
use crate::node_index::tests::{
    bare_store, caller, enrolled, ikey, instance, instance_uid as id, n, node_uid, quick, store,
};
use crate::node_index::{Faults, NodeIndex, shown};

mod rebuild;
mod suspension;

struct Fx {
    _dir: TempDir,
    store: Store,
    index: NodeIndex,
    cx: SyncCtx,
    ca: torngat_pki::Ca,
}

impl Fx {
    async fn new() -> Self {
        Self::with(Arc::new(Faults::default())).await
    }

    async fn with(faults: Arc<Faults>) -> Self {
        Self::on(store().await, faults).await
    }

    async fn on((dir, store): (TempDir, Store), faults: Arc<Faults>) -> Self {
        let index = NodeIndex::start_faulty(store.clone(), faults);
        assert!(index.sync().await);
        let cx = SyncCtx::new(
            index.clone(),
            torngat_seam::Seam::serving(store.clone(), None),
        );
        Self {
            _dir: dir,
            store,
            index,
            cx,
            ca: torngat_pki::Ca::generate().unwrap(),
        }
    }

    async fn node(&self, name: &str) -> Vec<u8> {
        enrolled(&self.store, &self.ca, name).await
    }

    /// An instance `name` on `node` (or none).
    async fn put(&self, name: &str, node: Option<&str>) -> u64 {
        self.store
            .put(ikey(name), instance(name, node, &[]), Precondition::None)
            .await
            .unwrap()
    }

    /// Deletes the instance `name`; the revision of the delete.
    async fn delete(&self, name: &str) -> u64 {
        self.store
            .delete(ikey(name), Precondition::None)
            .await
            .unwrap()
    }
}

/// Waits until `cond` holds (up to 30 s; a test machine under load is slow, a wrong result
/// never comes).
async fn until(mut cond: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    while !cond() {
        assert!(
            tokio::time::Instant::now() < end,
            "the condition never held"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The node's side of one stream.
struct Peer {
    node: String,
    synced: Synced,
    down: mpsc::Receiver<Result<SyncDown, Status>>,
}

impl Peer {
    fn open(cx: &SyncCtx, node: &str, cert: &[u8], synced: Synced) -> Self {
        Self::open_with(cx, node, cert, synced, |_| {})
    }

    /// Opens with the inventory pages `edit` changed.
    fn open_with(
        cx: &SyncCtx,
        node: &str,
        cert: &[u8],
        mut synced: Synced,
        edit: impl FnOnce(&mut Vec<SyncUp>),
    ) -> Self {
        let mut pages = synced.open();
        edit(&mut pages);
        let (tx, down) = mpsc::channel(SEND_QUEUE);
        let up: Vec<Result<SyncUp, Status>> = pages.into_iter().map(Ok).collect();
        tokio::spawn(run(
            cx.clone(),
            caller(node),
            cert.to_vec(),
            tokio_stream::iter(up),
            tx,
        ));
        Self {
            node: node.into(),
            synced,
            down,
        }
    }

    /// The next message, applied by the node; `Err` for the stream's end.
    async fn next(&mut self) -> Result<Msg, Option<Status>> {
        let m = tokio::time::timeout(Duration::from_secs(10), self.down.recv())
            .await
            .expect("a message or the end");
        match m {
            Some(Ok(d)) => {
                let msg = d.msg.clone().unwrap();
                self.synced.apply(d).expect("the node takes it");
                Ok(msg)
            }
            Some(Err(s)) => Err(Some(s)),
            None => Err(None),
        }
    }

    /// The bodies between `Start` and `Compared`.
    async fn compared(&mut self) -> Vec<Msg> {
        let mut out = Vec::new();
        loop {
            match self.next().await.expect("the comparison") {
                Msg::Start(_) => {}
                Msg::Compared(_) => return out,
                m => out.push(m),
            }
        }
    }

    /// Nothing comes for `d`.
    async fn quiet(&mut self, d: Duration) {
        let r = tokio::time::timeout(d, self.down.recv()).await;
        assert!(r.is_err(), "{}: {r:?}", self.node);
    }

    /// How the stream ends (within 10 s).
    async fn ended(&mut self) -> Status {
        loop {
            match self.next().await {
                Ok(_) => {}
                Err(Some(s)) => return s,
                Err(None) => panic!("{}: ended without a status", self.node),
            }
        }
    }

    fn beat(&self) -> torngat_proto::v1::HeartbeatRequest {
        self.synced.heartbeats()()
    }

    fn instances(&self) -> BTreeSet<String> {
        self.synced
            .state()
            .iter()
            .filter(|(k, _, _)| *k == Kind::Instance)
            .map(|(_, id, _)| id.to_owned())
            .collect()
    }
}

fn instance_puts(msgs: &[Msg]) -> Vec<String> {
    msgs.iter()
        .filter_map(|m| match m {
            Msg::Put(p) if p.kind == Kind::Instance as i32 => Some(p.id.clone()),
            _ => None,
        })
        .collect()
}

// ---------- the inventory ----------

fn page(held: usize, last: bool) -> SyncUp {
    SyncUp {
        api_version: API_VERSION.into(),
        held: (0..held)
            .map(|i| Held {
                kind: Kind::Instance as i32,
                id: format!("i{i}"),
                revision: 1,
            })
            .collect(),
        last,
        ..Default::default()
    }
}

async fn read(pages: Vec<SyncUp>) -> Result<(First, Vec<Held>), NotTaken> {
    let mut up = tokio_stream::iter(pages.into_iter().map(Ok));
    read_inventory(&mut up, Duration::from_secs(60), Speaks::THIS_RELEASE).await
}

/// Every bound of the inventory is checked as its pages come, before anything is planned: page
/// size, total, id length, history length, number of kinds, the protocol version. A stream that
/// ends before its last page is a plain end, not a refusal (`Cancelled` here).
#[tokio::test]
async fn an_inventory_is_bounded_as_its_pages_come() {
    let code = |r: Result<(First, Vec<Held>), NotTaken>| {
        r.map(|_| ()).map_err(|e| match e {
            NotTaken::Refused(s) => s.code(),
            NotTaken::Ended(_) => tonic::Code::Cancelled,
        })
    };
    let invalid = Err(tonic::Code::InvalidArgument);
    assert_eq!(
        code(read(vec![page(INVENTORY_PAGE + 1, true)]).await),
        invalid
    );
    let full = MAX_INVENTORY / INVENTORY_PAGE;
    let mut pages: Vec<SyncUp> = (0..full).map(|_| page(INVENTORY_PAGE, false)).collect();
    pages.push(page(INVENTORY_PAGE, true));
    assert_eq!(code(read(pages).await), invalid, "over the total");
    let mut long = page(1, true);
    long.held[0].id = "x".repeat(MAX_ID_BYTES + 1);
    assert_eq!(code(read(vec![long]).await), invalid);
    let mut history = page(0, true);
    history.history = vec![1; MAX_HISTORY_BYTES + 1];
    assert_eq!(code(read(vec![history]).await), invalid);
    let mut kinds = page(0, true);
    kinds.kinds = vec![1; MAX_KINDS + 1];
    assert_eq!(code(read(vec![kinds]).await), invalid);
    let mut version = page(0, true);
    version.api_version = "v0".into();
    assert_eq!(
        code(read(vec![version]).await),
        Err(tonic::Code::FailedPrecondition)
    );
    assert_eq!(
        code(read(vec![page(3, false)]).await),
        Err(tonic::Code::Cancelled),
        "no last page: an end, not a refusal"
    );
    // Within the bounds: every page, what the first says.
    let mut first = page(INVENTORY_PAGE, false);
    first.history = vec![7; MAX_HISTORY_BYTES];
    first.kinds = vec![1, 2];
    let mut second = page(2, true);
    second.kinds = vec![3];
    let (f, held) = read(vec![first, second]).await.unwrap();
    assert_eq!(held.len(), INVENTORY_PAGE + 2);
    assert_eq!((f.history.len(), f.kinds), (MAX_HISTORY_BYTES, vec![1, 2]));
}

/// An inventory that does not come in time ends the stream, and holds the node back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_inventory_that_does_not_come_in_time_is_refused() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        inventory_deadline: Duration::from_millis(200),
        ..fx.cx.clone()
    };
    let (tx, mut down) = mpsc::channel(SEND_QUEUE);
    tokio::spawn(run(
        cx.clone(),
        caller("n1"),
        cert,
        tokio_stream::pending::<Result<SyncUp, Status>>(),
        tx,
    ));
    let end = down.recv().await.unwrap().unwrap_err();
    assert_eq!(end.code(), tonic::Code::DeadlineExceeded);
    assert!(cx.limit.admit(node_uid("n1")).is_err(), "held back");
    assert_eq!(Counters::get(&fx.index.counters().refused), 1);
    fx.store.shutdown().await.unwrap();
}

// ---------- limits ----------

/// A node opens at most a burst of streams at once, then one per period; a refused inventory
/// holds it back for the penalty. Nodes count apart.
#[test]
fn opening_streams_is_rate_limited_per_node() {
    let every = Duration::from_secs(10);
    let l = SyncLimit::new(3, every, Duration::from_secs(30));
    let t = Instant::now();
    let (a, b) = (node_uid("a"), node_uid("b"));
    for _ in 0..3 {
        assert_eq!(l.admit_at(a, t), Ok(()));
    }
    assert_eq!(l.admit_at(a, t), Err(every));
    assert_eq!(l.admit_at(b, t), Ok(()), "another node");
    assert_eq!(l.admit_at(a, t + every), Ok(()), "one more per period");
    assert!(l.admit_at(a, t + every).is_err());
    l.penalize_at(a, t + every * 5);
    assert_eq!(
        l.admit_at(a, t + every * 5),
        Err(Duration::from_secs(30)),
        "a refused inventory holds it back"
    );
    assert_eq!(l.admit_at(a, t + every * 9), Ok(()));
}

/// The transport takes a full page of the longest ids.
#[test]
fn a_full_inventory_page_fits_a_message() {
    let page = INVENTORY_PAGE * (MAX_ID_BYTES + 32) + 1024;
    assert!(MAX_UP_MESSAGE > page, "{MAX_UP_MESSAGE} > {page}");
}

#[test]
fn the_retry_hint_travels_in_the_metadata() {
    let s = retry_after(Status::resource_exhausted("x"), Duration::from_millis(1500));
    assert_eq!(
        s.metadata()
            .get("torngat-retry-after-ms")
            .unwrap()
            .to_str()
            .unwrap(),
        "1500"
    );
}

/// Comparisons at once are bounded: past the bound a stream waits its turn, then ends with a
/// retry hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn comparisons_at_once_are_bounded() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        plans: Arc::new(Semaphore::new(0)),
        plan_wait: Duration::from_millis(200),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    let end = p.ended().await;
    assert_eq!(end.code(), tonic::Code::Unavailable);
    assert!(end.metadata().get("torngat-retry-after-ms").is_some());
    // Its task gives the node's inventory turn back as it ends, after the status: the next stream
    // opens once the stream is gone (its sender is dropped last), or it could be refused for the
    // turn still held.
    let gone = tokio::time::timeout(Duration::from_secs(10), p.down.recv()).await;
    assert!(matches!(gone, Ok(None)), "{gone:?}");
    // A turn that comes within the wait: compared.
    let cx = SyncCtx {
        plan_wait: Duration::from_secs(5),
        ..cx
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    tokio::time::sleep(Duration::from_millis(300)).await;
    cx.plans.add_permits(1);
    p.compared().await;
    fx.store.shutdown().await.unwrap();
}

// ---------- comparison and changes ----------

/// A node that holds nothing gets everything wanted on it; a node that comes back gets only
/// what differs (here nothing), then each change as it happens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_comparison_sends_the_differences_then_each_change() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    fx.put("x", Some("n2")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    let first = p.compared().await;
    assert_eq!(instance_puts(&first), vec![id("a")], "only its own");
    // Back with what it holds: nothing to send.
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    let again = p.compared().await;
    assert!(again.is_empty(), "{again:?}");
    // A change: one message.
    let rev = fx.put("b", Some("n1")).await;
    match p.next().await.unwrap() {
        Msg::Put(put) => {
            assert_eq!((put.id, put.revision), (id("b"), rev));
        }
        m => panic!("{m:?}"),
    }
    assert_eq!(p.instances(), BTreeSet::from([id("a"), id("b")]));
    p.quiet(Duration::from_millis(500)).await;
    fx.store.shutdown().await.unwrap();
}

/// Replaces `a_delete_is_a_remove_from_its_stored_record`: nothing is stored for a removal any
/// more. A delete is a `Remove` on the node's open stream, at the revision of the delete itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_is_a_remove_at_the_revision_of_the_delete() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let rev = fx.delete("a").await;
    match p.next().await.unwrap() {
        Msg::Remove(r) => assert_eq!((r.id, r.revision), (id("a"), rev)),
        m => panic!("{m:?}"),
    }
    assert!(p.instances().is_empty());
    fx.store.shutdown().await.unwrap();
}

/// A node away when its instance is deleted gets the `Remove` at its next comparison, at the
/// comparison's revision (nothing was kept of the delete: the node lists the instance, the
/// controller does not want it there).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_while_away_is_removed_at_the_next_comparison() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let synced = p.synced;
    drop(p.down);
    let rev = fx.delete("a").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Remove(r) if r.id == id("a") && r.revision >= rev)),
        "{msgs:?}"
    );
    assert!(p.instances().is_empty());
    fx.store.shutdown().await.unwrap();
}

/// Replaces `an_object_without_a_record_is_unclaimed_and_kept`: nothing a node holds is kept as
/// unclaimed any more. What a node lists and the controller does not want there is removed at the
/// comparison, of every kind (the node's handlers then do what they do with an object they are
/// not sent: an instance is stopped and removed, a volume is left on the node as it is).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_node_lists_and_the_controller_does_not_want_is_removed() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let (stray, volume) = (id("stray"), uuid::Uuid::from_u128(0x77).to_string());
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].held.extend([
            Held {
                kind: Kind::Instance as i32,
                id: stray.clone(),
                revision: 3,
            },
            Held {
                kind: Kind::Volume as i32,
                id: volume.clone(),
                revision: 2,
            },
        ]);
    });
    let msgs = p.compared().await;
    let removed: BTreeSet<(i32, String)> = msgs
        .iter()
        .filter_map(|m| match m {
            Msg::Remove(r) => Some((r.kind, r.id.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(
        removed,
        BTreeSet::from([
            (Kind::Instance as i32, stray),
            (Kind::Volume as i32, volume)
        ])
    );
    fx.store.shutdown().await.unwrap();
}

/// A move is a `Put` on the new node and a `Remove` on the old one, both at the move's revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_is_a_put_there_and_a_remove_here() {
    let fx = Fx::new().await;
    let (c1, c2) = (fx.node("n1").await, fx.node("n2").await);
    fx.put("a", Some("n1")).await;
    let mut p1 = Peer::open(&fx.cx, "n1", &c1, Synced::new());
    let mut p2 = Peer::open(&fx.cx, "n2", &c2, Synced::new());
    p1.compared().await;
    p2.compared().await;
    let rev = fx.put("a", Some("n2")).await;
    match p2.next().await.unwrap() {
        Msg::Put(put) => assert_eq!((put.id, put.revision), (id("a"), rev)),
        m => panic!("{m:?}"),
    }
    match p1.next().await.unwrap() {
        Msg::Remove(r) => assert_eq!((r.id, r.revision), (id("a"), rev)),
        m => panic!("{m:?}"),
    }
    fx.store.shutdown().await.unwrap();
}

/// Replaces `a_record_is_dropped_when_the_object_comes_back`: there is no record to drop. An
/// object that comes back to a node after its `Remove` is sent again, newer than that `Remove`, and
/// the node takes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_object_that_comes_back_is_put_after_its_remove() {
    let fx = Fx::new().await;
    let (c1, c2) = (fx.node("n1").await, fx.node("n2").await);
    fx.put("a", Some("n1")).await;
    let mut p1 = Peer::open(&fx.cx, "n1", &c1, Synced::new());
    p1.compared().await;
    fx.put("a", Some("n2")).await;
    let removed = match p1.next().await.unwrap() {
        Msg::Remove(r) => r.revision,
        m => panic!("{m:?}"),
    };
    fx.put("a", Some("n1")).await;
    match p1.next().await.unwrap() {
        Msg::Put(put) => assert!(put.revision > removed, "{} > {removed}", put.revision),
        m => panic!("{m:?}"),
    }
    assert_eq!(p1.instances(), BTreeSet::from([id("a")]));
    let _p2 = Peer::open(&fx.cx, "n2", &c2, Synced::new());
    fx.store.shutdown().await.unwrap();
}

// ---------- ending a stream ----------

/// A digest that differs at the same message number ends the stream with "compare again", at
/// most once per spacing; one that agrees resets the spacing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_digest_that_differs_ends_the_stream_once_per_spacing() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let good = p.beat();
    fx.index.heartbeat_sync(&n("n1"), &good);
    let bad = torngat_proto::v1::HeartbeatRequest {
        digest: vec![0xee; 16],
        ..good.clone()
    };
    // Of another stream: nothing.
    fx.index.heartbeat_sync(
        &n("n1"),
        &torngat_proto::v1::HeartbeatRequest {
            stream: good.stream ^ 1,
            ..bad.clone()
        },
    );
    p.quiet(Duration::from_millis(300)).await;
    fx.index.heartbeat_sync(&n("n1"), &bad);
    let end = p.ended().await;
    assert!(torngat_agent::synced::is_compare_again(&end), "{end:?}");
    // Again at once: within the spacing, nothing.
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    p.compared().await;
    let bad = torngat_proto::v1::HeartbeatRequest {
        digest: vec![0xee; 16],
        ..p.beat()
    };
    fx.index.heartbeat_sync(&n("n1"), &bad);
    p.quiet(Duration::from_millis(500)).await;
    assert_eq!(Counters::get(&fx.index.counters().compare_again), 1);
    fx.store.shutdown().await.unwrap();
}

/// A node that stays behind for three heartbeats with nothing queued is compared again; not
/// while the transport still holds messages for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stalled_node_is_compared_again_but_not_while_its_transport_is_busy() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let at = p.beat();
    // More changes than the transport holds, not read.
    for i in 0..SEND_QUEUE + 4 {
        fx.put(&format!("b{i}"), Some("n1")).await;
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    for _ in 0..5 {
        fx.index.heartbeat_sync(&n("n1"), &at);
    }
    // Everything arrives, and the stream goes on.
    for _ in 0..SEND_QUEUE + 4 {
        assert!(matches!(p.next().await.unwrap(), Msg::Put(_)));
    }
    p.quiet(Duration::from_millis(300)).await;
    // Now behind with nothing on its way: stalled at the third.
    for _ in 0..2 {
        fx.index.heartbeat_sync(&n("n1"), &at);
    }
    p.quiet(Duration::from_millis(300)).await;
    fx.index.heartbeat_sync(&n("n1"), &at);
    assert!(torngat_agent::synced::is_compare_again(&p.ended().await));
    fx.store.shutdown().await.unwrap();
}

/// A queue that runs over ends the stream with "compare again"; the next comparison brings the
/// node up to date.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_queue_overflow_ends_the_stream_with_compare_again() {
    let fx = Fx::with(Arc::new(Faults {
        max_pending: Some(2),
        ..Default::default()
    }))
    .await;
    let cert = fx.node("n1").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    for i in 0..SEND_QUEUE + 8 {
        fx.put(&format!("b{i}"), Some("n1")).await;
    }
    let end = p.ended().await;
    assert!(torngat_agent::synced::is_compare_again(&end), "{end:?}");
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    p.compared().await;
    assert_eq!(p.instances().len(), SEND_QUEUE + 8);
    fx.store.shutdown().await.unwrap();
}

/// A message taken for a node that does not read it in time ends the stream: the node must
/// compare again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_not_taken_in_time_ends_the_stream() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        send_wait: Duration::from_millis(200),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    p.compared().await;
    for i in 0..SEND_QUEUE + 2 {
        fx.put(&format!("b{i}"), Some("n1")).await;
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    // What was queued, then the end (the transport had no room left for its status).
    let mut puts = 0;
    let end = loop {
        match p.next().await {
            Ok(_) => puts += 1,
            Err(e) => break e,
        }
    };
    assert!(puts <= SEND_QUEUE, "{puts}");
    assert!(end.is_none_or(|s| torngat_agent::synced::is_compare_again(&s)));
    fx.store.shutdown().await.unwrap();
}

/// One stream per node: a newer one ends the older.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_stream_replaces_the_older() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let mut old = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    old.compared().await;
    let mut new = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    new.compared().await;
    assert_eq!(old.ended().await.code(), tonic::Code::Aborted);
    fx.put("a", Some("n1")).await;
    assert!(matches!(new.next().await.unwrap(), Msg::Put(_)));
    fx.store.shutdown().await.unwrap();
}

/// The older stream is woken when the newer one opens, to end then and not at its next message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_stream_wakes_the_older_to_end() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    assert!(fx.index.sync().await);
    let (tx, _rx) = mpsc::channel(SEND_QUEUE);
    let kinds = [Kind::Instance as i32];
    let open = || {
        let first = (&[][..], &kinds[..]);
        fx.index
            .open_stream(&caller("n1"), &cert, first, &[], tx.downgrade())
            .unwrap()
    };
    let order = std::sync::atomic::Ordering::SeqCst;
    let old = open();
    let new = open();
    assert!(old.cancelled.load(order) && !new.cancelled.load(order));
    let woken = tokio::time::timeout(Duration::from_secs(5), old.notify.notified()).await;
    woken.expect("the older stream is woken");
    match fx.index.take(&n("n1"), old.stream) {
        crate::node_index::Take::End(s) => assert_eq!(s.code(), tonic::Code::Aborted),
        t => panic!("{t:?}"),
    }
    fx.store.shutdown().await.unwrap();
}

// ---------- kinds and faults ----------

/// Only the kinds a node declares are planned, sent, removed and digested; a node that declares
/// none gets only `Start` and `Compared`. (Replaces `only_declared_kinds_are_sent_and_pruned`,
/// whose last part, a record not pruned for an undeclared kind, is now: no `Remove` is sent.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_declared_kinds_are_sent_or_removed() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].kinds.clear();
    });
    assert!(p.compared().await.is_empty());
    fx.put("b", Some("n1")).await;
    p.quiet(Duration::from_millis(500)).await;
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].kinds = vec![Kind::Networks as i32];
    });
    let msgs = p.compared().await;
    assert!(instance_puts(&msgs).is_empty(), "{msgs:?}");
    fx.delete("a").await;
    p.quiet(Duration::from_millis(500)).await;
    assert!(Counters::get(&fx.index.counters().undeclared) > 0);
    fx.store.shutdown().await.unwrap();
}

/// A fault (here the node holds a newer revision than the controller wants) is counted, and
/// nothing is sent for that object.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_fault_is_counted_and_nothing_is_sent_for_it() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let rev = fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let history = p.synced.state().history().to_vec();
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].history = history;
        pages[0].held.push(Held {
            kind: Kind::Instance as i32,
            id: id("a"),
            revision: rev + 100,
        });
    });
    let msgs = p.compared().await;
    assert!(instance_puts(&msgs).is_empty() && !msgs.iter().any(|m| matches!(m, Msg::Remove(_))));
    assert_eq!(Counters::get(&fx.index.counters().faults), 1);
    fx.store.shutdown().await.unwrap();
}

/// A node of another history (a restored controller) is rebased: every wanted object it lists is
/// sent again, whatever its revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_of_another_history_gets_every_wanted_object_again() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let rev = fx.put("a", Some("n1")).await;
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].history = vec![9; 16];
        pages[0].held.push(Held {
            kind: Kind::Instance as i32,
            id: id("a"),
            revision: rev + 100,
        });
    });
    let msgs = p.compared().await;
    assert_eq!(instance_puts(&msgs), vec![id("a")]);
    assert_eq!(Counters::get(&fx.index.counters().faults), 0);
    fx.store.shutdown().await.unwrap();
}

// ---------- the history, leadership ----------

/// The history is made once; a store left without one gets one from the index; a new history (a
/// restore) ends every stream, and the node's next stream is a rebase.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_history_is_kept_made_when_missing_and_a_new_one_ends_every_stream() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let rev = fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let hkey = keys::sync_history().unwrap();
    let first = fx.store.get(&hkey).await.unwrap().unwrap().value;
    assert!(
        !crate::sync_history::ensure_history(&fx.store)
            .await
            .unwrap(),
        "only once"
    );
    // Gone: the index makes another, and the stream ends.
    fx.store
        .delete(hkey.clone(), Precondition::None)
        .await
        .unwrap();
    assert!(torngat_agent::synced::is_compare_again(&p.ended().await));
    let made = async {
        loop {
            if let Some(v) = fx.store.get(&hkey).await.unwrap() {
                return v.value;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    let second = tokio::time::timeout(Duration::from_secs(10), made)
        .await
        .unwrap();
    assert_ne!(first, second);
    // The node's next stream is a rebase: what it lists is sent again.
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    let msgs = p.compared().await;
    assert_eq!(instance_puts(&msgs), vec![id("a")], "rebased at {rev}");
    // Replaced, as a restore does: the stream ends.
    crate::sync_history::replace_history(&fx.store)
        .await
        .unwrap();
    assert!(torngat_agent::synced::is_compare_again(&p.ended().await));
    fx.store.shutdown().await.unwrap();
}

/// Replaces `records_are_written_only_while_serving`: nothing is written for a removal any more.
/// A controller that is not confirmed as the leader removes nothing: a delete it sees while not
/// confirmed reaches the node only once it is confirmed again; one that knows it is not the leader
/// ends the stream (`UNAVAILABLE`) and answers no comparison, so the node keeps what it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_does_not_serve_removes_nothing() {
    use std::sync::atomic::Ordering::SeqCst;
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    fx.put("b", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    faults.late.store(true, SeqCst);
    tokio::time::sleep(timing.confirmed_for * 3).await;
    fx.delete("a").await;
    p.quiet(Duration::from_secs(1)).await;
    assert!(p.instances().contains(&id("a")), "not while not confirmed");
    faults.late.store(false, SeqCst);
    assert!(matches!(p.next().await.unwrap(), Msg::Remove(r) if r.id == id("a")));
    // Known not to lead: the stream ends, and a new one is answered nothing.
    faults.not_leader.store(true, SeqCst);
    assert_eq!(p.ended().await.code(), tonic::Code::Unavailable);
    fx.delete("b").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    match p.next().await {
        Err(Some(s)) => assert_eq!(s.code(), tonic::Code::Unavailable),
        m => panic!("{m:?}"),
    }
    assert!(p.instances().contains(&id("b")), "kept");
    fx.store.shutdown().await.unwrap();
}

/// The bound on a change that does not reach a node whose stream stays up: a `Remove` handed to
/// the transport and lost on its way leaves the node behind; after `STALL_LIMIT` (3) heartbeats
/// with nothing queued nor in the transport, the stream ends with "compare again", and the node's
/// next comparison removes the instance. How long the stream was up does not enter (see
/// `a_lost_change_is_found_however_long_the_stream_was_up` in `sync_plan`); a node that applied a
/// change otherwise is found by its digest (`a_digest_that_differs_ends_the_stream_once_per_spacing`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_remove_that_does_not_reach_the_node_is_repaired_by_a_comparison() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    fx.delete("a").await;
    // Taken from the transport, never applied: lost.
    let lost = tokio::time::timeout(Duration::from_secs(10), p.down.recv())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert!(matches!(lost.msg, Some(Msg::Remove(_))));
    assert!(p.instances().contains(&id("a")), "the node still holds it");
    let behind = p.beat();
    for _ in 0..2 {
        fx.index.heartbeat_sync(&n("n1"), &behind);
    }
    p.quiet(Duration::from_millis(300)).await;
    fx.index.heartbeat_sync(&n("n1"), &behind);
    assert!(torngat_agent::synced::is_compare_again(&p.ended().await));
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Remove(r) if r.id == id("a"))),
        "{msgs:?}"
    );
    assert!(p.instances().is_empty());
    fx.store.shutdown().await.unwrap();
}

// ---------- random operations ----------

/// Random creates, moves, deletes, disconnects and reconnects of three nodes, instances only (the
/// other kinds go through the same placement and comparison, and have the tests above); a node
/// that comes back sometimes also lists an instance it does not hold. Deletes are also made in
/// their two steps (marked, the instance staying on its node with its `delete_time`; then its
/// node's `stopped` at that generation, and the controller's pass), and an instance on a node
/// leaves the store only at the second. After each step every
/// connected node holds exactly the instances the store puts on it, and no message was refused
/// (stale, out of order or malformed: `Peer::next` applies each with `expect`). What a node does
/// with a volume, an image or a pool it is no longer sent is its storage pass, not this protocol:
/// a `Remove` only drops the object from what the node holds, and the storage pass leaves a
/// volume it is not sent as it is (`an_unlisted_volume_that_was_deleting_is_not_deleted`,
/// `crates/controller/tests/storage.rs`). Replaces
/// `random_changes_reach_the_nodes_and_nothing_leaves_without_a_record`, whose second oracle (every
/// `Remove` carries the revision of a stored record) has no object any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_changes_reach_the_nodes_and_each_holds_what_the_store_puts_on_it() {
    for seed in 0..3u64 {
        random_history(seed).await;
    }
}

async fn random_history(seed: u64) {
    const NODES: [&str; 3] = ["n1", "n2", "n3"];
    let mut r = seed.wrapping_mul(0x9e37_79b9_7f4a_7c15) | 1;
    let mut next = move |n: u64| {
        r ^= r << 13;
        r ^= r >> 7;
        r ^= r << 17;
        r % n
    };
    let fx = Fx::new().await;
    let mut certs = Vec::new();
    for node in NODES {
        certs.push(fx.node(node).await);
    }
    let mut peers: Vec<Option<Peer>> = Vec::new();
    for (i, node) in NODES.iter().enumerate() {
        let mut p = Peer::open(&fx.cx, node, &certs[i], Synced::new());
        p.compared().await;
        peers.push(Some(p));
    }
    let mut away: Vec<Option<Synced>> = vec![None, None, None];
    let mut removes = 0;
    // For the second step of a delete.
    let ctl = crate::Controller::new(
        fx.store.clone(),
        Arc::new(torngat_keys::PlatformKey::generate().unwrap()),
    );
    for step in 0..30 {
        let name = format!("i{}", next(8));
        match next(10) {
            0..=3 => {
                let node = match next(4) {
                    3 => None,
                    k => Some(NODES[k as usize]),
                };
                fx.put(&name, node).await;
            }
            4 => {
                fx.delete(&name).await;
            }
            // A delete through its two steps: marked (it stays on its node, which gets it with
            // its `delete_time`), then, once its node reported it stopped at that generation,
            // removed by the controller's pass.
            5 => {
                if let Some(v) = fx.store.get(&ikey(&name)).await.unwrap() {
                    let mut o: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
                    let generation = o["metadata"]["generation"].as_u64().unwrap();
                    let on_node = !o["status"]["node"].is_null();
                    if o["metadata"]["delete_time"].is_null() {
                        o["metadata"]["delete_time"] = serde_json::json!("2026-12-04T00:00:00Z");
                        o["metadata"]["generation"] = serde_json::json!(generation + 1);
                    } else {
                        o["status"]["phase"] = serde_json::json!("stopped");
                        o["status"]["observed_generation"] = serde_json::json!(generation);
                    }
                    let confirmed = !o["metadata"]["delete_time"].is_null()
                        && o["status"]["phase"] == "stopped"
                        && o["status"]["observed_generation"] == o["metadata"]["generation"];
                    fx.store
                        .put(
                            ikey(&name),
                            serde_json::to_vec(&o).unwrap(),
                            Precondition::Revision(v.revision),
                        )
                        .await
                        .unwrap();
                    crate::finish_deletes_once(&ctl.sched).await.unwrap();
                    let gone = fx.store.get(&ikey(&name)).await.unwrap().is_none();
                    assert_eq!(
                        gone,
                        confirmed || !on_node,
                        "seed {seed} step {step}: {name} goes only once its node stopped it"
                    );
                }
            }
            6 => {
                let k = next(3) as usize;
                if let Some(p) = peers[k].take() {
                    away[k] = Some(p.synced);
                }
            }
            7 => {
                let k = next(3) as usize;
                if let Some(s) = away[k].take() {
                    // Sometimes it also lists an instance it does not hold.
                    let stray = (next(3) == 0).then(|| id(&format!("i{}", next(8))));
                    let mut p = Peer::open_with(&fx.cx, NODES[k], &certs[k], s, |pages| {
                        if let Some(stray) = stray
                            && !pages[0].held.iter().any(|h| h.id == stray)
                        {
                            pages[0].held.extend([Held {
                                kind: Kind::Instance as i32,
                                id: stray,
                                revision: 1,
                            }]);
                        }
                    });
                    removes += p
                        .compared()
                        .await
                        .iter()
                        .filter(|m| matches!(m, Msg::Remove(_)))
                        .count();
                    peers[k] = Some(p);
                }
            }
            _ => {
                for p in peers.iter_mut().flatten() {
                    fx.index.heartbeat_sync(&n(&p.node), &p.beat());
                }
            }
        }
        // Every connected node comes to hold exactly what the store puts on it (waited for, as
        // long as it takes, up to 30 s), every message applied as it comes.
        assert!(fx.index.sync().await);
        for (i, p) in peers.iter_mut().enumerate() {
            let Some(p) = p else { continue };
            let mut want = BTreeSet::new();
            for k in 0..8 {
                let name = format!("i{k}");
                if let Some(v) = fx.store.get(&ikey(&name)).await.unwrap() {
                    let o: serde_json::Value = serde_json::from_slice(&v.value).unwrap();
                    if o["status"]["node"] == NODES[i] {
                        want.insert(id(&name));
                    }
                }
            }
            // Until the index has nothing left for the node and the node has taken all of it,
            // every message is checked and applied, the ones after the state is right too.
            let node = n(&p.node);
            let end = tokio::time::Instant::now() + Duration::from_secs(30);
            loop {
                let quiet = fx.index.quiet_seq(&node);
                if quiet == Some(p.beat().seq) {
                    break;
                }
                // Not quiet: look again soon (a message queued); quiet: the messages up to
                // `quiet` are on their way.
                let until = match quiet {
                    Some(_) => end,
                    None => end.min(tokio::time::Instant::now() + Duration::from_millis(10)),
                };
                let m = match tokio::time::timeout_at(until, p.down.recv()).await {
                    Ok(m) => {
                        m.unwrap_or_else(|| panic!("seed {seed} step {step}: {} ended", p.node))
                    }
                    Err(_) => {
                        assert!(
                            tokio::time::Instant::now() < end,
                            "seed {seed} step {step}: {} holds {:?}, not {want:?} (quiet at {quiet:?}, at {})",
                            NODES[i],
                            p.instances(),
                            p.beat().seq
                        );
                        continue;
                    }
                };
                let d = m
                    .unwrap_or_else(|s| panic!("seed {seed} step {step}: {} ended: {s:?}", p.node));
                if let Some(Msg::Remove(_)) = &d.msg {
                    removes += 1;
                }
                p.synced.apply(d).expect("the node takes it");
            }
            assert_eq!(
                p.instances(),
                want,
                "seed {seed} step {step}: {} holds what the store puts on it",
                NODES[i]
            );
        }
    }
    assert!(
        removes > 0,
        "seed {seed}: a history without a removal proves little"
    );
    fx.store.shutdown().await.unwrap();
}
// ---------- source checks ----------

/// Strips `//` comments, so that the checks below look at code.
fn code(src: &str) -> String {
    src.lines()
        .map(|l| l.split("//").next().unwrap_or_default())
        .collect::<Vec<_>>()
        .join("\n")
}

/// Every source file of the crate (`src/`), by its path under `src/`, with its code.
fn crate_sources() -> Vec<(String, String)> {
    fn walk(dir: &std::path::Path, root: &std::path::Path, out: &mut Vec<(String, String)>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                walk(&p, root, out);
            } else if p.extension().is_some_and(|x| x == "rs") {
                let name = p.strip_prefix(root).unwrap().to_string_lossy().into_owned();
                out.push((name, code(&std::fs::read_to_string(&p).unwrap())));
            }
        }
    }
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let mut out = Vec::new();
    walk(&root, &root, &mut out);
    assert!(out.len() > 20, "the crate's sources: {}", out.len());
    out
}

/// Test files: they may look at anything.
fn is_test(name: &str) -> bool {
    name.ends_with("tests.rs") || name.contains("/tests/") || name.ends_with("/sim.rs")
}

/// The log calls of a source, each from `tracing::` to the parenthesis that closes its macro
/// (parentheses inside string literals are not told apart: the log lines here have none that
/// would end a call early).
fn log_lines(src: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let mut rest = src;
    while let Some(i) = rest.find("tracing::") {
        let call = &rest[i..];
        let mut depth = 0usize;
        let mut end = call.len();
        for (j, c) in call.char_indices() {
            match c {
                '(' => depth += 1,
                ')' if depth == 1 => {
                    end = j + 1;
                    break;
                }
                ')' => depth = depth.saturating_sub(1),
                _ => {}
            }
        }
        out.extend([&call[..end]]);
        rest = &rest[i + 9..];
    }
    out
}

/// The value of each field named `name` in a log call (what follows `name = `), when `name` is
/// a whole word there.
fn field_values<'a>(call: &'a str, name: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let pat = format!("{name} = ");
    let mut at = 0;
    while let Some(i) = call[at..].find(&pat) {
        let start = at + i;
        let before = call[..start].chars().next_back();
        if !before.is_some_and(|c| c.is_alphanumeric() || c == '_' || c == '.') {
            out.push(call[start + pat.len()..].trim_start());
        }
        at = start + pat.len();
    }
    out
}

/// The names a `key = <name>.as_str()` field may use in the crate: bindings that hold a store
/// `Key`, whose segments hold only lowercase letters, digits, `-` and `_` (`volume_keys.rs`,
/// `service.rs`, `storage.rs` and `node_index.rs` as of now). Another receiver (an id from a node,
/// an object's field) is a new case: look at what it holds, then add it here.
const KEY_BINDINGS: [&str; 3] = ["at", "k", "key"];

/// Whether a logged `key` value (up to the next `,`) is `<binding>.as_str()` of a known `Key`
/// binding.
fn is_key_value(value: &str) -> bool {
    let v = value.split(',').next().unwrap_or_default().trim();
    v.strip_suffix(".as_str()")
        .is_some_and(|receiver| KEY_BINDINGS.contains(&receiver))
}

/// Whether a log field that names an object shows it safely (see the check below).
fn field_is_safe(field: &str, value: &str) -> bool {
    value.starts_with("?shown(")
        || (field == "key" && (value.starts_with('"') || is_key_value(value)))
}

/// No log line of the crate names an object's JSON or bytes; every field that names an object
/// (`id`, `ids`, `object`, `key`) shows it through `shown` (`?shown(..)`: bounded, quoted, not at
/// all with hidden characters), or is a store key (`.as_str()` of a `Key`, whose segments hold
/// only lowercase letters, digits, `-` and `_`) or a literal; and no message interpolates one
/// (`{id}`, `{key}`, `{object}`, or a `{}` filled by an argument). A source check: it sees the
/// field names and the expressions as written, not where a value came from.
#[test]
fn the_sync_side_logs_ids_only() {
    let mut fields = 0;
    for (name, src) in crate_sources() {
        if is_test(&name) {
            continue;
        }
        for call in log_lines(&src) {
            for word in ["json", "bytes"] {
                assert!(
                    !call.contains(word),
                    "{name}: a log line with {word}: {call}"
                );
            }
            for field in ["id", "ids", "object", "key"] {
                for value in field_values(call, field) {
                    assert!(
                        field_is_safe(field, value),
                        "{name}: {field} logged without `?shown`: {call}"
                    );
                    fields += 1;
                }
            }
            for interp in ["{id", "{key", "{object", "{}", "{:?}"] {
                assert!(
                    !call.contains(interp),
                    "{name}: a message that interpolates: {call}"
                );
            }
        }
    }
    assert!(
        fields > 5,
        "no id logged at all: the check looks at nothing"
    );
    // The check itself: what it must catch.
    for bad in [
        "tracing::warn!(id = %id, \"x\")",
        "tracing::warn!(n = 1,id = ?id, \"x\")",
        "tracing::warn!(object = ?o, \"x\")",
        "tracing::warn!(key = %k, \"x\")",
        // `.as_str()` of anything but a known `Key` binding.
        "tracing::warn!(key = rm.id.as_str(), \"x\")",
        "tracing::warn!(key = req.object.as_str(), \"x\")",
        "tracing::warn!(key = at.as_str().to_owned(), \"x\")",
    ] {
        let caught = ["id", "object", "key"]
            .iter()
            .any(|f| field_values(bad, f).iter().any(|v| !field_is_safe(f, v)));
        assert!(caught, "{bad}");
    }
    for good in [
        "tracing::warn!(key = at.as_str(), \"x\")",
        "tracing::warn!(key = k.as_str(), error = %e, \"x\")",
        "tracing::warn!(key = ?shown(e.key.as_str()), \"x\")",
    ] {
        assert!(
            field_values(good, "key")
                .iter()
                .all(|v| field_is_safe("key", v)),
            "{good}"
        );
    }
}

// ---------- fix round: refusals, permits, bounds, revisions, logs ----------

/// A stream that ends before its last page is a plain end: no refusal counted, the node not held
/// back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_that_ends_before_its_last_page_is_not_held_back() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let (tx, mut down) = mpsc::channel(SEND_QUEUE);
    let pages: Vec<Result<SyncUp, Status>> = vec![Ok(page(3, false))];
    tokio::spawn(run(
        fx.cx.clone(),
        caller("n1"),
        cert,
        tokio_stream::iter(pages),
        tx,
    ));
    let end = down.recv().await.unwrap().unwrap_err();
    assert_eq!(end.code(), tonic::Code::Cancelled);
    assert_eq!(Counters::get(&fx.index.counters().refused), 0);
    assert_eq!(fx.cx.limit.admit(node_uid("n1")), Ok(()), "not held back");
    fx.store.shutdown().await.unwrap();
}

/// Inventories held at once are bounded: past the bound a stream waits its turn, then ends with
/// a retry hint.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn inventories_at_once_are_bounded() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        inventories: Arc::new(Semaphore::new(0)),
        plan_wait: Duration::from_millis(200),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    let end = p.ended().await;
    assert_eq!(end.code(), tonic::Code::Unavailable);
    assert!(end.metadata().get("torngat-retry-after-ms").is_some());
    fx.store.shutdown().await.unwrap();
}

/// As many nodes as plans at once that do not read their answers hold no plan permit: one more is
/// compared at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_readers_do_not_block_another_node() {
    let fx = Fx::new().await;
    let cx = SyncCtx {
        plan_wait: Duration::from_secs(2),
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut slow = Vec::new();
    for i in 0..MAX_PLANS {
        let node = format!("s{i}");
        let cert = fx.node(&node).await;
        // More than the transport holds: its answer waits for the node.
        for k in 0..SEND_QUEUE + 4 {
            fx.put(&format!("{node}x{k}"), Some(&node)).await;
        }
        slow.push(Peer::open(&cx, &node, &cert, Synced::new()));
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    let cert = fx.node("n5").await;
    fx.put("fifth", Some("n5")).await;
    let mut p = Peer::open(&cx, "n5", &cert, Synced::new());
    assert_eq!(instance_puts(&p.compared().await), vec![id("fifth")]);
    drop(slow);
    fx.store.shutdown().await.unwrap();
}

/// A stream replaced while its answer waits for the node stops sending it at its next message.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_stream_stops_sending_its_answer_when_replaced() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let many = SEND_QUEUE * 3;
    for k in 0..many {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut old = Peer::open(&cx, "n1", &cert, Synced::new());
    // Until its answer waits for the node: the transport is full.
    let full = async {
        while old.down.len() < SEND_QUEUE {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(30), full)
        .await
        .expect("the old stream's transport fills");
    let mut new = Peer::open(&cx, "n1", &cert, Synced::new());
    assert_eq!(instance_puts(&new.compared().await).len(), many);
    // The old one: what it had handed over, one more at most, then its end.
    let mut got = 0;
    let end = loop {
        match old.down.recv().await {
            Some(Ok(_)) => got += 1,
            Some(Err(s)) => break s,
            None => panic!("ended without a status"),
        }
    };
    assert_eq!(end.code(), tonic::Code::Aborted);
    assert!(got <= SEND_QUEUE + 1, "{got} of {}", many + 4);
    // Both answers' shares went back (the replaced one's included).
    until(|| cx.answers.available_permits() == ANSWER_BUDGET_MIB as usize).await;
    fx.store.shutdown().await.unwrap();
}

/// A store without a history whose making was lost: a stream that finds none has it made, and so
/// does a replica that starts serving again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_history_is_made_again_by_a_stream_or_a_replica_serving_again() {
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        history_wait: Some(Duration::from_millis(300)),
        history_fails: true.into(),
        ..Default::default()
    });
    let fx = Fx::on(bare_store().await, faults.clone()).await;
    let cert = fx.node("n1").await;
    let hkey = keys::sync_history().unwrap();
    // The build's making is dropped.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(fx.store.get(&hkey).await.unwrap().is_none());
    faults
        .history_fails
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    assert!(
        fx.store.get(&hkey).await.unwrap().is_some(),
        "made for the stream"
    );
    // Lost again, while this replica does not serve; made when it serves again.
    faults
        .history_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    fx.store
        .delete(hkey.clone(), Precondition::None)
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(fx.store.get(&hkey).await.unwrap().is_none());
    faults.late.store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(timing.confirmed_for * 3).await;
    faults
        .history_fails
        .store(false, std::sync::atomic::Ordering::SeqCst);
    faults
        .late
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let made = async {
        while fx.store.get(&hkey).await.unwrap().is_none() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), made)
        .await
        .expect("made when serving again");
    fx.store.shutdown().await.unwrap();
}

/// A node that lists an object above the revision it would be sent at (as an earlier process
/// sent it: not above the index's revision, not below the object's own) keeps it: no fault, no
/// `Put`; the object's next change is sent above it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_higher_revision_an_earlier_process_could_have_sent_is_kept() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let rev = fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let history = p.synced.state().history().to_vec();
    // The index moves on (another node's change).
    let top = fx.put("other", Some("n2")).await;
    assert!(top > rev);
    assert!(fx.index.sync().await);
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].history = history;
        pages[0].held.push(Held {
            kind: Kind::Instance as i32,
            id: id("a"),
            revision: top,
        });
    });
    let msgs = p.compared().await;
    assert!(instance_puts(&msgs).is_empty(), "{msgs:?}");
    assert_eq!(Counters::get(&fx.index.counters().faults), 0);
    assert_eq!(Counters::get(&fx.index.counters().adopted), 1);
    let changed = fx.put("a", Some("n1")).await;
    match p.next().await.unwrap() {
        Msg::Put(put) => assert!(put.revision == changed && changed > top),
        m => panic!("{m:?}"),
    }
    fx.store.shutdown().await.unwrap();
}

/// The store's re-check of a stream's node (every `recheck`) ends it once the node's identity is
/// gone, also when the index does not see it (its changes lost here).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_store_re_check_ends_a_stream_of_a_revoked_node() {
    let faults = Arc::new(Faults::default());
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        recheck: Duration::from_millis(300),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    p.compared().await;
    faults.deaf.store(true, std::sync::atomic::Ordering::SeqCst);
    fx.store
        .delete(keys::node_identity(&n("n1")).unwrap(), Precondition::None)
        .await
        .unwrap();
    let started = std::time::Instant::now();
    assert_eq!(p.ended().await.code(), tonic::Code::PermissionDenied);
    assert!(started.elapsed() < Duration::from_secs(3));
    fx.store.shutdown().await.unwrap();
}

/// The rate limit remembers at most so many nodes: a new node makes those whose allowance is
/// full again forgotten; nodes that used theirs are kept (the bound is then exceeded: they are
/// enrolled nodes, at most the cluster's).
#[test]
fn the_rate_limit_forgets_nodes_whose_allowance_is_full() {
    let every = Duration::from_secs(10);
    let l = SyncLimit::with_max(1, every, Duration::from_secs(30), 2);
    let t = Instant::now();
    for x in ["a", "b"] {
        assert_eq!(l.admit_at(node_uid(x), t), Ok(()));
    }
    assert_eq!(l.admit_at(node_uid("c"), t), Ok(()));
    assert_eq!(l.remembered(), 3, "none to forget");
    assert_eq!(l.admit_at(node_uid("d"), t + every), Ok(()));
    assert_eq!(l.remembered(), 1, "full again: forgotten");
}

/// Ids from nodes are shown bounded, and not at all with hidden characters.
#[test]
fn ids_are_shown_bounded_and_without_hidden_characters() {
    assert_eq!(shown("abc"), "abc");
    assert_eq!(shown(&"x".repeat(200)), format!("{}...", "x".repeat(64)));
    assert_eq!(shown("a\u{202e}b"), "<not shown: hidden characters>");
    assert_eq!(shown("a\nb"), "<not shown: hidden characters>");
}

// ---------- second fix round ----------

/// The pages a test sends, and what the stream sends back.
type Raw = (
    mpsc::Sender<Result<SyncUp, Status>>,
    mpsc::Receiver<Result<SyncDown, Status>>,
);

/// A stream run with an upstream the test feeds page by page.
fn open_raw(cx: &SyncCtx, node: &str, cert: &[u8]) -> Raw {
    let (up, up_rx) = mpsc::channel(4);
    let (tx, down) = mpsc::channel(SEND_QUEUE);
    tokio::spawn(run(
        cx.clone(),
        caller(node),
        cert.to_vec(),
        tokio_stream::wrappers::ReceiverStream::new(up_rx),
        tx,
    ));
    (up, down)
}

/// How a stream ends (within 30 s), skipping its messages.
async fn end_of(down: &mut mpsc::Receiver<Result<SyncDown, Status>>) -> Option<Status> {
    loop {
        match tokio::time::timeout(Duration::from_secs(30), down.recv())
            .await
            .expect("an end")
        {
            Some(Ok(_)) => {}
            Some(Err(s)) => return Some(s),
            None => return None,
        }
    }
}

/// An answer's share is its size in MiB, rounded up, between one and the budget.
#[test]
fn an_answer_s_share_is_its_size_rounded_up() {
    assert_eq!(mib_of(0), 1);
    assert_eq!(mib_of(1 << 20), 1);
    assert_eq!(mib_of((1 << 20) + 1), 2);
    assert_eq!(mib_of(usize::MAX), ANSWER_BUDGET_MIB);
    let put = |json: usize| Change::Put {
        kind: Kind::Instance,
        id: "a".into(),
        revision: 1,
        json: vec![b'x'; json].into(),
    };
    // 64 bytes counted for each message, and the id; 64 more for the `Compared`.
    assert_eq!(answer_mib(&[]), 1);
    assert_eq!(answer_mib(&[put((1 << 20) - 129)]), 1);
    assert_eq!(answer_mib(&[put((1 << 20) - 128)]), 2);
    // A `Remove` counts its id too: 4,096 of ids of 256 bytes and 64 bytes each are 1.25 MiB.
    let remove = Change::Remove {
        kind: Kind::Instance,
        id: "x".repeat(256),
        revision: 1,
    };
    assert_eq!(answer_mib(&vec![remove.clone(); 4096]), 2);
    assert_eq!(answer_mib(&vec![remove; 3276]), 1);
}

/// The answers' budget: what fits is sent; one more waits its turn, then ends with a retry hint;
/// the share comes back when the slow stream ends, and a later stream is compared.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_answer_budget_holds_n_and_refuses_n_plus_one() {
    let fx = Fx::new().await;
    let cx = SyncCtx {
        answers: Arc::new(Semaphore::new(1)),
        plan_wait: Duration::from_millis(500),
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let slow = fx.node("s1").await;
    for k in 0..SEND_QUEUE + 4 {
        fx.put(&format!("s1x{k}"), Some("s1")).await;
    }
    let held = Peer::open(&cx, "s1", &slow, Synced::new());
    until(|| cx.answers.available_permits() == 0).await;
    let cert = fx.node("n2").await;
    let mut p = Peer::open(&cx, "n2", &cert, Synced::new());
    let end = p.ended().await;
    assert_eq!(end.code(), tonic::Code::Unavailable);
    assert!(end.metadata().get("torngat-retry-after-ms").is_some());
    drop(held);
    until(|| cx.answers.available_permits() == 1).await;
    let mut p = Peer::open(&cx, "n2", &cert, Synced::new());
    p.compared().await;
    fx.store.shutdown().await.unwrap();
}

/// An answer is built as it is sent, not whole: while a node that does not read holds it, the
/// objects not sent yet are held as the index's own bytes (shared, not copied), and at most what
/// the transport holds and the one being sent have been built. Once sent, it holds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_is_built_as_it_is_sent() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let many = SEND_QUEUE * 4;
    for k in 0..many {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    until(|| p.down.len() == SEND_QUEUE).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let shared = fx.index.shared_outside(&n("n1"));
    // In the transport: the `Start` and SEND_QUEUE - 1 `Put`s; one more built, waiting for room.
    assert!(
        many - shared <= SEND_QUEUE,
        "{} of {many} built while the node reads nothing",
        many - shared
    );
    assert_eq!(instance_puts(&p.compared().await).len(), many);
    until(|| fx.index.shared_outside(&n("n1")) == 0).await;
    fx.store.shutdown().await.unwrap();
}

/// An object changed while its answer waits for the node is sent as of the comparison's snapshot
/// (its revision and JSON then), and then updated by the change queued since, as when the answer
/// was built whole.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_object_changed_while_its_answer_is_sent_is_sent_as_of_the_snapshot() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let names: Vec<String> = (0..SEND_QUEUE * 3).map(|k| format!("x{k}")).collect();
    let mut before = BTreeMap::new();
    for name in &names {
        before.insert(id(name), fx.put(name, Some("n1")).await);
    }
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    until(|| p.down.len() == SEND_QUEUE).await;
    // Every object changes: a new revision, and other JSON.
    let mut after = BTreeMap::new();
    for name in &names {
        let mut v: serde_json::Value =
            serde_json::from_slice(&instance(name, Some("n1"), &[])).unwrap();
        v["spec"]["memory_mib"] = 128.into();
        let rev = fx
            .store
            .put(
                ikey(name),
                serde_json::to_vec(&v).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        after.insert(id(name), rev);
    }
    let memory = |p: &torngat_proto::v1::Put| {
        serde_json::from_slice::<serde_json::Value>(&p.json).unwrap()["spec"]["memory_mib"]
            .as_u64()
            .unwrap()
    };
    let mut sent = BTreeMap::new();
    for m in p.compared().await {
        if let Msg::Put(put) = m
            && put.kind == Kind::Instance as i32
        {
            assert_eq!(memory(&put), 64, "as of the snapshot");
            sent.insert(put.id, put.revision);
        }
    }
    assert_eq!(sent, before, "the snapshot's revisions");
    let mut changed = BTreeMap::new();
    while changed.len() < names.len() {
        match p.next().await.unwrap() {
            Msg::Put(put) => {
                assert_eq!(memory(&put), 128);
                changed.insert(put.id, put.revision);
            }
            m => panic!("{m:?}"),
        }
    }
    assert_eq!(changed, after, "then each change, queued since");
    for (i, rev) in &after {
        assert_eq!(
            p.synced.state().get(Kind::Instance, i).map(|o| o.revision),
            Some(*rev)
        );
    }
    fx.store.shutdown().await.unwrap();
}

/// Plans at once: [`MAX_PLANS`] streams hold a plan while their answers wait for their share; one
/// more reads its inventory and waits for a plan, sending nothing, and is compared once the
/// others' plans go back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn plans_at_once_hold_n_and_one_more_waits() {
    let fx = Fx::new().await;
    let cx = SyncCtx {
        answers: Arc::new(Semaphore::new(0)),
        plan_wait: Duration::from_secs(20),
        ..fx.cx.clone()
    };
    let mut planned = Vec::new();
    for i in 0..MAX_PLANS {
        let node = format!("p{i}");
        let cert = fx.node(&node).await;
        planned.push(Peer::open(&cx, &node, &cert, Synced::new()));
    }
    until(|| cx.plans.available_permits() == 0).await;
    let cert = fx.node("late").await;
    let mut late = Peer::open(&cx, "late", &cert, Synced::new());
    // Its inventory is read (the others gave theirs back once planned); it waits for a plan.
    until(|| cx.inventories.available_permits() == MAX_INVENTORIES - 1).await;
    late.quiet(Duration::from_millis(300)).await;
    assert_eq!(cx.plans.available_permits(), 0);
    cx.answers.add_permits(ANSWER_BUDGET_MIB as usize);
    for p in &mut planned {
        p.compared().await;
    }
    late.compared().await;
    fx.store.shutdown().await.unwrap();
}

/// An answer not taken within its deadline ends the stream, and its share goes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_not_taken_in_time_ends_the_stream() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    for k in 0..SEND_QUEUE + 4 {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    let cx = SyncCtx {
        answer_deadline: Duration::from_millis(500),
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    until(|| cx.answers.available_permits() < ANSWER_BUDGET_MIB as usize).await;
    until(|| cx.answers.available_permits() == ANSWER_BUDGET_MIB as usize).await;
    let mut got = 0;
    let end = loop {
        match p.down.recv().await {
            Some(Ok(_)) => got += 1,
            Some(Err(s)) => break Some(s),
            None => break None,
        }
    };
    assert!(got <= SEND_QUEUE, "{got}");
    assert!(end.is_none_or(|s| torngat_agent::synced::is_compare_again(&s)));
    fx.store.shutdown().await.unwrap();
}

/// Inventories held at once: eight nodes hold them, a ninth waits its turn, then ends; one that
/// ends early (or on a transport error) gives its turn back, and is not held back for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn eight_inventories_are_held_a_ninth_waits_and_ends_give_them_back() {
    let fx = Fx::new().await;
    let cx = SyncCtx {
        plan_wait: Duration::from_millis(500),
        page_idle: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut held = Vec::new();
    for i in 0..MAX_INVENTORIES {
        let node = format!("h{i}");
        let cert = fx.node(&node).await;
        let (up, down) = open_raw(&cx, &node, &cert);
        up.send(Ok(page(1, false))).await.unwrap();
        held.push((node, up, down));
    }
    until(|| cx.inventories.available_permits() == 0).await;
    let cert = fx.node("n9").await;
    let (_up, mut down) = open_raw(&cx, "n9", &cert);
    assert_eq!(
        end_of(&mut down).await.unwrap().code(),
        tonic::Code::Unavailable
    );
    // One ends before its last page, one on a transport error: their turns come back.
    let (node, up, mut down) = held.pop().unwrap();
    drop(up);
    assert_eq!(
        end_of(&mut down).await.unwrap().code(),
        tonic::Code::Cancelled
    );
    assert_eq!(cx.limit.admit(node_uid(&node)), Ok(()), "not held back");
    let (node, up, mut down) = held.pop().unwrap();
    up.send(Err(Status::internal("broken pipe"))).await.unwrap();
    assert_eq!(
        end_of(&mut down).await.unwrap().code(),
        tonic::Code::Internal
    );
    assert_eq!(cx.limit.admit(node_uid(&node)), Ok(()), "not held back");
    until(|| cx.inventories.available_permits() == 2).await;
    // The refused stream is answered before the node counts as not reading any more.
    until(|| !cx.reading.lock().unwrap().contains(&node_uid("n9"))).await;
    let mut p = Peer::open(&cx, "n9", &cert, Synced::new());
    p.compared().await;
    fx.store.shutdown().await.unwrap();
}

/// A node holds one inventory at a time: a second stream is refused while the first reads, and
/// that refusal neither ends the first nor resumes a hold-back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_reads_one_inventory_at_a_time() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        page_idle: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let (up, mut first) = open_raw(&cx, "n1", &cert);
    up.send(Ok(page(1, false))).await.unwrap();
    until(|| cx.reading.lock().unwrap().contains(&node_uid("n1"))).await;
    let (_up2, mut second) = open_raw(&cx, "n1", &cert);
    let end = end_of(&mut second).await.unwrap();
    assert_eq!(end.code(), tonic::Code::ResourceExhausted);
    assert!(end.metadata().get("torngat-retry-after-ms").is_some());
    // The first goes on.
    up.send(Ok(page(0, true))).await.unwrap();
    match tokio::time::timeout(Duration::from_secs(10), first.recv())
        .await
        .unwrap()
    {
        Some(Ok(d)) => assert!(matches!(d.msg, Some(Msg::Start(_)))),
        r => panic!("{r:?}"),
    }
    fx.store.shutdown().await.unwrap();
}

/// A node that sends no page within the idle time, or holds its turn past it and then goes, is
/// refused and held back.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_idle_or_held_inventory_is_refused() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        page_idle: Duration::from_millis(400),
        ..fx.cx.clone()
    };
    let (_up, mut down) = open_raw(&cx, "n1", &cert);
    assert_eq!(
        end_of(&mut down).await.unwrap().code(),
        tonic::Code::DeadlineExceeded
    );
    assert!(cx.limit.admit(node_uid("n1")).is_err(), "held back");
    let cert = fx.node("n2").await;
    let (up, mut down) = open_raw(&cx, "n2", &cert);
    for _ in 0..6 {
        up.send(Ok(page(1, false))).await.unwrap();
        tokio::time::sleep(Duration::from_millis(150)).await;
    }
    drop(up);
    assert_eq!(
        end_of(&mut down).await.unwrap().code(),
        tonic::Code::DeadlineExceeded
    );
    assert!(cx.limit.admit(node_uid("n2")).is_err(), "held back");
    assert_eq!(Counters::get(&fx.index.counters().refused), 2);
    fx.store.shutdown().await.unwrap();
}

// ---------- third review: rebuilds, leadership ----------

/// Replaces `a_record_stored_during_a_lag_still_sends_its_remove`: a delete whose change the
/// index's watch lost (it lags) is found by the rebuild, which compares what is placed on each
/// node with the new read: its `Remove` still reaches the node's open stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_during_a_lag_still_sends_its_remove() {
    use std::sync::atomic::Ordering::SeqCst;
    let faults = Arc::new(Faults::default());
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    // The delete's change is lost.
    faults.deaf.store(true, SeqCst);
    fx.delete("a").await;
    p.quiet(Duration::from_millis(300)).await;
    // The watch lags: the index is built again from a read without `a`.
    faults.deaf.store(false, SeqCst);
    faults.lagged.store(true, SeqCst);
    faults.wake.notify_one();
    // What the rebuild sends again first (the default image settings, at the read's revision),
    // then the `Remove`; `next` fails if nothing comes within 10 s.
    loop {
        match p.next().await.unwrap() {
            Msg::Remove(r) => {
                assert_eq!(r.id, id("a"));
                break;
            }
            Msg::Put(put) => assert_ne!(put.id, id("a"), "{put:?}"),
            m => panic!("{m:?}"),
        }
    }
    fx.store.shutdown().await.unwrap();
}

/// A node that holds more storage objects than the cap of entries of unknown kinds is still
/// compared, for its instances, while storage cannot be read: what it holds of storage is left
/// alone and not counted as unknown.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_with_many_storage_objects_is_compared_while_storage_cannot_be_read() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    // A node of this history (not after a restore: then it would not be compared, see
    // `a_rebase_is_refused_while_a_kind_of_the_node_cannot_be_read`).
    let mut first = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    first.compared().await;
    let synced = first.synced;
    fx.put("a", Some("n1")).await;
    // A pool that does not decode: storage cannot be read.
    fx.store
        .put(
            keys::storage_pool(&n("broken")).unwrap(),
            b"{}".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(fx.index.sync().await);
    // More volumes than the cap of entries of unknown kinds, in pages of 1,000.
    let volumes: Vec<Held> = (0..1_500u128)
        .map(|i| Held {
            kind: Kind::Volume as i32,
            id: uuid::Uuid::from_u128(0x5000 + i).to_string(),
            revision: 1,
        })
        .collect();
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, synced, |pages| {
        for chunk in volumes.chunks(1000) {
            pages.push(SyncUp {
                api_version: torngat_proto::API_VERSION.into(),
                held: chunk.to_vec(),
                last: false,
                history: Vec::new(),
                kinds: Vec::new(),
                ..Default::default()
            });
        }
        let n = pages.len();
        for (i, page) in pages.iter_mut().enumerate() {
            page.last = i + 1 == n;
        }
    });
    let msgs = p.compared().await;
    assert_eq!(instance_puts(&msgs), vec![id("a")]);
    assert!(
        !msgs.iter().any(|m| matches!(m, Msg::Remove(_))),
        "nothing of storage is removed"
    );
    assert_eq!(Counters::get(&fx.index.counters().refused), 0);
    assert_eq!(Counters::get(&fx.index.counters().unknown_kinds), 0);
    fx.store.shutdown().await.unwrap();
}

/// While the storage kinds cannot be read when a stream opens, the node keeps the storage objects
/// it holds, and the digests still agree: no "compare again" in a loop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn kinds_left_out_at_open_do_not_make_the_digests_differ() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    assert!(
        p.synced.lists().unwrap().storage.is_some(),
        "it holds storage"
    );
    // A pool that does not decode: storage cannot be read.
    fx.store
        .put(
            keys::storage_pool(&n("broken")).unwrap(),
            b"{}".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    p.compared().await;
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    p.quiet(Duration::from_millis(500)).await;
    assert_eq!(Counters::get(&fx.index.counters().compare_again), 0);
    fx.store.shutdown().await.unwrap();
}

/// An answer being sent stops when this controller is no longer the leader, and the stream ends
/// as every stream does then (`UNAVAILABLE`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_stops_when_leadership_is_lost() {
    use std::sync::atomic::Ordering::SeqCst;
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let many = SEND_QUEUE * 3;
    for k in 0..many {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    until(|| p.down.len() == SEND_QUEUE).await;
    faults.not_leader.store(true, SeqCst);
    until(|| matches!(fx.index.serving(), crate::node_index::View::Unavailable)).await;
    let mut got = 0;
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(30), p.down.recv())
            .await
            .expect("an end")
        {
            Some(Ok(_)) => got += 1,
            Some(Err(s)) => break s,
            None => panic!("ended without a status"),
        }
    };
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    assert!(got <= SEND_QUEUE + 1, "{got} of {}", many + 4);
    until(|| cx.answers.available_permits() == ANSWER_BUDGET_MIB as usize).await;
    fx.store.shutdown().await.unwrap();
}

// ---------- a stream that ends for lost leadership names the leader ----------

/// Faults for a controller whose leadership a test takes away (confirmations every 100 ms), and
/// whose view of who leads the test sets.
fn deposable() -> Arc<Faults> {
    Arc::new(Faults {
        timing: Some(quick(Duration::from_millis(300), Duration::from_secs(60))),
        ..Default::default()
    })
}

/// This replica sees `leading` as who leads from now on.
fn sees(faults: &Faults, leading: crate::leader::Leading) {
    *faults.leading.lock().unwrap() = Some(leading);
}

/// Another member leads, and its record is applied here: its control endpoint is known.
fn ctl_2() -> crate::leader::Leading {
    crate::leader::Leading::Other(crate::leader::Known {
        id: 2,
        node: Some(n("ctl-2")),
        control: Some("192.0.2.2:7443".parse().unwrap()),
        api: Some("192.0.2.2:8443".parse().unwrap()),
        join: Some("192.0.2.2:7444".parse().unwrap()),
    })
}

/// The hint a stream's end carries: the not-leader marker and the leader's control endpoint.
fn hint(end: &Status) -> (Option<&str>, Option<&str>) {
    let get = |k| end.metadata().get(k).map(|v| v.to_str().unwrap());
    (
        get(torngat_proto::leader::NOT_LEADER),
        get(torngat_proto::leader::LEADER_ADDRESS),
    )
}

/// Takes the leadership away (definitely) and waits until the index sees it.
async fn depose(fx: &Fx, faults: &Faults) {
    faults
        .not_leader
        .store(true, std::sync::atomic::Ordering::SeqCst);
    until(|| matches!(fx.index.serving(), crate::node_index::View::Unavailable)).await;
}

/// Q9 test 1: a served stream of a controller deposed while no leader is known yet waits for one;
/// known 200 ms later, the stream ends naming it, so the node dials it first.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ended_for_lost_leadership_waits_to_name_the_leader() {
    let faults = deposable();
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        naming_wait: Duration::from_secs(30),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    p.compared().await;
    sees(&faults, crate::leader::Leading::Nobody);
    depose(&fx, &faults).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    sees(&faults, ctl_2());
    let end = p.ended().await;
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    assert_eq!(hint(&end), (Some("1"), Some("192.0.2.2:7443")), "{end:?}");
    fx.store.shutdown().await.unwrap();
}

/// Q9 test 2: with no leader known for the whole bound (the store's longest election timeout by
/// default), the stream ends once the bound has passed, as it did before the wait: the marker,
/// no address.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_with_no_leader_to_name_ends_after_the_bound_without_one() {
    let faults = deposable();
    let fx = Fx::with(faults.clone()).await;
    // The store's `election_timeout_max`.
    assert_eq!(fx.cx.naming_wait, Duration::from_millis(1200));
    let cert = fx.node("n1").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    sees(&faults, crate::leader::Leading::Nobody);
    // Before the loss: the stream's wait starts after this.
    let lost = std::time::Instant::now();
    depose(&fx, &faults).await;
    let end = p.ended().await;
    let took = lost.elapsed();
    assert_eq!(hint(&end), (Some("1"), None), "{end:?}");
    assert!(took >= fx.cx.naming_wait, "ended after {took:?}");
    assert!(
        took < fx.cx.naming_wait + Duration::from_secs(5),
        "ended after {took:?}"
    );
    fx.store.shutdown().await.unwrap();
}

/// Q9 test 3: a controller that leads again during the wait (confirmed again, not only taking
/// itself for the leader) ends the stream at once, with the plain `UNAVAILABLE` of a controller
/// that may serve again (the node dials it again), not the refusal of one that does not lead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_waiting_to_name_the_leader_ends_at_once_when_this_replica_leads_again() {
    let faults = deposable();
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        naming_wait: Duration::from_secs(30),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    p.compared().await;
    sees(&faults, crate::leader::Leading::Nobody);
    depose(&fx, &faults).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    // Takes itself for the leader again, still told it does not lead: it waits on.
    sees(&faults, crate::leader::Leading::Me);
    p.quiet(Duration::from_millis(500)).await;
    // Confirmed again.
    let back = std::time::Instant::now();
    faults
        .not_leader
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let end = p.ended().await;
    assert!(
        back.elapsed() < Duration::from_secs(5),
        "{:?}",
        back.elapsed()
    );
    assert_eq!(end.code(), tonic::Code::Unavailable, "{end:?}");
    assert_eq!(hint(&end), (None, None), "{end:?}");
    fx.store.shutdown().await.unwrap();
}

/// Q9-4 (owner, 2026-12-10): a replica told definitely that it does not lead while its Raft state
/// still says it does (as while it hands the lead over) does not take itself for the leader: it
/// waits for a leader to name, and the stream ends naming it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_replica_told_it_does_not_lead_waits_to_name_the_leader_though_it_takes_itself_for_one() {
    let faults = deposable();
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        naming_wait: Duration::from_secs(30),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    p.compared().await;
    sees(&faults, crate::leader::Leading::Me);
    depose(&fx, &faults).await;
    p.quiet(Duration::from_millis(200)).await;
    sees(&faults, ctl_2());
    let end = p.ended().await;
    assert_eq!(hint(&end), (Some("1"), Some("192.0.2.2:7443")), "{end:?}");
    fx.store.shutdown().await.unwrap();
}

/// Q9 test 4: an answer cut by the loss gives its share of the answers' budget back before the
/// stream waits for a leader to name: the budget is whole while the stream still waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_cut_by_lost_leadership_gives_its_budget_back_before_the_wait() {
    let faults = deposable();
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    for k in 0..SEND_QUEUE * 3 {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        naming_wait: Duration::from_secs(30),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    until(|| p.down.len() == SEND_QUEUE).await;
    assert!(cx.answers.available_permits() < ANSWER_BUDGET_MIB as usize);
    sees(&faults, crate::leader::Leading::Nobody);
    depose(&fx, &faults).await;
    // The node takes what was queued; the stream then sees the loss, and waits.
    while let Ok(m) = tokio::time::timeout(Duration::from_secs(1), p.down.recv()).await {
        assert!(
            matches!(m, Some(Ok(_))),
            "ended before a leader is known: {m:?}"
        );
    }
    until(|| cx.answers.available_permits() == ANSWER_BUDGET_MIB as usize).await;
    assert!(p.down.is_empty(), "still waiting for a leader to name");
    sees(&faults, ctl_2());
    let end = p.ended().await;
    assert_eq!(hint(&end), (Some("1"), Some("192.0.2.2:7443")), "{end:?}");
    fx.store.shutdown().await.unwrap();
}

/// Q9 test 5: every stream of a deposed controller ends with the same hint, after one wait for a
/// leader to name shared by them all, not one each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_stream_ends_naming_the_leader_after_one_shared_wait() {
    const STREAMS: usize = 50;
    let faults = deposable();
    let fx = Fx::with(faults.clone()).await;
    let cx = SyncCtx {
        naming_wait: Duration::from_secs(30),
        ..fx.cx.clone()
    };
    let mut peers = Vec::new();
    for k in 0..STREAMS {
        let node = format!("n{k}");
        let cert = fx.node(&node).await;
        let mut p = Peer::open(&cx, &node, &cert, Synced::new());
        p.compared().await;
        peers.push(p);
    }
    sees(&faults, crate::leader::Leading::Nobody);
    depose(&fx, &faults).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    sees(&faults, ctl_2());
    for p in &mut peers {
        let end = p.ended().await;
        assert_eq!(
            hint(&end),
            (Some("1"), Some("192.0.2.2:7443")),
            "{}: {end:?}",
            p.node
        );
    }
    assert_eq!(
        faults.namings.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "one wait for every stream"
    );
    fx.store.shutdown().await.unwrap();
}

/// A wait for a leader to name ends when the store closes (the controller stops, within its 1 s
/// grace): the stream ends then with what is known, not at the bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wait_to_name_the_leader_ends_when_the_store_closes() {
    let faults = deposable();
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let cx = SyncCtx {
        naming_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    p.compared().await;
    sees(&faults, crate::leader::Leading::Nobody);
    depose(&fx, &faults).await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    let closed = std::time::Instant::now();
    fx.store.shutdown().await.unwrap();
    let end = p.ended().await;
    assert!(
        closed.elapsed() < Duration::from_secs(5),
        "{:?}",
        closed.elapsed()
    );
    assert_eq!(hint(&end), (Some("1"), None), "{end:?}");
}
/// An answer being sent stops when its node's identity no longer admits its certificate (the node
/// was revoked): the stream ends with the refusal, not at the answer's deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_stops_when_its_node_is_revoked() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let many = SEND_QUEUE * 3;
    for k in 0..many {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    until(|| p.down.len() == SEND_QUEUE).await;
    fx.store
        .delete(keys::node_identity(&n("n1")).unwrap(), Precondition::None)
        .await
        .unwrap();
    assert!(fx.index.sync().await);
    let mut got = 0;
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(30), p.down.recv())
            .await
            .expect("an end")
        {
            Some(Ok(_)) => got += 1,
            Some(Err(s)) => break s,
            None => panic!("ended without a status"),
        }
    };
    assert_eq!(end.code(), tonic::Code::PermissionDenied, "{end:?}");
    assert!(got <= SEND_QUEUE + 1, "{got} of {}", many + 4);
    until(|| cx.answers.available_permits() == ANSWER_BUDGET_MIB as usize).await;
    fx.store.shutdown().await.unwrap();
}

/// An answer being sent stops once its node's certificate has expired (checked with the node's
/// identity before each message): the stream ends `UNAUTHENTICATED`, not at the answer's
/// deadline. The certificate lasts 2 s; the node reads a message every 200 ms.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_stops_when_its_certificate_expires() {
    let fx = Fx::new().await;
    fx.node("n1").await;
    // The slow setup comes first; the short certificate is issued just before the stream opens,
    // so its 1 to 2 s do not depend on how long the setup took.
    let many = SEND_QUEUE * 4;
    for k in 0..many {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    // Another key for n1, with a certificate of 2 s (whole seconds, as X.509 holds them).
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    let now = time::OffsetDateTime::now_utc();
    let now = now - time::Duration::nanoseconds(now.nanosecond().into());
    let v = torngat_pki::Validity::starting(now, time::Duration::seconds(2));
    let issued = fx.ca.sign_node_csr_with(&csr, &n("n1"), v).unwrap();
    let identity = issued
        .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
        .unwrap();
    fx.store
        .put(
            keys::node_identity(&n("n1")).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(fx.index.sync().await);
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let started = std::time::Instant::now();
    let mut p = Peer::open(&cx, "n1", &issued.cert_der, Synced::new());
    let mut got = 0;
    let end = loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        match tokio::time::timeout(Duration::from_secs(30), p.down.recv())
            .await
            .expect("an end")
        {
            Some(Ok(_)) => got += 1,
            Some(Err(s)) => break s,
            None => panic!("ended without a status"),
        }
    };
    assert_eq!(end.code(), tonic::Code::Unauthenticated, "{end:?}");
    // It ended during the answer, not before the stream opened.
    assert!(got > 0, "no message of the answer before the end");
    assert!(got < many, "{got} of {many}: stopped before its end");
    assert!(started.elapsed() < Duration::from_secs(20));
    fx.store.shutdown().await.unwrap();
}

/// A stream ended (here: to compare again, as every stream is when the history changes) while
/// its answer waits for this controller to be confirmed as leader ends at once and gives its
/// share of the answers' budget back, not at the answer's deadline. (A newer stream cannot
/// replace it then: a stream opens only while the controller serves.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ended_while_its_answer_waits_for_leadership_ends_at_once() {
    use std::sync::atomic::Ordering::SeqCst;
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    for k in 0..SEND_QUEUE * 3 {
        fx.put(&format!("x{k}"), Some("n1")).await;
    }
    let cx = SyncCtx {
        send_wait: Duration::from_secs(60),
        ..fx.cx.clone()
    };
    let mut p = Peer::open(&cx, "n1", &cert, Synced::new());
    until(|| p.down.len() == SEND_QUEUE).await;
    // Not confirmed lately: the answer waits once the transport has room again.
    faults.late.store(true, SeqCst);
    until(|| matches!(fx.index.serving(), crate::node_index::View::Wait)).await;
    for _ in 0..SEND_QUEUE {
        p.down.recv().await.unwrap().unwrap();
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(p.down.len() <= 1, "the answer waits");
    assert!(cx.answers.available_permits() < ANSWER_BUDGET_MIB as usize);
    // Every stream is to compare again.
    fx.store
        .put(
            keys::sync_history().unwrap(),
            b"{}".to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    let end = loop {
        match tokio::time::timeout(Duration::from_secs(5), p.down.recv())
            .await
            .expect("ends at once, not at the answer's deadline")
        {
            Some(Ok(_)) => {}
            Some(Err(s)) => break s,
            None => panic!("ended without a status"),
        }
    };
    assert!(torngat_agent::synced::is_compare_again(&end), "{end:?}");
    until(|| cx.answers.available_permits() == ANSWER_BUDGET_MIB as usize).await;
    faults.late.store(false, SeqCst);
    fx.store.shutdown().await.unwrap();
}

// ---------- one rule at every comparison ----------

/// Replaces `a_rebase_records_nothing`: after a restore (a rebase: the node's history is not the
/// store's), what the restored store does not want on the node is removed like at any other
/// comparison; the node no longer stops it and keeps it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebase_removes_what_the_restored_store_does_not_want() {
    let other = Fx::new().await;
    let c = other.node("n1").await;
    other.put("a", Some("n1")).await;
    other.put("b", Some("n1")).await;
    let mut p = Peer::open(&other.cx, "n1", &c, Synced::new());
    p.compared().await;
    let synced = p.synced;
    other.store.shutdown().await.unwrap();
    // Another store (another history): the node's `a` is unknown there, `b` is wanted.
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("b", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Remove(r) if r.id == id("a")))
    );
    assert_eq!(
        instance_puts(&msgs),
        vec![id("b")],
        "sent again in a rebase"
    );
    assert_eq!(p.instances(), BTreeSet::from([id("b")]));
    fx.store.shutdown().await.unwrap();
}

/// A node whose first comparison was cut (it holds objects, and no history yet) is compared as a
/// rebase: what it holds may be of a history the store no longer has (a restore since). The
/// wanted object it holds at a revision above the restored store's is sent again, and the node
/// takes it, instead of being left at its old revision (a fault, for good). A node that holds
/// nothing (a restarted agent) is no rebase.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_whose_first_comparison_was_cut_is_compared_as_a_rebase() {
    let other = Fx::new().await;
    let c = other.node("n1").await;
    // High revisions in that history.
    for k in 0..20 {
        other.put(&format!("z{k}"), None).await;
    }
    other.put("a", Some("n1")).await;
    let mut p = Peer::open(&other.cx, "n1", &c, Synced::new());
    // Its first comparison is cut after the `Put` of `a`.
    loop {
        if let Msg::Put(put) = p.next().await.unwrap()
            && put.id == id("a")
        {
            break;
        }
    }
    let synced = p.synced;
    assert!(synced.state().history().is_empty(), "no history yet");
    other.store.shutdown().await.unwrap();
    // The restored store (another history), with `a` at a lower revision.
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    let msgs = p.compared().await;
    assert_eq!(instance_puts(&msgs), vec![id("a")], "sent again: {msgs:?}");
    assert_eq!(Counters::get(&fx.index.counters().faults), 0);
    // A node that holds nothing and has no history is compared as usual (not a rebase): it is
    // sent what it lacks, as any.
    let c2 = fx.node("n2").await;
    let mut p2 = Peer::open(&fx.cx, "n2", &c2, Synced::new());
    p2.compared().await;
    fx.store.shutdown().await.unwrap();
}

/// After a restore, a node is not compared while a kind it declared cannot be read (here
/// storage: a pool that does not decode): what it holds of that kind belongs to the replaced
/// history and would stay once it took the new one. Refused with `INTERNAL`, nothing on the node
/// changes (it keeps its old history and everything it holds). Once storage can be read, the
/// rebase removes and puts as usual, and the digests agree.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebase_is_refused_while_a_kind_of_the_node_cannot_be_read() {
    let other = Fx::new().await;
    let c = other.node("n1").await;
    other.put("a", Some("n1")).await;
    let mut p = Peer::open(&other.cx, "n1", &c, Synced::new());
    p.compared().await;
    let synced = p.synced;
    other.store.shutdown().await.unwrap();
    let before: Vec<(Kind, String, u64)> = synced
        .state()
        .iter()
        .map(|(k, id, o)| (k, id.to_owned(), o.revision))
        .collect();
    assert!(
        before.iter().any(|(k, _, _)| *k == Kind::ImageSettings),
        "it holds storage"
    );
    let history = synced.state().history().to_vec();
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("b", Some("n1")).await;
    let broken = keys::storage_pool(&n("broken")).unwrap();
    fx.store
        .put(broken.clone(), b"{}".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    match p.next().await {
        Err(Some(s)) => assert_eq!(s.code(), tonic::Code::Internal, "{s:?}"),
        m => panic!("{m:?}"),
    }
    let after: Vec<(Kind, String, u64)> = p
        .synced
        .state()
        .iter()
        .map(|(k, id, o)| (k, id.to_owned(), o.revision))
        .collect();
    assert_eq!(after, before, "nothing changed on the node");
    assert_eq!(p.synced.state().history(), history.as_slice());
    assert_eq!(p.synced.lists(), None, "its handlers get nothing");
    // Readable again: the rebase as usual.
    fx.store.delete(broken, Precondition::None).await.unwrap();
    assert!(fx.index.sync().await);
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Remove(r) if r.id == id("a")))
    );
    assert_eq!(instance_puts(&msgs), vec![id("b")]);
    assert_eq!(p.instances(), BTreeSet::from([id("b")]));
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    p.quiet(Duration::from_millis(300)).await;
    assert_eq!(Counters::get(&fx.index.counters().compare_again), 0);
    fx.store.shutdown().await.unwrap();
}

/// Replaces `an_instance_placed_during_the_comparison_is_not_recorded`: one snapshot, and no
/// stop and start. An instance placed on the node after the comparison's snapshot was taken (the
/// node lists it, the snapshot does not want it) is not removed by the answer: it is wanted when
/// the answer is made, and its `Put` follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_placed_during_the_comparison_is_not_removed() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", None).await;
    assert!(fx.index.sync().await);
    let inventory = vec![Held {
        kind: Kind::Instance as i32,
        id: id("a"),
        revision: 1,
    }];
    let (tx, _rx) = mpsc::channel(SEND_QUEUE);
    let kinds = [Kind::Instance as i32];
    let opened = fx
        .index
        .open_stream(
            &caller("n1"),
            &cert,
            (&[], &kinds),
            &inventory,
            tx.downgrade(),
        )
        .unwrap();
    assert!(!opened.wanted.contains_key(&(Kind::Instance, id("a"))));
    // Placed here before the answer is made.
    let rev = fx.put("a", Some("n1")).await;
    assert!(fx.index.sync().await);
    let plan = crate::sync_plan::plan(
        &opened.wanted,
        &inventory,
        &opened.declared,
        opened.compared,
    )
    .unwrap();
    assert!(
        plan.messages
            .iter()
            .any(|m| matches!(m, Change::Remove { id: r, .. } if *r == id("a"))),
        "the snapshot does not want it"
    );
    let answer = fx
        .index
        .answer(
            &n("n1"),
            opened.stream,
            &inventory,
            plan,
            false,
            opened.compared,
        )
        .unwrap()
        .collect::<Vec<_>>();
    assert!(
        !answer
            .iter()
            .any(|d| matches!(&d.msg, Some(Msg::Remove(_)))),
        "{answer:?}"
    );
    match fx.index.take(&n("n1"), opened.stream) {
        crate::node_index::Take::Msg(d) => {
            assert!(matches!(d.msg, Some(Msg::Put(p)) if p.id == id("a") && p.revision == rev));
        }
        t => panic!("{t:?}"),
    }
    fx.store.shutdown().await.unwrap();
}

/// In a rebase the same race keeps the `Remove`: the node may hold the object at a revision of
/// the old history above the one the restored store sends it at. Without the `Remove`, the node
/// would refuse that `Put` once the rebase is over (stale), and every later comparison would
/// leave the object on it at the old revision. With it, the object is dropped, then put again
/// at the restored store's revision.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_a_rebase_an_instance_placed_during_the_comparison_is_removed_then_put_again() {
    use torngat_proto::v1::{Compared, Put, Start};
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", None).await;
    assert!(fx.index.sync().await);
    // The node holds `a` at a high revision of another (older) history.
    let old = vec![9u8; 16];
    let mut node = Synced::new();
    node.open();
    for (seq, msg) in [
        Msg::Start(Start {
            history: old.clone(),
            stream: 1,
            ..Default::default()
        }),
        Msg::Put(Put {
            kind: Kind::Instance as i32,
            id: id("a"),
            revision: 1_000_000,
            json: b"{}".to_vec(),
        }),
        Msg::Compared(Compared {
            revision: 1_000_000,
        }),
    ]
    .into_iter()
    .enumerate()
    {
        node.apply(SyncDown {
            seq: seq as u64 + 1,
            msg: Some(msg),
        })
        .unwrap();
    }
    let inventory: Vec<Held> = node.open().into_iter().flat_map(|p| p.held).collect();
    let (tx, _rx) = mpsc::channel(SEND_QUEUE);
    let kinds = [Kind::Instance as i32];
    let opened = fx
        .index
        .open_stream(
            &caller("n1"),
            &cert,
            (&old, &kinds),
            &inventory,
            tx.downgrade(),
        )
        .unwrap();
    assert!(opened.declared.rebase);
    // Placed here before the answer is made.
    let rev = fx.put("a", Some("n1")).await;
    assert!(rev < 1_000_000);
    assert!(fx.index.sync().await);
    let plan = crate::sync_plan::plan(
        &opened.wanted,
        &inventory,
        &opened.declared,
        opened.compared,
    )
    .unwrap();
    let answer = fx
        .index
        .answer(
            &n("n1"),
            opened.stream,
            &inventory,
            plan,
            opened.declared.rebase,
            opened.compared,
        )
        .unwrap()
        .collect::<Vec<_>>();
    assert!(
        answer
            .iter()
            .any(|d| matches!(&d.msg, Some(Msg::Remove(r)) if r.id == id("a"))),
        "{answer:?}"
    );
    for d in std::iter::once(opened.start).chain(answer) {
        node.apply(d).expect("the node takes the answer");
    }
    match fx.index.take(&n("n1"), opened.stream) {
        crate::node_index::Take::Msg(d) => {
            node.apply(d)
                .expect("the node takes the Put after the rebase");
        }
        t => panic!("{t:?}"),
    }
    assert_eq!(
        node.state()
            .get(Kind::Instance, &id("a"))
            .map(|o| o.revision),
        Some(rev)
    );
    // The digests agree afterwards: no comparison is ordered; one that differs would be.
    fx.index.heartbeat_sync(&n("n1"), &node.heartbeats()());
    assert_eq!(Counters::get(&fx.index.counters().compare_again), 0);
    let differs = torngat_proto::v1::HeartbeatRequest {
        digest: vec![0xee; 16],
        ..node.heartbeats()()
    };
    fx.index.heartbeat_sync(&n("n1"), &differs);
    assert_eq!(
        Counters::get(&fx.index.counters().compare_again),
        1,
        "the check looks at this stream"
    );
    fx.store.shutdown().await.unwrap();
}
/// Replaces `a_node_listing_unknown_ids_fills_only_its_own_bound`: there is no bound of records
/// per node any more. A node cannot cause anything on another node: one that lists objects it
/// does not hold (thousands of ids, and another node's instance) gets a `Remove` for each in its
/// own answer, which changes nothing on it; a heartbeat it sends with the other node's stream
/// number counts for nothing; the other node's stream gets no message, and it keeps its instance.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_cannot_cause_anything_on_another_node() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let c2 = fx.node("n2").await;
    fx.put("b", Some("n2")).await;
    let mut p2 = Peer::open(&fx.cx, "n2", &c2, Synced::new());
    p2.compared().await;
    assert_eq!(p2.instances(), BTreeSet::from([id("b")]));
    let mut listed: Vec<String> = (0..1999).map(|i| id(&format!("ghost-{i}"))).collect();
    listed.push(id("b"));
    let lie = listed.clone();
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        // In pages of 1000, the most a page holds.
        for chunk in lie.chunks(1000) {
            pages.push(SyncUp {
                api_version: torngat_proto::API_VERSION.into(),
                held: chunk
                    .iter()
                    .map(|g| Held {
                        kind: Kind::Instance as i32,
                        id: g.clone(),
                        revision: 1,
                    })
                    .collect(),
                last: false,
                history: Vec::new(),
                kinds: Vec::new(),
                ..Default::default()
            });
        }
        for (i, page) in pages.iter_mut().enumerate() {
            page.last = i == 2;
        }
    });
    let msgs = p.compared().await;
    let removes = msgs.iter().filter(|m| matches!(m, Msg::Remove(_))).count();
    assert_eq!(removes, listed.len(), "one each, in its own answer");
    assert!(p.instances().is_empty(), "it holds no instance");
    // Its heartbeat, with the other node's stream number and a digest that differs.
    fx.index.heartbeat_sync(
        &n("n1"),
        &torngat_proto::v1::HeartbeatRequest {
            digest: vec![0xee; 16],
            ..p2.beat()
        },
    );
    p2.quiet(Duration::from_millis(500)).await;
    assert_eq!(p2.instances(), BTreeSet::from([id("b")]));
    assert_eq!(Counters::get(&fx.index.counters().compare_again), 0);
    fx.store.shutdown().await.unwrap();
}

//! The `Sync` stream end to end inside the controller: a real store and node index, the stream
//! task as the service runs it, and the node's own state machine (`torngat_agent::Synced`) on the
//! other side, which refuses anything out of order, stale or malformed (every message here is
//! applied with `expect`).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;
use std::sync::Arc;

use tempfile::TempDir;
use tokio::sync::mpsc;
use torngat_agent::Synced;
use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{Kind, remove::Reason};
use torngat_store::{Precondition, Store};

use super::*;
use crate::keys;
use crate::node_index::tests::{
    bare_store, enrolled, ikey, instance, instance_uid as id, n, node_uid, quick, store,
};

/// The key of the record of `name`'s removal from the node `node` (as [`enrolled`] made it).
fn rkey(node: &str, name: &str) -> torngat_store::Key {
    keys::removal(node_uid(node), "instance", &id(name)).unwrap()
}
use crate::node_index::{Faults, NodeIndex};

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
        let cx = SyncCtx::new(index.clone(), store.clone());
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

    async fn delete(&self, name: &str) {
        self.store
            .delete(ikey(name), Precondition::None)
            .await
            .unwrap();
    }

    async fn record(&self, node: &str, name: &str) -> Option<u64> {
        self.store
            .get(&rkey(node, name))
            .await
            .unwrap()
            .map(|v| v.revision)
    }

    /// Waits until the record of `name`'s removal from `node` is there (`true`) or gone.
    async fn until_record(&self, node: &str, name: &str, there: bool) -> Option<u64> {
        for _ in 0..200 {
            let r = self.record(node, name).await;
            if r.is_some() == there {
                return r;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        panic!(
            "the record of {name} on {node} is still {}",
            if there { "absent" } else { "there" }
        );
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
            n(node),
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
            .filter(|(k, _, o)| {
                *k == Kind::Instance && o.standing == torngat_agent::sync::Standing::Wanted
            })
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
                removing: false,
            })
            .collect(),
        last,
        ..Default::default()
    }
}

async fn read(pages: Vec<SyncUp>) -> Result<(First, Vec<Held>), NotTaken> {
    let mut up = tokio_stream::iter(pages.into_iter().map(Ok));
    read_inventory(&mut up, Duration::from_secs(60)).await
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
        n("n1"),
        cert,
        tokio_stream::pending::<Result<SyncUp, Status>>(),
        tx,
    ));
    let end = down.recv().await.unwrap().unwrap_err();
    assert_eq!(end.code(), tonic::Code::DeadlineExceeded);
    assert!(cx.limit.admit(&n("n1")).is_err(), "held back");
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
    let (a, b) = (n("a"), n("b"));
    for _ in 0..3 {
        assert_eq!(l.admit_at(&a, t), Ok(()));
    }
    assert_eq!(l.admit_at(&a, t), Err(every));
    assert_eq!(l.admit_at(&b, t), Ok(()), "another node");
    assert_eq!(l.admit_at(&a, t + every), Ok(()), "one more per period");
    assert!(l.admit_at(&a, t + every).is_err());
    l.penalize_at(&a, t + every * 5);
    assert_eq!(
        l.admit_at(&a, t + every * 5),
        Err(Duration::from_secs(30)),
        "a refused inventory holds it back"
    );
    assert_eq!(l.admit_at(&a, t + every * 9), Ok(()));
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

/// A delete is written as a removal record, and the node gets a `Remove` at the record's own
/// revision, never computed from a difference.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_is_a_remove_from_its_stored_record() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    fx.delete("a").await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    match p.next().await.unwrap() {
        Msg::Remove(r) => {
            assert_eq!((r.id, r.revision), (id("a"), rec));
            assert_eq!(r.reason, Reason::Deleted as i32);
        }
        m => panic!("{m:?}"),
    }
    assert!(p.instances().is_empty());
    assert_eq!(p.synced.removing().len(), 1);
    fx.store.shutdown().await.unwrap();
}

/// A node away when its instance is deleted gets the `Remove` at its next comparison.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_while_away_is_removed_at_the_next_comparison() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let synced = p.synced;
    drop(p.down);
    fx.delete("a").await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Remove(r) if r.id == id("a") && r.revision == rec)),
        "{msgs:?}"
    );
    fx.store.shutdown().await.unwrap();
}

/// What a node lists and the controller has no record of is unclaimed: kept, never removed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_object_without_a_record_is_unclaimed_and_kept() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let stray = id("stray");
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].held.push(Held {
            kind: Kind::Instance as i32,
            id: stray.clone(),
            revision: 3,
            removing: false,
        });
    });
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Unknown(u) if u.id == stray))
    );
    assert!(!msgs.iter().any(|m| matches!(m, Msg::Remove(_))));
    assert_eq!(fx.index.unclaimed(&n("n1")), vec![(Kind::Instance, stray)]);
    assert_eq!(Counters::get(&fx.index.counters().unclaimed), 1);
    fx.store.shutdown().await.unwrap();
}

/// A move is a `Put` on the new node and a `Remove` (moved) on the old one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_is_a_put_there_and_a_moved_remove_here() {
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
        Msg::Remove(r) => assert_eq!((r.id, r.reason), (id("a"), Reason::Moved as i32)),
        m => panic!("{m:?}"),
    }
    fx.store.shutdown().await.unwrap();
}

/// A record goes only once the node's trusted cursor passed it and the node no longer holds the
/// object: its own report of that very removal (not of another revision), or an inventory that
/// does not list it. A heartbeat alone, or one of another stream, removes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_goes_once_the_node_no_longer_holds_the_object() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    fx.delete("a").await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    assert!(matches!(p.next().await.unwrap(), Msg::Remove(_)));
    let hb = p.beat();
    assert!(hb.cursor >= rec);
    fx.index.heartbeat_sync(&n("n1"), &hb);
    let other = torngat_proto::v1::HeartbeatRequest {
        stream: hb.stream + 1,
        ..hb.clone()
    };
    fx.index.heartbeat_sync(&n("n1"), &other);
    // A report of another revision, or of another node, counts for nothing.
    assert!(
        fx.index
            .report_removed(&n("n1"), (Kind::Instance, id("a")), rec - 1)
    );
    assert!(
        fx.index
            .report_removed(&n("n2"), (Kind::Instance, id("a")), rec)
    );
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fx.record("n1", "a").await,
        Some(rec),
        "still held by the node"
    );
    // Its own report of that removal: the record goes.
    p.synced.removed(Kind::Instance, &id("a"), rec);
    assert!(
        fx.index
            .report_removed(&n("n1"), (Kind::Instance, id("a")), rec)
    );
    fx.until_record("n1", "a", false).await;
    assert_eq!(Counters::get(&fx.index.counters().records_pruned), 1);
    fx.store.shutdown().await.unwrap();
}

/// A record of an object the node never held goes once its cursor passed it; with a cursor that
/// is not trusted (before `Compared`, or of another stream) it stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_of_an_object_never_held_goes_with_a_trusted_cursor() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    fx.delete("a").await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    // Before its comparison: a heartbeat with any cursor removes nothing.
    match p.next().await.unwrap() {
        Msg::Start(s) => fx.index.heartbeat_sync(
            &n("n1"),
            &torngat_proto::v1::HeartbeatRequest {
                stream: s.stream,
                seq: 1,
                cursor: u64::MAX,
                digest: Vec::new(),
            },
        ),
        m => panic!("{m:?}"),
    }
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(fx.record("n1", "a").await, Some(rec));
    p.compared().await;
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    fx.until_record("n1", "a", false).await;
    fx.store.shutdown().await.unwrap();
}

/// An object that comes back to a node while the record of its removal exists: the record goes,
/// no `Remove` is sent, and the `Put` is newer than the record (the node takes it).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_is_dropped_when_the_object_comes_back() {
    let fx = Fx::new().await;
    let (c1, c2) = (fx.node("n1").await, fx.node("n2").await);
    fx.put("a", Some("n1")).await;
    let mut p1 = Peer::open(&fx.cx, "n1", &c1, Synced::new());
    p1.compared().await;
    fx.put("a", Some("n2")).await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    assert!(matches!(p1.next().await.unwrap(), Msg::Remove(_)));
    fx.put("a", Some("n1")).await;
    match p1.next().await.unwrap() {
        Msg::Put(put) => assert!(put.revision > rec, "{} > {rec}", put.revision),
        m => panic!("{m:?}"),
    }
    fx.until_record("n1", "a", false).await;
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

// ---------- kinds and faults ----------

/// Only the kinds a node declares are planned, sent and digested; a node that declares none gets
/// only `Start` and `Compared`; the record of an undeclared kind is never pruned by its cursor.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_declared_kinds_are_sent_and_pruned() {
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
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        fx.record("n1", "a").await,
        Some(rec),
        "not pruned for an undeclared kind"
    );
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
            removing: false,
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
            removing: false,
        });
    });
    let msgs = p.compared().await;
    assert_eq!(instance_puts(&msgs), vec![id("a")]);
    assert_eq!(Counters::get(&fx.index.counters().faults), 0);
    fx.store.shutdown().await.unwrap();
}

// ---------- the history, leadership ----------

/// The history is made once; records of another history are deleted, never used; a store left
/// without one gets one from the index; a new history (a restore) ends every stream, and the
/// node's next stream is a rebase.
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
        !crate::sync_records::ensure_history(&fx.store)
            .await
            .unwrap(),
        "only once"
    );
    // A record of another history: never used, deleted.
    let other = rkey("n1", "z");
    fx.store
        .put(
            other.clone(),
            crate::sync_records::encode_record(
                Reason::Deleted,
                &[1; 16],
                crate::sync_records::Origin::Departure,
            )
            .unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let gone = async {
        while fx.store.get(&other).await.unwrap().is_some() {
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), gone)
        .await
        .unwrap();
    p.quiet(Duration::from_millis(200)).await;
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
    crate::sync_records::replace_history(&fx.store)
        .await
        .unwrap();
    assert!(torngat_agent::synced::is_compare_again(&p.ended().await));
    fx.store.shutdown().await.unwrap();
}

/// Removal records are written only while this controller serves as the confirmed leader: a
/// delete seen while it is not confirmed gets its record once it is again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_are_written_only_while_serving() {
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    faults.late.store(true, std::sync::atomic::Ordering::SeqCst);
    tokio::time::sleep(timing.confirmed_for * 3).await;
    fx.delete("a").await;
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert_eq!(fx.record("n1", "a").await, None, "not while waiting");
    p.quiet(Duration::from_millis(100)).await;
    faults
        .late
        .store(false, std::sync::atomic::Ordering::SeqCst);
    fx.until_record("n1", "a", true).await;
    assert!(matches!(p.next().await.unwrap(), Msg::Remove(_)));
    fx.store.shutdown().await.unwrap();
}

// ---------- random operations ----------

/// Random creates, moves, deletes, disconnects and reconnects of three nodes, with their
/// removals done and reported at random: instances only (the other kinds go through the same
/// placement and records, and have the tests above). After each step every connected node holds
/// exactly what the store puts on it, every `Remove` it got carries the revision of a record write
/// the store made (a revision the store gives only at the write's commit: so the record was
/// stored before the `Remove` was made, not merely at some time), and no message was refused
/// (stale, out of order or malformed: `Peer::next` applies each with `expect`).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn random_changes_reach_the_nodes_and_nothing_leaves_without_a_record() {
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
    // Every record ever written: (key, revision).
    let written = Arc::new(std::sync::Mutex::new(BTreeSet::<(String, u64)>::new()));
    let mut watch = fx.store.watch(keys::removals().unwrap());
    let w = written.clone();
    let watcher = tokio::spawn(async move {
        while let Ok(e) = watch.next().await {
            if e.value.is_some() {
                w.lock()
                    .unwrap()
                    .insert((e.key.as_str().to_owned(), e.revision));
            }
        }
    });
    let mut peers: Vec<Option<Peer>> = Vec::new();
    for (i, node) in NODES.iter().enumerate() {
        let mut p = Peer::open(&fx.cx, node, &certs[i], Synced::new());
        p.compared().await;
        peers.push(Some(p));
    }
    let mut away: Vec<Option<Synced>> = vec![None, None, None];
    let mut removes = 0;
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
            4..=5 => fx.delete(&name).await,
            6 => {
                let k = next(3) as usize;
                if let Some(p) = peers[k].take() {
                    away[k] = Some(p.synced);
                }
            }
            7 => {
                let k = next(3) as usize;
                if let Some(s) = away[k].take() {
                    let mut p = Peer::open(&fx.cx, NODES[k], &certs[k], s);
                    p.compared().await;
                    peers[k] = Some(p);
                }
            }
            _ => {
                for p in peers.iter_mut().flatten() {
                    for (kind, id, rev) in p.synced.removing() {
                        p.synced.removed(kind, &id, rev);
                        fx.index.report_removed(&n(&p.node), (kind, id), rev);
                    }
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
                // Not quiet: look again soon (a record stored, a message queued); quiet: the
                // messages up to `quiet` are on their way.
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
                if let Some(Msg::Remove(rm)) = &d.msg {
                    // The watcher sees the record's write in its own time: waited for.
                    let key = keys::removal(node_uid(&p.node), "instance", &rm.id).unwrap();
                    let seen = (key.as_str().to_owned(), rm.revision);
                    let until = tokio::time::Instant::now() + Duration::from_secs(10);
                    while !written.lock().unwrap().contains(&seen) {
                        assert!(
                            tokio::time::Instant::now() < until,
                            "seed {seed} step {step}: a Remove without its record"
                        );
                        tokio::time::sleep(Duration::from_millis(10)).await;
                    }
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
    watcher.abort();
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

/// A node's confirmations are about that node only: removal records, its reports and its cursor
/// are read by the sync side alone, never by what decides that a volume, a key, an address or a
/// migration source is free (those decide from the controller's own state). Every file of the
/// crate but the sync side's own and the service handlers that hand them to it.
#[test]
fn removal_records_are_read_by_the_sync_side_alone() {
    let sync_side = [
        "keys.rs",
        "lib.rs",
        "node_index.rs",
        "node_index/sync.rs",
        "sync_records.rs",
        "sync_service.rs",
        "sync_plan.rs",
    ];
    for (name, src) in crate_sources() {
        if is_test(&name) || sync_side.contains(&name.as_str()) {
            continue;
        }
        for word in [
            "keys::removal",
            "removals_of(",
            "sync_records",
            "heartbeat_sync",
            "report_removed(&",
            "may_prune",
        ] {
            if name == "service.rs" && (word == "heartbeat_sync" || word == "report_removed(&") {
                // The handlers hand them to the index, and use nothing back.
                continue;
            }
            assert!(!src.contains(word), "{name} uses {word}");
        }
    }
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
        || (field == "ids" && value.starts_with("?some"))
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
    // `some` above: the unclaimed ids, each passed through `shown` where they are made.
    let service = code(include_str!("../sync_service.rs"));
    assert!(service.contains(".map(|(kind, id)| format!(\"{kind:?} {:?}\", shown(id)))"));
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
        n("n1"),
        cert,
        tokio_stream::iter(pages),
        tx,
    ));
    let end = down.recv().await.unwrap().unwrap_err();
    assert_eq!(end.code(), tonic::Code::Cancelled);
    assert_eq!(Counters::get(&fx.index.counters().refused), 0);
    assert_eq!(fx.cx.limit.admit(&n("n1")), Ok(()), "not held back");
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

/// Four nodes that do not read their answers hold no plan permit: a fifth is compared at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn four_slow_readers_do_not_block_a_fifth_node() {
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

/// A node's records are bounded, writes on their way included: the departure past the bound
/// gets none, and is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn records_per_node_are_bounded_writes_on_their_way_included() {
    let fx = Fx::with(Arc::new(Faults {
        max_records: Some(2),
        ..Default::default()
    }))
    .await;
    fx.node("n1").await;
    for x in ["a", "b", "c"] {
        fx.put(x, Some("n1")).await;
    }
    for x in ["a", "b", "c"] {
        fx.delete(x).await;
    }
    fx.until_record("n1", "a", true).await;
    fx.until_record("n1", "b", true).await;
    assert!(fx.index.sync().await);
    assert_eq!(fx.record("n1", "c").await, None);
    assert_eq!(fx.index.records_held(&n("n1")), 2);
    assert_eq!(Counters::get(&fx.index.counters().departures_unrecorded), 1);
    fx.store.shutdown().await.unwrap();
}

/// A full writer's queue drops a record's write: the departure is counted, and does not count
/// towards the node's bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_writer_queue_is_a_departure_without_a_record() {
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ops_queue: Some(1),
        op_wait: Some(Duration::from_secs(60)),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    for x in ["a", "b", "c"] {
        fx.put(x, Some("n1")).await;
    }
    assert!(fx.index.sync().await);
    // Not serving: the writer holds the first, the queue the second, the third is dropped.
    faults.late.store(true, std::sync::atomic::Ordering::SeqCst);
    until(|| {
        matches!(
            fx.index.view(&n("n1"), &cert),
            crate::node_index::View::Wait
        )
    })
    .await;
    for x in ["a", "b", "c"] {
        fx.delete(x).await;
    }
    until(|| Counters::get(&fx.index.counters().departures_unrecorded) == 1).await;
    assert_eq!(Counters::get(&fx.index.counters().departures_unrecorded), 1);
    assert_eq!(fx.index.records_held(&n("n1")), 2);
    faults
        .late
        .store(false, std::sync::atomic::Ordering::SeqCst);
    fx.until_record("n1", "a", true).await;
    fx.until_record("n1", "b", true).await;
    // Everything is written and seen: no later over-count, and the dropped one has no record.
    until(|| fx.index.writer_idle()).await;
    assert_eq!(Counters::get(&fx.index.counters().departures_unrecorded), 1);
    assert_eq!(fx.record("n1", "c").await, None);
    fx.store.shutdown().await.unwrap();
}

/// An operation the writer cannot make within its wait (here every store call fails) is
/// dropped: logged, counted, and the record's write no longer counts towards the node's bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_writer_drops_what_it_cannot_make_in_time() {
    let faults = Arc::new(Faults {
        op_wait: Some(Duration::from_millis(300)),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    assert!(fx.index.sync().await);
    faults
        .writer_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    fx.delete("a").await;
    until(|| Counters::get(&fx.index.counters().departures_unrecorded) == 1).await;
    // The writer has nothing more to do: the count stays, and no record was written late.
    until(|| fx.index.writer_idle()).await;
    assert_eq!(fx.record("n1", "a").await, None);
    assert_eq!(Counters::get(&fx.index.counters().departures_unrecorded), 1);
    assert!(Counters::get(&fx.index.counters().ops_lost) >= 1);
    assert_eq!(fx.index.records_held(&n("n1")), 0);
    fx.store.shutdown().await.unwrap();
}

/// A store without a history whose making was lost: a stream that finds none has it made, and so
/// does a replica that starts serving again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_missing_history_is_made_again_by_a_stream_or_a_replica_serving_again() {
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        op_wait: Some(Duration::from_millis(300)),
        writer_fails: true.into(),
        ..Default::default()
    });
    let fx = Fx::on(bare_store().await, faults.clone()).await;
    let cert = fx.node("n1").await;
    let hkey = keys::sync_history().unwrap();
    // The build's making is dropped.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(fx.store.get(&hkey).await.unwrap().is_none());
    faults
        .writer_fails
        .store(false, std::sync::atomic::Ordering::SeqCst);
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    assert!(
        fx.store.get(&hkey).await.unwrap().is_some(),
        "made for the stream"
    );
    // Lost again, while this replica does not serve; made when it serves again.
    faults
        .writer_fails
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
        .writer_fails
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
            removing: false,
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

/// A node's report of a removal is forgotten when the object is sent to it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_gone_report_is_forgotten_when_the_object_is_sent_again() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.node("n2").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    fx.put("a", Some("n2")).await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    assert!(matches!(p.next().await.unwrap(), Msg::Remove(_)));
    // Reported, but its cursor not seen yet: the record stays, the report is kept.
    let key = (Kind::Instance, id("a"));
    assert!(fx.index.report_removed(&n("n1"), key.clone(), rec));
    assert!(fx.index.gone_evidence(&n("n1"), &key).is_some());
    fx.put("a", Some("n1")).await;
    assert!(matches!(p.next().await.unwrap(), Msg::Put(_)));
    assert_eq!(fx.index.gone_evidence(&n("n1"), &key), None);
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
        assert_eq!(l.admit_at(&n(x), t), Ok(()));
    }
    assert_eq!(l.admit_at(&n("c"), t), Ok(()));
    assert_eq!(l.remembered(), 3, "none to forget");
    assert_eq!(l.admit_at(&n("d"), t + every), Ok(()));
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
        n(node),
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
    let put = |json: usize| SyncDown {
        seq: 1,
        msg: Some(Msg::Put(torngat_proto::v1::Put {
            kind: Kind::Instance as i32,
            id: "a".into(),
            revision: 1,
            json: vec![b'x'; json],
        })),
    };
    // 64 bytes counted for each message, and the id.
    assert_eq!(answer_mib(&[put((1 << 20) - 65)]), 1);
    assert_eq!(answer_mib(&[put((1 << 20) - 64)]), 2);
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
    assert_eq!(cx.limit.admit(&n(&node)), Ok(()), "not held back");
    let (node, up, mut down) = held.pop().unwrap();
    up.send(Err(Status::internal("broken pipe"))).await.unwrap();
    assert_eq!(
        end_of(&mut down).await.unwrap().code(),
        tonic::Code::Internal
    );
    assert_eq!(cx.limit.admit(&n(&node)), Ok(()), "not held back");
    until(|| cx.inventories.available_permits() == 2).await;
    let mut p = Peer::open(&cx, "n9", &cert, Synced::new());
    p.compared().await;
    fx.store.shutdown().await.unwrap();
}

/// A node holds one inventory at a time: a second stream is refused while the first reads, and
/// that refusal neither ends the first nor lifts a hold-back.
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
    until(|| cx.reading.lock().unwrap().contains(&n("n1"))).await;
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
    assert!(cx.limit.admit(&n("n1")).is_err(), "held back");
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
    assert!(cx.limit.admit(&n("n2")).is_err(), "held back");
    assert_eq!(Counters::get(&fx.index.counters().refused), 2);
    fx.store.shutdown().await.unwrap();
}

/// A record's deletion the writer drops is queued again at the node's next heartbeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_dropped_deletion_is_tried_again_at_the_next_heartbeat() {
    let faults = Arc::new(Faults {
        op_wait: Some(Duration::from_millis(300)),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    fx.delete("a").await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    assert!(matches!(p.next().await.unwrap(), Msg::Remove(_)));
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    faults
        .writer_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    p.synced.removed(Kind::Instance, &id("a"), rec);
    assert!(
        fx.index
            .report_removed(&n("n1"), (Kind::Instance, id("a")), rec)
    );
    until(|| Counters::get(&fx.index.counters().ops_lost) >= 1).await;
    assert_eq!(fx.record("n1", "a").await, Some(rec), "dropped");
    faults
        .writer_fails
        .store(false, std::sync::atomic::Ordering::SeqCst);
    // The same heartbeat again: nothing new from the node, but the drop asked for a new look.
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    fx.until_record("n1", "a", false).await;
    fx.store.shutdown().await.unwrap();
}

/// A record's deletion a full writer queue refuses is queued again at the node's next heartbeat,
/// like one the writer drops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deletion_a_full_queue_refuses_is_tried_again_at_the_next_heartbeat() {
    let faults = Arc::new(Faults {
        ops_queue: Some(1),
        // The writer holds what it cannot make: only the full queue loses deletions.
        op_wait: Some(Duration::from_secs(60)),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    let names = ["a", "b", "c"];
    for x in names {
        fx.put(x, Some("n1")).await;
    }
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    for x in names {
        fx.delete(x).await;
    }
    let mut revs = Vec::new();
    for x in names {
        revs.push(fx.until_record("n1", x, true).await.unwrap());
        assert!(matches!(p.next().await.unwrap(), Msg::Remove(_)));
    }
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    faults
        .writer_fails
        .store(true, std::sync::atomic::Ordering::SeqCst);
    for (x, rev) in names.iter().zip(&revs) {
        p.synced.removed(Kind::Instance, &id(x), *rev);
        assert!(
            fx.index
                .report_removed(&n("n1"), (Kind::Instance, id(x)), *rev)
        );
    }
    assert!(
        Counters::get(&fx.index.counters().ops_lost) >= 1,
        "the queue was full"
    );
    faults
        .writer_fails
        .store(false, std::sync::atomic::Ordering::SeqCst);
    // The same heartbeat again and again: nothing new from the node, but each refusal asked for
    // a new look (which the queue may refuse again while the writer catches up).
    let end = tokio::time::Instant::now() + Duration::from_secs(30);
    loop {
        fx.index.heartbeat_sync(&n("n1"), &p.beat());
        let mut left = 0;
        for x in names {
            left += usize::from(fx.record("n1", x).await.is_some());
        }
        if left == 0 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < end,
            "{left} records are never deleted"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    fx.store.shutdown().await.unwrap();
}

/// A node removed and enrolled again under the same name is another node (another uid): the
/// old node's records are not its records. A record the old node had is deleted with it and never
/// sent to the new node's stream; a write queued for the old node is not made; one that lands
/// anyway (its key names the old uid) belongs to no node and is deleted, never sent. The new
/// node's own records are separate, under its own uid.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_of_a_removed_node_is_not_inherited() {
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        op_wait: Some(Duration::from_secs(60)),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    fx.put("c", Some("n1")).await;
    assert!(fx.index.sync().await);
    // A record of the old node stored: `c` deleted.
    fx.delete("c").await;
    let old_c = fx.until_record("n1", "c", true).await;
    assert!(old_c.is_some());
    // Another queued, whose write waits (not serving) while the node is enrolled again.
    faults.late.store(true, std::sync::atomic::Ordering::SeqCst);
    until(|| {
        matches!(
            fx.index.view(&n("n1"), &cert),
            crate::node_index::View::Wait
        )
    })
    .await;
    fx.delete("a").await;
    until(|| fx.index.records_held(&n("n1")) == 2).await;
    let nkey = keys::node(&n("n1")).unwrap();
    fx.store
        .delete(nkey.clone(), Precondition::None)
        .await
        .unwrap();
    let new_uid = uuid::Uuid::now_v7();
    assert_ne!(new_uid, node_uid("n1"));
    let again = serde_json::json!({
        "metadata": {"name": "n1", "scope": torngat_api::Scope::Platform,
                     "uid": new_uid, "generation": 1},
        "spec": {"roles": ["compute"]}, "status": {"phase": "active"},
    });
    fx.store
        .put(
            nkey,
            serde_json::to_vec(&again).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    faults
        .late
        .store(false, std::sync::atomic::Ordering::SeqCst);
    until(|| fx.index.records_held(&n("n1")) == 0).await;
    assert!(fx.index.sync().await);
    // The old node's stored record is deleted with it; the queued one is not written.
    fx.until_record("n1", "c", false).await;
    assert_eq!(fx.record("n1", "a").await, None, "not written");
    // The departure is unrecorded, and counted as such.
    until(|| Counters::get(&fx.index.counters().departures_unrecorded) == 1).await;
    until(|| fx.index.writer_idle()).await;
    assert_eq!(Counters::get(&fx.index.counters().departures_unrecorded), 1);
    // One written for the old node lands anyway: its key names a uid that is no node's.
    let history = crate::sync_records::decode_history(
        &fx.store
            .get(&keys::sync_history().unwrap())
            .await
            .unwrap()
            .unwrap()
            .value,
    )
    .unwrap();
    let late = crate::sync_records::encode_record(
        Reason::Deleted,
        &history,
        crate::sync_records::Origin::Departure,
    )
    .unwrap();
    fx.store
        .put(rkey("n1", "b"), late, Precondition::None)
        .await
        .unwrap();
    fx.until_record("n1", "b", false).await;
    // The new node (a fresh agent): its comparison has no `Remove` of the old node's records.
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    let msgs = p.compared().await;
    assert!(
        !msgs.iter().any(|m| matches!(m, Msg::Remove(_))),
        "{msgs:?}"
    );
    // Its own records are under its own uid.
    fx.put("d", Some("n1")).await;
    assert!(matches!(p.next().await, Ok(Msg::Put(_))));
    fx.delete("d").await;
    let own = keys::removal(new_uid, "instance", &id("d")).unwrap();
    match p.next().await {
        Ok(Msg::Remove(r)) => {
            assert_eq!(r.id, id("d"));
            let stored = fx.store.get(&own).await.unwrap().unwrap();
            assert_eq!(r.revision, stored.revision);
        }
        m => panic!("{m:?}"),
    }
    assert_eq!(fx.record("n1", "d").await, None, "not under the old uid");
    drop(p);
    fx.store.shutdown().await.unwrap();
}

/// A record of another version or shape (a newer controller's) is left alone: not deleted, not
/// counted, not sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_of_another_version_is_left_alone() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    let newer = rkey("n1", "z");
    fx.store
        .put(
            newer.clone(),
            br#"{"version":9,"what":"a newer record"}"#.to_vec(),
            Precondition::None,
        )
        .await
        .unwrap();
    let odd = torngat_store::Key::new("platform", ["removals", "n1", "instance"]).unwrap();
    fx.store
        .put(odd.clone(), b"{}".to_vec(), Precondition::None)
        .await
        .unwrap();
    assert!(fx.index.sync().await);
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    p.quiet(Duration::from_millis(500)).await;
    assert!(fx.store.get(&newer).await.unwrap().is_some(), "not deleted");
    assert!(fx.store.get(&odd).await.unwrap().is_some(), "not deleted");
    assert_eq!(fx.index.records_held(&n("n1")), 0, "not counted");
    // A new stream: not sent either.
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    let msgs = p.compared().await;
    assert!(
        !msgs.iter().any(|m| matches!(m, Msg::Remove(_))),
        "{msgs:?}"
    );
    fx.store.shutdown().await.unwrap();
}

/// A record write that comes back with another history no longer counts towards its node's
/// bound.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_that_lands_with_another_history_is_no_longer_counted() {
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        op_wait: Some(Duration::from_secs(60)),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    assert!(fx.index.sync().await);
    faults.late.store(true, std::sync::atomic::Ordering::SeqCst);
    until(|| {
        matches!(
            fx.index.view(&n("n1"), &cert),
            crate::node_index::View::Wait
        )
    })
    .await;
    fx.delete("a").await;
    until(|| fx.index.records_held(&n("n1")) == 1).await;
    // The same key lands first, written in another history.
    let k = rkey("n1", "a");
    let other = crate::sync_records::encode_record(
        Reason::Deleted,
        &[1; 16],
        crate::sync_records::Origin::Departure,
    )
    .unwrap();
    fx.store.put(k, other, Precondition::None).await.unwrap();
    until(|| fx.index.records_held(&n("n1")) == 0).await;
    faults
        .late
        .store(false, std::sync::atomic::Ordering::SeqCst);
    fx.store.shutdown().await.unwrap();
}

// ---------- third review: rebuilds, leadership ----------

/// A record stored while the index's watch lags (its change lost) is found by the rebuild, and
/// its `Remove` still reaches the node's open stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_stored_during_a_lag_still_sends_its_remove() {
    use std::sync::atomic::Ordering::SeqCst;
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        op_wait: Some(Duration::from_secs(60)),
        ..Default::default()
    });
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    // The record's write waits (not serving); its change will be lost when it lands.
    faults.late.store(true, SeqCst);
    until(|| {
        matches!(
            fx.index.view(&n("n1"), &cert),
            crate::node_index::View::Wait
        )
    })
    .await;
    fx.delete("a").await;
    until(|| fx.index.records_held(&n("n1")) == 1).await;
    faults.deaf.store(true, SeqCst);
    faults.late.store(false, SeqCst);
    fx.until_record("n1", "a", true).await;
    // The watch lags: the index is built again from a read that holds the record.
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

/// A record deleted while the watch lags: the rebuild forgets the node's report of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_deleted_during_a_lag_forgets_the_report() {
    use std::sync::atomic::Ordering::SeqCst;
    let faults = Arc::new(Faults::default());
    let fx = Fx::with(faults.clone()).await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    fx.delete("a").await;
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    let key = (Kind::Instance, id("a"));
    assert!(fx.index.report_removed(&n("n1"), key.clone(), rec));
    assert!(fx.index.gone_evidence(&n("n1"), &key).is_some());
    faults.deaf.store(true, SeqCst);
    let k = rkey("n1", "a");
    fx.store.delete(k, Precondition::None).await.unwrap();
    faults.deaf.store(false, SeqCst);
    faults.lagged.store(true, SeqCst);
    faults.wake.notify_one();
    until(|| fx.index.gone_evidence(&n("n1"), &key).is_none()).await;
    drop(p);
    fx.store.shutdown().await.unwrap();
}

// ---------- owner decisions: unknown instances get a removal record at a comparison ----------

/// The record of `name`'s removal from `node`, as stored.
async fn stored_record(fx: &Fx, node: &str, name: &str) -> Option<crate::sync_records::Record> {
    let v = fx.store.get(&rkey(node, name)).await.unwrap()?;
    crate::sync_records::decode_record(&v.value)
}

/// An index whose writer gives up after 300 ms (so a departure can go unrecorded).
async fn forgetful() -> (Fx, Arc<Faults>) {
    let faults = Arc::new(Faults {
        op_wait: Some(Duration::from_millis(300)),
        ..Default::default()
    });
    (Fx::with(faults.clone()).await, faults)
}

/// `a` is deleted while the writer fails: its departure gets no record, and the node keeps it.
async fn departure_unrecorded(fx: &Fx, faults: &Faults, p: &mut Peer) {
    use std::sync::atomic::Ordering::SeqCst;
    faults.writer_fails.store(true, SeqCst);
    fx.delete("a").await;
    until(|| Counters::get(&fx.index.counters().departures_unrecorded) == 1).await;
    faults.writer_fails.store(false, SeqCst);
    p.quiet(Duration::from_millis(300)).await;
    assert!(p.instances().contains(&id("a")), "still held");
}

/// A comparison of the same history finds the node holding an instance the controller has no
/// record of (its departure went unrecorded): it gets a removal record (origin `comparison`),
/// then the node gets its `Remove` once that is stored. A volume it holds unclaimed is not
/// recorded: only instances.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_instance_gets_a_record_at_a_comparison_and_its_remove() {
    let (fx, faults) = forgetful().await;
    let cert = fx.node("n1").await;
    fx.put("a", Some("n1")).await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, Synced::new());
    p.compared().await;
    departure_unrecorded(&fx, &faults, &mut p).await;
    assert_eq!(fx.record("n1", "a").await, None);
    // The next comparison (a reconnect), with a volume the controller does not know either.
    let volume = uuid::Uuid::from_u128(0x77).to_string();
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, p.synced, |pages| {
        pages[0].held.push(Held {
            kind: Kind::Volume as i32,
            id: volume.clone(),
            revision: 2,
            removing: false,
        });
    });
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Unknown(u) if u.id == id("a")))
    );
    let rec = fx.until_record("n1", "a", true).await.unwrap();
    match p.next().await {
        Ok(Msg::Remove(r)) => {
            assert_eq!((r.id.as_str(), r.revision), (id("a").as_str(), rec));
        }
        m => panic!("{m:?}"),
    }
    let stored = stored_record(&fx, "n1", "a").await.unwrap();
    assert_eq!(stored.origin, crate::sync_records::Origin::Comparison);
    assert_eq!(stored.reason, Reason::Deleted);
    assert_eq!(Counters::get(&fx.index.counters().unknown_recorded), 1);
    assert_eq!(fx.index.records_held(&n("n1")), 1, "the volume has none");
    assert!(
        fx.index
            .unclaimed(&n("n1"))
            .contains(&(Kind::Volume, volume)),
        "it stays unclaimed"
    );
    // The node removes it, reports it, and the record is pruned.
    assert!(
        fx.index
            .report_removed(&n("n1"), (Kind::Instance, id("a")), rec)
    );
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    fx.until_record("n1", "a", false).await;
    fx.store.shutdown().await.unwrap();
}

/// After a restore (a rebase: the node's history is not the store's), nothing the node holds
/// unclaimed is recorded: the node stops its unclaimed instances itself and keeps them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_rebase_records_nothing() {
    let other = Fx::new().await;
    let c = other.node("n1").await;
    other.put("a", Some("n1")).await;
    let mut p = Peer::open(&other.cx, "n1", &c, Synced::new());
    p.compared().await;
    let synced = p.synced;
    other.store.shutdown().await.unwrap();
    // Another store (another history): the node's `a` is unknown there.
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    let mut p = Peer::open(&fx.cx, "n1", &cert, synced);
    let msgs = p.compared().await;
    assert!(
        msgs.iter()
            .any(|m| matches!(m, Msg::Unknown(u) if u.id == id("a")))
    );
    p.quiet(Duration::from_millis(500)).await;
    assert!(fx.index.writer_idle());
    assert_eq!(fx.record("n1", "a").await, None);
    assert_eq!(Counters::get(&fx.index.counters().unknown_recorded), 0);
    fx.store.shutdown().await.unwrap();
}

/// One snapshot: an instance placed on the node after the comparison's snapshot was taken (the
/// node lists it, the snapshot does not want it) gets no record: it is wanted when the answer
/// is made, and its `Put` follows.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_instance_placed_during_the_comparison_is_not_recorded() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.put("a", None).await;
    assert!(fx.index.sync().await);
    let inventory = vec![Held {
        kind: Kind::Instance as i32,
        id: id("a"),
        revision: 1,
        removing: false,
    }];
    let (tx, _rx) = mpsc::channel(SEND_QUEUE);
    let kinds = [Kind::Instance as i32];
    let opened = fx
        .index
        .open_stream(&n("n1"), &cert, (&[], &kinds), &inventory, tx.downgrade())
        .unwrap();
    assert!(!opened.wanted.contains_key(&(Kind::Instance, id("a"))));
    // Placed here before the answer is made.
    fx.put("a", Some("n1")).await;
    assert!(fx.index.sync().await);
    let plan = crate::sync_plan::plan(
        &opened.wanted,
        &opened.records,
        &inventory,
        &opened.declared,
    )
    .unwrap();
    assert_eq!(plan.unclaimed, vec![(Kind::Instance, id("a"))]);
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
        .unwrap();
    assert!(!answer.is_empty());
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert!(fx.index.writer_idle());
    assert_eq!(fx.record("n1", "a").await, None, "wanted: no record");
    assert_eq!(Counters::get(&fx.index.counters().unknown_recorded), 0);
    fx.store.shutdown().await.unwrap();
}

/// An instance the node holds that is now on another node gets a record of reason `moved`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unknown_instance_now_elsewhere_is_recorded_as_moved() {
    let fx = Fx::new().await;
    let cert = fx.node("n1").await;
    fx.node("n2").await;
    fx.put("a", Some("n2")).await;
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        pages[0].held.push(Held {
            kind: Kind::Instance as i32,
            id: id("a"),
            revision: 1,
            removing: false,
        });
    });
    p.compared().await;
    fx.until_record("n1", "a", true).await;
    let r = stored_record(&fx, "n1", "a").await.unwrap();
    assert_eq!(
        (r.reason, r.origin),
        (Reason::Moved, crate::sync_records::Origin::Comparison)
    );
    fx.store.shutdown().await.unwrap();
}

/// A node that lists thousands of ids it never held gets records (and `Remove`s for nothing)
/// only up to its own bound: the rest are counted and logged once with a count, and another
/// node's records are not touched. Once its next inventory no longer lists them, its records
/// are pruned.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_listing_unknown_ids_fills_only_its_own_bound() {
    let faults = Arc::new(Faults {
        max_records: Some(3),
        ..Default::default()
    });
    let fx = Fx::with(faults).await;
    let cert = fx.node("n1").await;
    let c2 = fx.node("n2").await;
    let ghosts: Vec<String> = (0..2000).map(|i| id(&format!("ghost-{i}"))).collect();
    let listed = ghosts.clone();
    let mut p = Peer::open_with(&fx.cx, "n1", &cert, Synced::new(), |pages| {
        // In pages of 1000, the most a page holds.
        for chunk in listed.chunks(1000) {
            pages.push(SyncUp {
                api_version: torngat_proto::API_VERSION.into(),
                held: chunk
                    .iter()
                    .map(|g| Held {
                        kind: Kind::Instance as i32,
                        id: g.clone(),
                        revision: 1,
                        removing: false,
                    })
                    .collect(),
                last: false,
                history: Vec::new(),
                kinds: Vec::new(),
            });
        }
        for (i, page) in pages.iter_mut().enumerate() {
            page.last = i == 2;
        }
    });
    p.compared().await;
    until(|| Counters::get(&fx.index.counters().unknown_unrecorded) == 1997).await;
    // Three `Remove`s, for objects the node does not hold: it takes them, changing nothing.
    for _ in 0..3 {
        assert!(matches!(p.next().await, Ok(Msg::Remove(_))));
    }
    assert_eq!(fx.index.records_held(&n("n1")), 3);
    assert_eq!(Counters::get(&fx.index.counters().unknown_recorded), 3);
    assert!(
        !p.synced.state().iter().any(|(k, _, _)| k == Kind::Instance),
        "it holds no instance"
    );
    // Another node still gets its records.
    fx.put("b", Some("n2")).await;
    let mut p2 = Peer::open(&fx.cx, "n2", &c2, Synced::new());
    p2.compared().await;
    fx.delete("b").await;
    assert!(fx.until_record("n2", "b", true).await.is_some());
    // An honest inventory: the records go.
    let mut p = Peer::open(&fx.cx, "n1", &cert, p.synced);
    p.compared().await;
    fx.index.heartbeat_sync(&n("n1"), &p.beat());
    until(|| fx.index.records_held(&n("n1")) == 0).await;
    fx.store.shutdown().await.unwrap();
}

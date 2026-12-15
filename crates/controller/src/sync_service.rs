//! The `Sync` stream of one node: its inventory is collected (bounded in pages, entries, size
//! and time), compared with a snapshot of the node index (`crate::sync_plan::plan`), and the
//! answer and every later change are sent, numbered, until the stream ends.
//!
//! What bounds a node's cost, and the controller's memory:
//!
//! - **Opening a stream** costs a full comparison: at most [`OPEN_BURST`] at once per node, then
//!   one per [`OPEN_EVERY`] ([`SyncLimit`], which remembers at most [`MAX_LIMITED`] nodes).
//!   Refusals are `RESOURCE_EXHAUSTED` with the response metadata `torngat-retry-after-ms`.
//! - **The inventory**: at most [`INVENTORY_PAGE`] entries a page, [`MAX_INVENTORY`] in all, ids
//!   of at most `MAX_ID_BYTES`, a history of at most `MAX_HISTORY_BYTES`, at most [`MAX_KINDS`]
//!   declared kinds; a page larger than `torngat_proto::codec::MAX_SYNC_UP_BYTES` is refused by
//!   the codec before it is decoded. Each page must come within [`PAGE_IDLE`] of the one before
//!   (the first, of the stream's turn), and the whole within [`INVENTORY_DEADLINE`]; it is
//!   checked as the pages come, before anything is planned, and compared only once its last page
//!   is there. A malformed or over-bound inventory (`INVALID_ARGUMENT`, `FAILED_PRECONDITION` for
//!   another protocol version), one that does not come in time (`DEADLINE_EXCEEDED`), and a
//!   stream that ends after holding its turn for more than [`PAGE_IDLE`] hold the node back for
//!   [`PENALTY`]; one that ends, or whose transport fails, sooner is a plain end (no penalty). A
//!   node holds at most one inventory at a time (a second stream is refused while it does,
//!   `RESOURCE_EXHAUSTED`), and at most [`MAX_INVENTORIES`] are held at once, from before their
//!   first page until their comparison is answered.
//! - **Plans**: at most [`MAX_PLANS`] comparisons are planned at once; a plan keeps its permit
//!   until its answer holds its share of [`ANSWER_BUDGET_MIB`] (rounded up to a MiB), and gives
//!   it back then: an answer is always counted, by a plan permit or by the budget, and a slow node
//!   never holds a plan permit while it is sent. An answer not sent within [`ANSWER_DEADLINE`]
//!   ends the stream with "compare again"; one whose stream was replaced (a newer stream of the
//!   node) or ended stops at its next message; its share goes back however it ends. A stream
//!   waits [`PLAN_WAIT`] for each turn (an inventory, a plan, an answer's share), then ends
//!   `UNAVAILABLE` with a retry hint.
//! - **An answer is built as it is sent**, not whole (`crate::sync_plan::Answer`): it holds a
//!   list of what to send (kind, id, revision, and for a `Put` the object's JSON as the snapshot
//!   had it: the index's own bytes, a reference, not a copy), and each protocol message is built,
//!   its JSON copied into it, when it is about to be sent. So at most the messages the transport
//!   holds ([`SEND_QUEUE`]) and the one being sent are built at once
//!   (`an_answer_is_built_as_it_is_sent`), besides what the HTTP/2 layer has already taken
//!   (bounded by its flow-control window). The node gets each object as of the snapshot, then the
//!   changes queued since, as before (`an_object_changed_while_its_answer_is_sent_is_sent_as_of_the_snapshot`).
//!   The extra memory an answer can make the controller hold besides its list is the versions the
//!   index replaced while the answer still references them: at most one per object it sends, so
//!   at most its JSON, and only for objects that changed between its snapshot and their message.
//! - **The bound**, at the limits: about 2.1 GB in all, plus at most 4 × 256 MiB (1.07 GB) of
//!   old versions pinned by plans that wait for their share (below). Inventories, 8 × 141,000
//!   entries × about 300 bytes (an id of at most 256 bytes and the entry), 340 MB; plans, 4 ×
//!   about 170 MB, 0.68 GB: while it is computed, the snapshot (a map of about 15 MB that shares
//!   the index's bytes, dropped right after `plan`) and the inventory's index (141,000 ids of at
//!   most 256 bytes, about 50 MB, made and dropped within `plan`; the inventory itself is held,
//!   and counted with the inventories, until `NodeIndex::answer`); then its list of at most
//!   280,000 entries (a `Put` per object of the seven kinds wanted, a `Remove` per object
//!   listed), each of at most 64 bytes and an id of at most 256 bytes, 90 MB, with the vector's
//!   spare room (it grows by doubling), up to 16 MB more: about 105 MB. Answers being sent,
//!   1 GiB (1.07 GB), each counted as its JSON, its ids and 64 bytes an entry and its
//!   `Compared`, so that the versions it keeps alive and the messages it has built are in its
//!   share. Plus the `SyncUp` pages being decoded, only in streams that hold an inventory permit
//!   (at most 8 at once): each at most `MAX_SYNC_UP_BYTES` (about 290 KB), about 6 MB of
//!   entries, whose vector grows by doubling (about 16 MB at its peak, about 10.5 MB at rest).
//!   The pinned old versions: a plan that waits for its share (up to [`PLAN_WAIT`]; the budget
//!   counts them from then on) keeps at most one version per object it sends, so at most its
//!   JSON (256 MiB), and all of them together at most the JSON of the objects the index replaced
//!   within those 30 s: at R bytes a second of objects replaced, R × 30 s (10 MB/s: 300 MB);
//!   4 × 256 MiB only if every object of 4 maximal plans is replaced within their wait. Before
//!   answers were built as they are sent, a plan copied its JSON out of the index: 4 plans of
//!   about 420 MB each (370 MB, as these docs counted it then, without the inventory's index),
//!   about 3.1 GB in all.
//! - **For each open stream**, in addition to that bound, the index keeps what it sent the node
//!   (the digest's map: an id and a revision per object the node is to hold) and the changes queued
//!   for it, from its opening on, while its answer is sent too: at most 20,000 and 64 MiB (counted
//!   as their ids, 64 bytes each and their JSON, which they share with the index: at most that),
//!   for as long as its node keeps reading (a message not taken within 5 s ends the stream); and
//!   the messages built and not yet taken by its transport, at most [`SEND_QUEUE`] and the one
//!   being sent, each of at most `MAX_OBJECT_BYTES` (1 MiB) of JSON: about 17 MiB, besides what
//!   the HTTP/2 layer has already taken (bounded by its flow-control window).
//!
//! A stream ends with `ABORTED` and "compare again" when the controller wants a new comparison:
//! its queue overflowed, a change was not taken in time, the digests differ or the node stalled
//! (spaced per node), a kind it left out can be read again, the store's history was replaced, its
//! node record was removed or replaced, or its answer took too long.
//! When the transport has no room left for that status (a message not taken in time), the
//! stream just ends; the agent takes an end without a status as "compare again" too.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::{Stream, StreamExt};
use tonic::Status;
use torngat_api::Name;
use torngat_proto::API_VERSION;
use torngat_proto::protocol::{NOT_OF_FORM, Speaks, agree, refusal};
use torngat_proto::sync::{KNOWN_KINDS, MAX_HISTORY_BYTES, MAX_ID_BYTES, MAX_OBJECTS_PER_KIND};
use torngat_proto::v1::{Held, SyncDown, SyncUp};
use uuid::Uuid;

use crate::identity;
use crate::node_index::{
    As, Counters, NodeIndex, NotOpened, Take, View, compare_again, log_faults,
};
use crate::sync_plan::{Change, MAX_UNKNOWN_ENTRIES, plan};

/// Most `Held` entries in one page of an inventory.
pub use torngat_proto::sync::INVENTORY_PAGE;

/// Largest message the control endpoint takes from a node: above a full inventory page (ids of
/// the longest length, with their framing).
pub const MAX_UP_MESSAGE: usize = 4 << 20;

/// Most entries in one inventory: every kind full, and the unknown entries a node may list.
pub const MAX_INVENTORY: usize = KNOWN_KINDS.len() * MAX_OBJECTS_PER_KIND + MAX_UNKNOWN_ENTRIES;

/// Most kinds a node may declare.
pub const MAX_KINDS: usize = 64;

/// How long a node has to send its whole inventory.
pub const INVENTORY_DEADLINE: Duration = Duration::from_secs(60);

/// Most inventories held at once.
pub const MAX_INVENTORIES: usize = 8;

/// Longest wait for a page of an inventory (the first counted from the stream's turn).
pub const PAGE_IDLE: Duration = Duration::from_secs(10);

/// Most comparisons planned at once (each about 170 MB at the limits while it is computed, then
/// about 105 MB until its answer holds its share: see the module docs). `plan` runs on the
/// runtime's worker threads: more at once could take every worker of a small controller.
pub const MAX_PLANS: usize = 4;

/// MiB of answers being sent, in all (each counted as `answer_mib` says).
pub const ANSWER_BUDGET_MIB: u32 = 1024;

/// How long a stream waits for its turn (to hold an inventory, to be planned, for its answer's
/// share of memory).
pub const PLAN_WAIT: Duration = Duration::from_secs(30);

/// How long an answer may take to be sent.
pub const ANSWER_DEADLINE: Duration = Duration::from_secs(300);

/// Streams a node may open at once before the rate applies.
pub const OPEN_BURST: u32 = 6;

/// Then, one stream per this.
pub const OPEN_EVERY: Duration = Duration::from_secs(10);

/// How long a node is refused after its inventory was refused.
pub const PENALTY: Duration = Duration::from_secs(30);

/// Messages handed to the transport and not sent yet, per stream.
pub const SEND_QUEUE: usize = 16;

/// How long a message may wait to be handed to the transport.
const SEND_WAIT: Duration = Duration::from_secs(5);

/// How often an open stream re-checks in the store that its node is still enrolled.
pub const ENROLLMENT_CHECK: Duration = Duration::from_secs(5);

/// Nodes the rate limit remembers; past it, those whose allowance is full are forgotten.
pub const MAX_LIMITED: usize = 65_536;

/// `status` with the retry hint the node reads ([`torngat_proto::leader::RETRY_AFTER`]).
pub fn retry_after(mut status: Status, wait: Duration) -> Status {
    let ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    status
        .metadata_mut()
        .insert(torngat_proto::leader::RETRY_AFTER, ms.into());
    status
}

#[derive(Debug, Clone, Copy)]
struct Bucket {
    tokens: u32,
    /// When the last token was counted in.
    at: Instant,
    /// Refused until then (a refused inventory).
    not_before: Option<Instant>,
}

/// How often each authenticated node may open a stream: a full comparison each. Kept by the node's
/// id (#181): a new node of an old name starts with a full allowance and no hold-back.
#[derive(Debug)]
pub struct SyncLimit {
    burst: u32,
    every: Duration,
    penalty: Duration,
    /// Most nodes remembered.
    max_nodes: usize,
    nodes: Mutex<HashMap<Uuid, Bucket>>,
}

impl Default for SyncLimit {
    fn default() -> Self {
        Self::new(OPEN_BURST, OPEN_EVERY, PENALTY)
    }
}

impl SyncLimit {
    pub fn new(burst: u32, every: Duration, penalty: Duration) -> Self {
        Self::with_max(burst, every, penalty, MAX_LIMITED)
    }

    /// Remembering at most `max_nodes` nodes: past it, a new node makes those whose allowance is
    /// full and that are not held back forgotten (they could open as many as a new one anyway).
    pub fn with_max(burst: u32, every: Duration, penalty: Duration, max_nodes: usize) -> Self {
        Self {
            burst: burst.max(1),
            every,
            penalty,
            max_nodes,
            nodes: Mutex::default(),
        }
    }

    fn refill(&self, b: &mut Bucket, now: Instant) {
        if self.every.is_zero() {
            b.tokens = self.burst;
            b.at = now;
            return;
        }
        let n = now.saturating_duration_since(b.at).as_nanos() / self.every.as_nanos();
        let n = u32::try_from(n).unwrap_or(u32::MAX);
        if n > 0 {
            b.tokens = b.tokens.saturating_add(n).min(self.burst);
            b.at = if b.tokens == self.burst {
                now
            } else {
                b.at + self.every * n
            };
        }
    }

    /// Takes one opening of `node`, or says how long to wait.
    pub fn admit(&self, node: Uuid) -> Result<(), Duration> {
        self.admit_at(node, Instant::now())
    }

    fn admit_at(&self, node: Uuid, now: Instant) -> Result<(), Duration> {
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        if nodes.len() >= self.max_nodes && !nodes.contains_key(&node) {
            nodes.retain(|_, b| {
                let mut b = *b;
                self.refill(&mut b, now);
                b.tokens < self.burst || b.not_before.is_some_and(|t| t > now)
            });
        }
        let b = nodes.entry(node).or_insert(Bucket {
            tokens: self.burst,
            at: now,
            not_before: None,
        });
        if let Some(t) = b.not_before {
            if t > now {
                return Err(t - now);
            }
            b.not_before = None;
        }
        self.refill(b, now);
        if b.tokens == 0 {
            return Err((b.at + self.every).saturating_duration_since(now));
        }
        b.tokens -= 1;
        Ok(())
    }

    /// The node's inventory was refused: it is held back for the penalty.
    pub fn penalize(&self, node: Uuid) {
        self.penalize_at(node, Instant::now());
    }

    fn penalize_at(&self, node: Uuid, now: Instant) {
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        nodes
            .entry(node)
            .or_insert(Bucket {
                tokens: self.burst,
                at: now,
                not_before: None,
            })
            .not_before = Some(now + self.penalty);
    }

    /// How many nodes it remembers.
    #[cfg(test)]
    fn remembered(&self) -> usize {
        self.nodes
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }
}

/// What every stream of the service shares.
#[derive(Debug, Clone)]
pub(crate) struct SyncCtx {
    pub index: NodeIndex,
    pub store: torngat_store::Store,
    pub limit: Arc<SyncLimit>,
    /// Inventories held at once ([`MAX_INVENTORIES`]).
    pub inventories: Arc<Semaphore>,
    /// The nodes that hold an inventory now, by id (#181): one each.
    pub reading: Arc<Mutex<HashSet<Uuid>>>,
    /// Comparisons planned at once ([`MAX_PLANS`]).
    pub plans: Arc<Semaphore>,
    /// MiB of answers not sent yet ([`ANSWER_BUDGET_MIB`]).
    pub answers: Arc<Semaphore>,
    /// How long a stream waits for the index before its comparison.
    pub first_sync: Duration,
    /// [`INVENTORY_DEADLINE`], or a test's.
    pub inventory_deadline: Duration,
    /// [`PLAN_WAIT`], or a test's.
    pub plan_wait: Duration,
    /// [`SEND_WAIT`], or a test's.
    pub send_wait: Duration,
    /// [`ANSWER_DEADLINE`], or a test's.
    pub answer_deadline: Duration,
    /// [`ENROLLMENT_CHECK`], or a test's.
    pub recheck: Duration,
    /// [`PAGE_IDLE`], or a test's.
    pub page_idle: Duration,
    /// How long a stream that ends because this controller no longer leads waits for a leader to
    /// name ([`NodeIndex::lost`]): the store's longest election timeout, or a test's.
    pub naming_wait: Duration,
    /// The control protocol numbers of the controller that serves the streams.
    pub speaks: Speaks,
}

impl SyncCtx {
    /// The service's defaults, with a rate limit and bounds of their own.
    pub fn new(index: NodeIndex, store: torngat_store::Store) -> Self {
        Self {
            index,
            limit: Arc::default(),
            inventories: Arc::new(Semaphore::new(MAX_INVENTORIES)),
            reading: Arc::default(),
            plans: Arc::new(Semaphore::new(MAX_PLANS)),
            answers: Arc::new(Semaphore::new(ANSWER_BUDGET_MIB as usize)),
            first_sync: crate::service::STREAM_SYNC,
            inventory_deadline: INVENTORY_DEADLINE,
            plan_wait: PLAN_WAIT,
            send_wait: SEND_WAIT,
            answer_deadline: ANSWER_DEADLINE,
            recheck: ENROLLMENT_CHECK,
            page_idle: PAGE_IDLE,
            naming_wait: Duration::from_millis(store.raft().config().election_timeout_max),
            store,
            speaks: Speaks::THIS_RELEASE,
        }
    }

    /// Serving streams in the control protocol numbers `speaks`.
    pub fn speaking(self, speaks: Speaks) -> Self {
        Self { speaks, ..self }
    }
}

/// What a node says about itself in its first page.
#[derive(Debug, Default)]
pub(crate) struct First {
    pub history: Vec<u8>,
    pub kinds: Vec<i32>,
}

/// Why an inventory was not taken.
#[derive(Debug)]
pub(crate) enum NotTaken {
    /// Malformed or over its bounds: refused, and the node held back.
    Refused(Status),
    /// The stream ended, or its transport failed, before the last page: a plain end.
    Ended(Status),
}

/// Reads an inventory up to its last page, checking each page as it comes. A node that does
/// not hold to the bounds, or whose first page shares no control protocol number with `speaks`
/// (this controller's), is refused before anything is planned.
pub(crate) async fn read_inventory<S>(
    up: &mut S,
    idle: Duration,
    speaks: Speaks,
) -> Result<(First, Vec<Held>), NotTaken>
where
    S: Stream<Item = Result<SyncUp, Status>> + Unpin,
{
    let refused = |m: String| NotTaken::Refused(Status::invalid_argument(m));
    let mut first: Option<First> = None;
    let mut held: Vec<Held> = Vec::new();
    loop {
        let Ok(next) = tokio::time::timeout(idle, up.next()).await else {
            return Err(NotTaken::Refused(Status::deadline_exceeded(format!(
                "no inventory page within {} s",
                idle.as_secs_f32()
            ))));
        };
        let page = match next {
            Some(Ok(p)) => p,
            // The codec refused a page over its bound before decoding it.
            Some(Err(s)) if s.code() == tonic::Code::InvalidArgument => {
                return Err(NotTaken::Refused(s));
            }
            Some(Err(s)) => return Err(NotTaken::Ended(s)),
            None => {
                return Err(NotTaken::Ended(Status::cancelled(
                    "the inventory ended before its last page",
                )));
            }
        };
        if page.held.len() > INVENTORY_PAGE {
            return Err(refused(format!(
                "more than {INVENTORY_PAGE} entries in a page"
            )));
        }
        if held.len() + page.held.len() > MAX_INVENTORY {
            return Err(refused(format!("more than {MAX_INVENTORY} entries")));
        }
        if page.held.iter().any(|h| h.id.len() > MAX_ID_BYTES) {
            return Err(refused(format!("an id of more than {MAX_ID_BYTES} bytes")));
        }
        if first.is_none() {
            // The control protocol, judged as `Register` judges it.
            let node = Speaks::checked(page.protocol, page.protocol_oldest)
                .map_err(|_| refused(NOT_OF_FORM.into()))?;
            if agree(node, speaks).is_err() {
                return Err(NotTaken::Refused(refusal(speaks, node)));
            }
            if page.api_version != API_VERSION {
                return Err(NotTaken::Refused(Status::failed_precondition(
                    "api_version mismatch",
                )));
            }
            if page.history.len() > MAX_HISTORY_BYTES {
                return Err(refused(format!(
                    "a history of more than {MAX_HISTORY_BYTES} bytes"
                )));
            }
            if page.kinds.len() > MAX_KINDS {
                return Err(refused(format!("more than {MAX_KINDS} kinds")));
            }
            first = Some(First {
                history: page.history,
                kinds: page.kinds,
            });
        }
        held.extend(page.held);
        if page.last {
            return Ok((first.unwrap_or_default(), held));
        }
    }
}

/// A stream's sender: what it sends waits at most `wait` for the transport.
struct Tx<'a> {
    tx: &'a mpsc::Sender<Result<SyncDown, Status>>,
    wait: Duration,
}

impl Tx<'_> {
    /// `false` if the stream is closed or the node did not read in time.
    async fn send(&self, m: SyncDown) -> bool {
        matches!(
            tokio::time::timeout(self.wait, self.tx.send(Ok(m))).await,
            Ok(Ok(()))
        )
    }

    /// Ends the stream with `status`, if the node still reads.
    async fn finish(&self, status: Status) {
        let _ = tokio::time::timeout(self.wait, self.tx.send(Err(status))).await;
    }
}

/// Closes the stream's slot in the index when the task ends, however it ends.
struct Close<'a> {
    index: &'a NodeIndex,
    node: &'a Name,
    stream: u64,
}

impl Drop for Close<'_> {
    fn drop(&mut self) {
        self.index.close(self.node, self.stream);
    }
}

/// A node's place among the nodes that hold an inventory; given back when dropped.
pub(crate) struct Reading {
    reading: Arc<Mutex<HashSet<Uuid>>>,
    node: Uuid,
}

impl Reading {
    /// `None` if `node` holds one already.
    pub(crate) fn take(reading: &Arc<Mutex<HashSet<Uuid>>>, node: Uuid) -> Option<Self> {
        let fresh = reading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(node);
        fresh.then(|| Self {
            reading: reading.clone(),
            node,
        })
    }
}

impl Drop for Reading {
    fn drop(&mut self) {
        self.reading
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .remove(&self.node);
    }
}

/// An answer's share of [`ANSWER_BUDGET_MIB`] in MiB, rounded up, at least one: 64 bytes for its
/// `Compared`, and for each other message 64 bytes, its id and its JSON (`Change::size`). The JSON
/// is shared with the index until the message is built; it is counted as the most the answer can
/// keep alive (versions the index replaced meanwhile) or copy (messages built and not yet taken
/// by the transport).
fn answer_mib(answer: &[Change]) -> u32 {
    mib_of(64 + answer.iter().map(Change::size).sum::<usize>())
}

/// `bytes` in MiB, rounded up, between one and [`ANSWER_BUDGET_MIB`].
fn mib_of(bytes: usize) -> u32 {
    u32::try_from(bytes.div_ceil(1 << 20))
        .unwrap_or(u32::MAX)
        .clamp(1, ANSWER_BUDGET_MIB)
}

/// Runs one stream of `me` (whose certificate is `cert`): collects its inventory from `up`,
/// compares, sends the answer and the changes on `tx` until the stream ends: replaced by a newer
/// one, "compare again", the node's identity no longer admitting its certificate (checked in the
/// index, with the certificate's validity, before each message of the answer and at each wake
/// after it, every few seconds once the answer is sent (in the store on the leader, in the index
/// behind a read index of the leader on a member that does not lead, 7d), and when the
/// certificate expires),
/// the index unavailable or this controller no longer serving (the confirmed leader, or a voting
/// member current with it), or the node gone. A stream this replica last served as a member that
/// does not lead ends, when it no longer serves, with the refusal as not current at once.
pub(crate) async fn run<S>(
    cx: SyncCtx,
    me: crate::identity::Caller,
    cert: Vec<u8>,
    mut up: S,
    tx: mpsc::Sender<Result<SyncDown, Status>>,
) where
    S: Stream<Item = Result<SyncUp, Status>> + Unpin,
{
    let counters = cx.index.counters();
    let out = Tx {
        tx: &tx,
        wait: cx.send_wait,
    };
    let unavailable = || {
        retry_after(
            Status::unavailable("sync is unavailable, retry"),
            OPEN_EVERY,
        )
    };
    // Under whose rule the stream is served (until the index says otherwise): how it ends when
    // this replica cannot serve it. With the setting `leader` it is only ever the leader's:
    // refused as before 7d, never as not current.
    let mut served =
        if cx.index.believes_leader() || cx.index.off_leader() == crate::leader::OffLeader::Off {
            As::Leader
        } else {
            As::Follower
        };
    let not_serving = |served: As| match served {
        As::Leader => unavailable(),
        As::Follower => crate::leader::not_current(),
    };
    // One inventory per node at a time: a second stream is refused while the first holds one
    // (it cannot end the first, nor its node's hold-back).
    let Some(_reading) = Reading::take(&cx.reading, me.uid) else {
        tracing::debug!(node = %me, "a node opens a stream while another reads its inventory");
        return out
            .finish(retry_after(
                Status::resource_exhausted("an inventory of this node is being read"),
                cx.page_idle,
            ))
            .await;
    };
    // Inventories held at once are bounded: taken before its first page is read.
    let Ok(Ok(held_inventory)) =
        tokio::time::timeout(cx.plan_wait, cx.inventories.clone().acquire_owned()).await
    else {
        tracing::warn!(node = %me, "too many inventories at once: a stream waits too long");
        return out.finish(unavailable()).await;
    };
    let turn = Instant::now();
    // A refused inventory holds the node back, and ends the stream with why.
    let refuse = async |status: Status| {
        cx.limit.penalize(me.uid);
        Counters::add(&counters.refused, 1);
        tracing::warn!(node = %me, code = ?status.code(), reason = status.message(),
            "a node's inventory is refused");
        out.finish(status).await;
    };
    let (first, inventory) = match tokio::time::timeout(
        cx.inventory_deadline,
        read_inventory(&mut up, cx.page_idle, cx.speaks),
    )
    .await
    {
        Ok(Ok(got)) => got,
        Ok(Err(NotTaken::Refused(e))) => return refuse(e).await,
        // Held its turn too long, then went: as a stall.
        Ok(Err(NotTaken::Ended(_))) if turn.elapsed() > cx.page_idle => {
            return refuse(Status::deadline_exceeded(
                "the inventory ended after holding its turn too long",
            ))
            .await;
        }
        Ok(Err(NotTaken::Ended(e))) => {
            tracing::debug!(node = %me, code = ?e.code(), "a stream ended before its inventory");
            return out.finish(e).await;
        }
        Err(_) => {
            let late = Status::deadline_exceeded("the inventory did not come in time");
            return refuse(late).await;
        }
    };
    drop(up);
    // Plans at once are bounded: each holds up to one node's wanted set.
    let Ok(Ok(planning)) =
        tokio::time::timeout(cx.plan_wait, cx.plans.clone().acquire_owned()).await
    else {
        tracing::warn!(node = %me, "too many comparisons at once: a stream waits too long");
        return out.finish(unavailable()).await;
    };
    // The snapshot holds every write this controller answered before the stream was asked for;
    // on a member that does not lead, every write the leader acknowledged before its inventory was
    // complete (a read index of the leader asked after it, 7d).
    let deadline = tokio::time::Instant::now() + cx.first_sync;
    if !tokio::time::timeout_at(deadline, cx.index.sync())
        .await
        .unwrap_or(false)
    {
        return out.finish(not_serving(served)).await;
    }
    let mut wake = cx.index.watch(&me);
    let opened = loop {
        wake.seen();
        let first = (first.history.as_slice(), first.kinds.as_slice());
        match cx
            .index
            .open_stream(&me, &cert, first, &inventory, tx.downgrade())
        {
            Ok(o) => break o,
            Err(NotOpened::Wait) => {
                if !matches!(
                    tokio::time::timeout_at(deadline, wake.changed()).await,
                    Ok(true)
                ) {
                    return out.finish(not_serving(served)).await;
                }
            }
            Err(NotOpened::Unavailable) => return out.finish(not_serving(served)).await,
            Err(NotOpened::Refused(e)) => return out.finish(e).await,
        }
    };
    let stream = opened.stream;
    // The `Start` names this controller's control protocol numbers.
    let mut start = opened.start;
    if let Some(torngat_proto::v1::sync_down::Msg::Start(s)) = &mut start.msg {
        s.protocol = cx.speaks.own;
        s.protocol_oldest = cx.speaks.oldest;
    }
    let _close = Close {
        index: &cx.index,
        node: &me,
        stream,
    };
    let planned = plan(
        &opened.wanted,
        &inventory,
        &opened.declared,
        opened.compared,
    );
    drop(opened.wanted);
    let p = match planned {
        Ok(p) => p,
        Err(e) => {
            return refuse(Status::invalid_argument(format!("inventory refused: {e}"))).await;
        }
    };
    log_faults(&me, &p.faults, counters);
    Counters::add(&counters.unknown_kinds, p.unknown_kinds);
    Counters::add(&counters.undeclared, p.undeclared);
    if p.unknown_kinds > 0 {
        tracing::error!(node = %me, entries = p.unknown_kinds,
            "a node lists objects of kinds this controller does not know or it did not declare");
    }
    let removes = p
        .messages
        .iter()
        .filter(|m| matches!(m, Change::Remove { .. }))
        .count();
    let puts = p.messages.len() - removes;
    let Some(answer) = cx.index.answer(
        &me,
        stream,
        &inventory,
        p,
        opened.declared.rebase,
        opened.compared,
    ) else {
        // Replaced, or ended meanwhile: the loop below says why.
        return end_now(&cx.index, &me, stream, &out).await;
    };
    drop(inventory);
    drop(held_inventory);
    drop(_reading);
    // The answer is made (its messages are built as they are sent): it holds its share of memory
    // until it is sent, and the plan's permit goes back only once it does (until then the permit
    // counts it).
    let share = answer_mib(answer.bodies());
    let Ok(Ok(sending)) =
        tokio::time::timeout(cx.plan_wait, cx.answers.clone().acquire_many_owned(share)).await
    else {
        tracing::warn!(node = %me, mib = share, "too many answers being sent: a stream waits too long");
        return out.finish(unavailable()).await;
    };
    drop(planning);
    tracing::info!(node = %me, stream, rebase = opened.declared.rebase, puts, removes,
        compared = opened.compared, "a node compared");
    let until = tokio::time::Instant::now() + cx.answer_deadline;
    let mut stopped = None;
    'answer: for m in std::iter::once(start).chain(answer) {
        if opened.cancelled.load(Ordering::SeqCst) {
            // Replaced by a newer stream, or to compare again.
            stopped = Some(Stopped::Index);
            break;
        }
        // Only while this controller serves, as for every change: not confirmed lately, it waits
        // (until the answer's time is up, or the stream is ended: replaced, or to compare
        // again); no longer the leader, the stream ends as any other stream does then.
        loop {
            wake.seen();
            // The node's identity, and its certificate's validity on this controller's clock.
            match cx.index.view(&me, &cert) {
                // A stream served as the leader never goes on as a follower's ([`end_lost`]).
                View::Ready(As::Follower) if served == As::Leader => {
                    stopped = Some(Stopped::Lost);
                    break 'answer;
                }
                View::Ready(now) => {
                    served = now;
                    break;
                }
                View::Refused(e) => {
                    stopped = Some(Stopped::With(e));
                    break 'answer;
                }
                View::Wait => {
                    let woken = tokio::select! {
                        w = tokio::time::timeout_at(until, wake.changed()) => Some(w),
                        // A change queued (sent after the answer), or the stream ended.
                        () = opened.notify.notified() => None,
                    };
                    match woken {
                        None if opened.cancelled.load(Ordering::SeqCst) => {
                            stopped = Some(Stopped::Index);
                            break 'answer;
                        }
                        None | Some(Ok(true)) => {}
                        Some(Ok(false)) => {
                            stopped = Some(Stopped::Lost);
                            break 'answer;
                        }
                        Some(Err(_)) => {
                            stopped = Some(Stopped::With(compare_again()));
                            break 'answer;
                        }
                    }
                }
                View::Unavailable => {
                    stopped = Some(Stopped::Lost);
                    break 'answer;
                }
            }
        }
        let left = until.saturating_duration_since(tokio::time::Instant::now());
        let sent = left > Duration::ZERO
            && matches!(
                tokio::time::timeout(left.min(cx.send_wait), tx.send(Ok(m))).await,
                Ok(Ok(()))
            );
        if !sent {
            tracing::warn!(node = %me, stream, "a node did not take its answer in time");
            stopped = Some(Stopped::With(compare_again()));
            break;
        }
    }
    // The share goes back (and the answer is dropped, by the loop) before anything else is sent:
    // a last status may wait for the node, or for a leader to name.
    drop(sending);
    let mut stream = Open {
        me: &me,
        cert: &cert,
        stream,
        served,
    };
    match stopped {
        None => follow(&cx, &mut stream, &opened.notify, &mut wake, &out).await,
        Some(Stopped::Index) => end_now(&cx.index, &me, stream.stream, &out).await,
        Some(Stopped::Lost) => end_lost(&cx, &out, stream.served).await,
        Some(Stopped::With(status)) => out.finish(status).await,
    }
}

/// An open stream, once compared: its node and certificate, its number, and under whose rule it
/// was last served.
struct Open<'a> {
    me: &'a crate::identity::Caller,
    cert: &'a [u8],
    stream: u64,
    served: As,
}

/// Why an answer stopped before its end.
enum Stopped {
    /// Replaced, or to compare again: the index says why ([`end_now`]).
    Index,
    /// This controller no longer serves ([`end_lost`]).
    Lost,
    With(Status),
}

/// Ends a stream because this controller no longer serves: one last served as the leader with
/// [`NodeIndex::lost`], which may wait for a leader to name; one last served as a member that does
/// not lead at once, as not current (its node holds a session with the leader already, 7d).
/// A stream served as the leader ends so too when this controller, deposed, would serve it as a
/// member that does not lead (spec case 20): its node takes its stream again from the leader,
/// where its heartbeats count for liveness; one served as a follower goes on as the leader's
/// when it takes over (case 2). Nothing is sent if the node goes first.
async fn end_lost(cx: &SyncCtx, out: &Tx<'_>, served: As) {
    if served == As::Follower {
        return out.finish(crate::leader::not_current()).await;
    }
    tokio::select! {
        status = cx.index.lost(cx.naming_wait) => out.finish(status).await,
        _ = out.tx.closed() => {}
    }
}

/// The stream ended before its answer was sent.
async fn end_now(index: &NodeIndex, me: &Name, stream: u64, out: &Tx<'_>) {
    if let Take::End(s) = index.take(me, stream) {
        out.finish(s).await;
    }
}

/// Sends the changes queued for the stream, while this controller serves, until it ends.
async fn follow(
    cx: &SyncCtx,
    open: &mut Open<'_>,
    notify: &tokio::sync::Notify,
    wake: &mut crate::node_index::NodeWatch,
    out: &Tx<'_>,
) {
    let (me, cert, stream) = (open.me, open.cert, open.stream);
    // When the certificate expires (with a second of margin): the stream ends then.
    let mut expiry = torngat_pki::Validity::of(cert)
        .ok()
        .and_then(|v| Duration::try_from(v.not_after - OffsetDateTime::now_utc()).ok())
        .map(|d| tokio::time::Instant::now() + d + Duration::from_secs(1));
    let mut recheck =
        tokio::time::interval_at(tokio::time::Instant::now() + cx.recheck, cx.recheck);
    loop {
        wake.seen();
        match cx.index.view(me, cert) {
            // Not confirmed lately: nothing is sent until it is, or until it is lost.
            View::Wait => {}
            View::Unavailable => return end_lost(cx, out, open.served).await,
            View::Refused(e) => return out.finish(e).await,
            // A stream served as the leader never goes on as a follower's ([`end_lost`]).
            View::Ready(As::Follower) if open.served == As::Leader => {
                return end_lost(cx, out, As::Leader).await;
            }
            View::Ready(now) => loop {
                open.served = now;
                // The member check again under the lock each message is taken under (Q175 a).
                match cx.index.take_served(me, stream, now) {
                    Take::Msg(m) => {
                        if !out.send(m).await {
                            // A message was taken and is lost: the node must compare again.
                            tracing::warn!(node = %me, stream, "a node did not take a change in time");
                            return out.finish(compare_again()).await;
                        }
                    }
                    Take::Nothing => break,
                    Take::End(s) => return out.finish(s).await,
                }
            },
        }
        tokio::select! {
            () = notify.notified() => {}
            woken = wake.changed() => if !woken {
                return end_lost(cx, out, open.served).await;
            },
            _ = recheck.tick() => {
                // The leader reads the store; a member that does not lead checks its index
                // behind a read index of the leader asked for it (7d, Q147 b), whose failure is
                // no refusal (the index's rule stops and ends the stream if it lasts).
                let checked = if cx.index.believes_leader() {
                    let enrolled = identity::check_enrolled(&cx.store, me, cert).await;
                    enrolled.and_then(|uid| me.still(uid))
                } else {
                    cx.index.recheck(me, cert).await
                };
                if let Err(e) = checked {
                    return out.finish(e).await;
                }
            }
            // Once: ends the stream, unless the clock says otherwise (then the checks above do).
            () = async {
                match expiry {
                    Some(t) => tokio::time::sleep_until(t).await,
                    None => std::future::pending().await,
                }
            } => {
                expiry = None;
                if let Err(e) = identity::check_valid(cert, OffsetDateTime::now_utc()) {
                    return out.finish(e).await;
                }
            }
            _ = out.tx.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests;

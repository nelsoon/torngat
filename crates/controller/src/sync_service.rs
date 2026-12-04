//! The `Sync` stream of one node: its inventory is collected (bounded in pages, entries, size
//! and time), compared with a snapshot of the node index (`crate::sync_plan::plan`), and the
//! answer and every later change are sent, numbered, until the stream ends.
//!
//! What bounds a node's cost:
//!
//! - **Opening a stream** costs a full comparison: at most [`OPEN_BURST`] at once per node, then
//!   one per [`OPEN_EVERY`] ([`SyncLimit`]); a refused or malformed inventory holds the node back
//!   for [`PENALTY`]. Refusals are `RESOURCE_EXHAUSTED` with the response metadata
//!   `torngat-retry-after-ms`.
//! - **The inventory**: at most [`INVENTORY_PAGE`] entries a page, [`MAX_INVENTORY`] in all, ids
//!   of at most `MAX_ID_BYTES`, a history of at most `MAX_HISTORY_BYTES`, at most [`MAX_KINDS`]
//!   declared kinds, all within [`INVENTORY_DEADLINE`]; checked as the pages come, before
//!   anything is planned. It is compared only once its last page is there.
//! - **Plans**: at most [`MAX_PLANS`] comparisons at once in the controller, each over at most one
//!   node's deliverable set (`MAX_TOTAL_BYTES`), so their memory is at most
//!   `MAX_PLANS × MAX_TOTAL_BYTES`; a stream waits [`PLAN_WAIT`] for its turn, then ends
//!   (`UNAVAILABLE`, with a retry hint). The answer is built in full before it is sent (it is not
//!   built lazily) and released message by message as it is sent.
//!
//! A stream ends with `ABORTED` and "compare again" when the controller wants a new comparison:
//! its queue overflowed, a message taken for it could not be handed to the transport in time, the
//! digests differ or the node stalled (spaced per node), a kind it left out can be read again, or
//! the store's history was replaced.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use time::OffsetDateTime;
use tokio::sync::{Semaphore, mpsc};
use tokio_stream::{Stream, StreamExt};
use tonic::Status;
use torngat_api::Name;
use torngat_proto::API_VERSION;
use torngat_proto::sync::{KNOWN_KINDS, MAX_HISTORY_BYTES, MAX_ID_BYTES, MAX_OBJECTS_PER_KIND};
use torngat_proto::v1::{Held, SyncDown, SyncUp};

use crate::identity;
use crate::node_index::{Counters, NodeIndex, NotOpened, Take, View, compare_again, log_faults};
use crate::sync_plan::{MAX_UNKNOWN_ENTRIES, plan};

/// Most `Held` entries in one page of an inventory.
pub const INVENTORY_PAGE: usize = 1_000;

/// Largest message the control endpoint takes from a node: above a full inventory page (ids of
/// the longest length, with their framing).
pub const MAX_UP_MESSAGE: usize = 4 << 20;

/// Most entries in one inventory: every kind full, and the unknown entries a node may list.
pub const MAX_INVENTORY: usize = KNOWN_KINDS.len() * MAX_OBJECTS_PER_KIND + MAX_UNKNOWN_ENTRIES;

/// Most kinds a node may declare.
pub const MAX_KINDS: usize = 64;

/// How long a node has to send its whole inventory.
pub const INVENTORY_DEADLINE: Duration = Duration::from_secs(60);

/// Most comparisons planned at once.
pub const MAX_PLANS: usize = 4;

/// How long a stream waits for its turn to be compared.
pub const PLAN_WAIT: Duration = Duration::from_secs(30);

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
const ENROLLMENT_CHECK: Duration = Duration::from_secs(5);

/// Nodes the rate limit remembers; past it, those whose allowance is full are forgotten.
const MAX_LIMITED: usize = 65_536;

/// `status` with the retry hint the node reads (`torngat-retry-after-ms`).
pub fn retry_after(mut status: Status, wait: Duration) -> Status {
    let ms = u64::try_from(wait.as_millis()).unwrap_or(u64::MAX);
    status
        .metadata_mut()
        .insert("torngat-retry-after-ms", ms.into());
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

/// How often each authenticated node may open a stream: a full comparison each.
#[derive(Debug)]
pub struct SyncLimit {
    burst: u32,
    every: Duration,
    penalty: Duration,
    nodes: Mutex<HashMap<Name, Bucket>>,
}

impl Default for SyncLimit {
    fn default() -> Self {
        Self::new(OPEN_BURST, OPEN_EVERY, PENALTY)
    }
}

impl SyncLimit {
    pub fn new(burst: u32, every: Duration, penalty: Duration) -> Self {
        Self {
            burst: burst.max(1),
            every,
            penalty,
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
    pub fn admit(&self, node: &Name) -> Result<(), Duration> {
        self.admit_at(node, Instant::now())
    }

    fn admit_at(&self, node: &Name, now: Instant) -> Result<(), Duration> {
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        if nodes.len() >= MAX_LIMITED && !nodes.contains_key(node) {
            let burst = self.burst;
            nodes.retain(|_, b| b.tokens < burst || b.not_before.is_some_and(|t| t > now));
        }
        let b = nodes.entry(node.clone()).or_insert(Bucket {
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
    pub fn penalize(&self, node: &Name) {
        self.penalize_at(node, Instant::now());
    }

    fn penalize_at(&self, node: &Name, now: Instant) {
        let mut nodes = self.nodes.lock().unwrap_or_else(PoisonError::into_inner);
        nodes
            .entry(node.clone())
            .or_insert(Bucket {
                tokens: self.burst,
                at: now,
                not_before: None,
            })
            .not_before = Some(now + self.penalty);
    }
}

/// What every stream of the service shares.
#[derive(Debug, Clone)]
pub(crate) struct SyncCtx {
    pub index: NodeIndex,
    pub store: torngat_store::Store,
    pub limit: Arc<SyncLimit>,
    pub plans: Arc<Semaphore>,
    /// How long a stream waits for the index before its comparison.
    pub first_sync: Duration,
    /// [`INVENTORY_DEADLINE`], or a test's.
    pub inventory_deadline: Duration,
    /// [`PLAN_WAIT`], or a test's.
    pub plan_wait: Duration,
    /// [`SEND_WAIT`], or a test's.
    pub send_wait: Duration,
}

impl SyncCtx {
    /// The service's defaults, with a rate limit and plan bound of their own.
    pub fn new(index: NodeIndex, store: torngat_store::Store) -> Self {
        Self {
            index,
            store,
            limit: Arc::default(),
            plans: Arc::new(Semaphore::new(MAX_PLANS)),
            first_sync: crate::service::STREAM_SYNC,
            inventory_deadline: INVENTORY_DEADLINE,
            plan_wait: PLAN_WAIT,
            send_wait: SEND_WAIT,
        }
    }
}

/// What a node says about itself in its first page.
#[derive(Debug, Default)]
pub(crate) struct First {
    pub history: Vec<u8>,
    pub kinds: Vec<i32>,
}

/// Reads an inventory up to its last page, checking each page as it comes. A node that does
/// not hold to the bounds is refused (`INVALID_ARGUMENT`) before anything is planned.
pub(crate) async fn read_inventory<S>(up: &mut S) -> Result<(First, Vec<Held>), Status>
where
    S: Stream<Item = Result<SyncUp, Status>> + Unpin,
{
    let mut first: Option<First> = None;
    let mut held: Vec<Held> = Vec::new();
    loop {
        let page = up.next().await.ok_or_else(|| {
            Status::invalid_argument("the inventory ended before its last page")
        })??;
        if page.held.len() > INVENTORY_PAGE {
            return Err(Status::invalid_argument(format!(
                "more than {INVENTORY_PAGE} entries in a page"
            )));
        }
        if held.len() + page.held.len() > MAX_INVENTORY {
            return Err(Status::invalid_argument(format!(
                "more than {MAX_INVENTORY} entries"
            )));
        }
        if page.held.iter().any(|h| h.id.len() > MAX_ID_BYTES) {
            return Err(Status::invalid_argument(format!(
                "an id of more than {MAX_ID_BYTES} bytes"
            )));
        }
        if first.is_none() {
            if page.api_version != API_VERSION {
                return Err(Status::failed_precondition("api_version mismatch"));
            }
            if page.history.len() > MAX_HISTORY_BYTES {
                return Err(Status::invalid_argument(format!(
                    "a history of more than {MAX_HISTORY_BYTES} bytes"
                )));
            }
            if page.kinds.len() > MAX_KINDS {
                return Err(Status::invalid_argument(format!(
                    "more than {MAX_KINDS} kinds"
                )));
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

/// Runs one stream of `me` (whose certificate is `cert`): collects its inventory from `up`,
/// compares, sends the answer and the changes on `tx` until the stream ends: replaced by a newer
/// one, "compare again", the node's identity no longer admitting its certificate (checked in the
/// index at each wake, in the store every few seconds, and when the certificate expires), the
/// index unavailable or this controller no longer the confirmed leader, or the node gone.
pub(crate) async fn run<S>(
    cx: SyncCtx,
    me: Name,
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
    // A refused inventory holds the node back, and ends the stream with why.
    let refuse = async |status: Status| {
        cx.limit.penalize(&me);
        Counters::add(&counters.refused, 1);
        tracing::warn!(node = %me, code = ?status.code(), reason = status.message(),
            "a node's inventory is refused");
        out.finish(status).await;
    };
    let (first, inventory) =
        match tokio::time::timeout(cx.inventory_deadline, read_inventory(&mut up)).await {
            Ok(Ok(got)) => got,
            Ok(Err(e)) => return refuse(e).await,
            Err(_) => {
                let late = Status::deadline_exceeded("the inventory did not come in time");
                return refuse(late).await;
            }
        };
    drop(up);
    let unavailable = || {
        retry_after(
            Status::unavailable("sync is unavailable, retry"),
            OPEN_EVERY,
        )
    };
    // Plans at once are bounded: each holds up to one node's wanted set.
    let permit = match tokio::time::timeout(cx.plan_wait, cx.plans.clone().acquire_owned()).await {
        Ok(Ok(p)) => p,
        _ => {
            tracing::warn!(node = %me, "too many comparisons at once: a stream waits too long");
            out.finish(unavailable()).await;
            return;
        }
    };
    // The snapshot holds every write this controller answered before the stream was asked for.
    let deadline = tokio::time::Instant::now() + cx.first_sync;
    if !tokio::time::timeout_at(deadline, cx.index.sync())
        .await
        .unwrap_or(false)
    {
        out.finish(unavailable()).await;
        return;
    }
    let mut wake = cx.index.watch(&me);
    let opened = loop {
        wake.seen();
        match cx
            .index
            .open_stream(&me, &cert, &first.history, &first.kinds, tx.downgrade())
        {
            Ok(o) => break o,
            Err(NotOpened::Wait) => {
                if !matches!(
                    tokio::time::timeout_at(deadline, wake.changed()).await,
                    Ok(true)
                ) {
                    out.finish(unavailable()).await;
                    return;
                }
            }
            Err(NotOpened::Unavailable) => {
                out.finish(unavailable()).await;
                return;
            }
            Err(NotOpened::Refused(e)) => {
                out.finish(e).await;
                return;
            }
        }
    };
    let stream = opened.stream;
    let _close = Close {
        index: &cx.index,
        node: &me,
        stream,
    };
    let planned = plan(
        &opened.wanted,
        &opened.records,
        &inventory,
        &opened.declared,
    );
    drop(opened.wanted);
    drop(opened.records);
    let p = match planned {
        Ok(p) => p,
        Err(e) => {
            return refuse(Status::invalid_argument(format!("inventory refused: {e}"))).await;
        }
    };
    log_faults(&me, &p.faults, counters);
    Counters::add(&counters.unknown_kinds, p.unknown_kinds);
    Counters::add(&counters.undeclared, p.undeclared);
    Counters::add(&counters.unclaimed, p.unclaimed.len() as u64);
    if p.unknown_kinds > 0 {
        tracing::error!(node = %me, entries = p.unknown_kinds,
            "a node lists objects of kinds this controller does not know or it did not declare");
    }
    for (kind, id) in &p.unclaimed {
        tracing::warn!(node = %me, kind = ?kind, id = %id,
            "unclaimed: the node holds an object the controller has no record of; it keeps it");
    }
    let (puts, removes) = p.messages.iter().fold((0, 0), |(a, b), m| match m {
        torngat_proto::v1::sync_down::Msg::Put(_) => (a + 1, b),
        torngat_proto::v1::sync_down::Msg::Remove(_) => (a, b + 1),
        _ => (a, b),
    });
    let Some(answer) = cx.index.answer(&me, stream, &inventory, p, opened.compared) else {
        // Replaced, or ended meanwhile: the loop below says why.
        return end_now(&cx.index, &me, stream, &out).await;
    };
    drop(inventory);
    tracing::info!(node = %me, stream, rebase = opened.declared.rebase, puts, removes,
        compared = opened.compared, "a node compared");
    if !out.send(opened.start).await {
        return;
    }
    for m in answer {
        if !out.send(m).await {
            tracing::warn!(node = %me, stream, "a node did not take its answer in time");
            out.finish(compare_again()).await;
            return;
        }
    }
    drop(permit);
    follow(&cx, &me, &cert, stream, &opened.notify, &mut wake, &out).await;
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
    me: &Name,
    cert: &[u8],
    stream: u64,
    notify: &tokio::sync::Notify,
    wake: &mut crate::node_index::NodeWatch,
    out: &Tx<'_>,
) {
    let unavailable = || Status::unavailable("sync is unavailable, retry");
    // When the certificate expires (with a second of margin): the stream ends then.
    let mut expiry = torngat_pki::Validity::of(cert)
        .ok()
        .and_then(|v| Duration::try_from(v.not_after - OffsetDateTime::now_utc()).ok())
        .map(|d| tokio::time::Instant::now() + d + Duration::from_secs(1));
    let mut recheck = tokio::time::interval_at(
        tokio::time::Instant::now() + ENROLLMENT_CHECK,
        ENROLLMENT_CHECK,
    );
    loop {
        wake.seen();
        match cx.index.view(me, cert) {
            // Not confirmed lately: nothing is sent until it is, or until it is lost.
            View::Wait => {}
            View::Unavailable => {
                out.finish(unavailable()).await;
                return;
            }
            View::Refused(e) => {
                out.finish(e).await;
                return;
            }
            View::Ready(()) => loop {
                match cx.index.take(me, stream) {
                    Take::Msg(m) => {
                        if !out.send(m).await {
                            // A message was taken and is lost: the node must compare again.
                            tracing::warn!(node = %me, stream, "a node did not take a change in time");
                            out.finish(compare_again()).await;
                            return;
                        }
                    }
                    Take::Nothing => break,
                    Take::End(s) => {
                        out.finish(s).await;
                        return;
                    }
                }
            },
        }
        tokio::select! {
            () = notify.notified() => {}
            woken = wake.changed() => if !woken {
                out.finish(unavailable()).await;
                return;
            },
            _ = recheck.tick() => {
                if let Err(e) = identity::check_enrolled(&cx.store, me, cert).await {
                    out.finish(e).await;
                    return;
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
                    out.finish(e).await;
                    return;
                }
            }
            _ = out.tx.closed() => return,
        }
    }
}

#[cfg(test)]
mod tests;

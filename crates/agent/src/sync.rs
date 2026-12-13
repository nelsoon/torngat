//! The node's side of the `Sync` protocol, as a state machine with no I/O and no async: the
//! session feeds it what arrives and acts on what it returns.
//!
//! What it keeps is, for each `(kind, id)` the node holds, the revision and the object's bytes
//! (JSON of the `torngat_api` type of that kind; it never looks inside). Everything it holds is
//! wanted by the controller: an object the controller does not want on this node is dropped at
//! its `Remove`. From that it answers four questions:
//!
//! - what to list to the controller when a stream opens ([`SyncState::inventory_pages`]);
//! - what each message from the controller changes, and what a kind's handler must then do
//!   ([`SyncState::apply`] and [`Action`]);
//! - what to put in a heartbeat ([`SyncState::stream`], [`SyncState::seq`],
//!   [`SyncState::digest`]);
//! - which values from the controller to accept ([`accepted_interval`], [`accepted_retry_hint`]).
//!
//! Rules it enforces:
//!
//! - **Order.** A message is applied only if its `seq` is the previous one plus one. Otherwise
//!   nothing is applied and [`SyncError::CompareAgain`] tells the caller to open a new stream.
//! - **Every stream starts with `Start`** (seq 1, once), which carries the identifier of the
//!   controller's store history (random, not a time). A message that is malformed for where the
//!   stream is (a second `Start` or `Compared`, an id that is too long, empty for a normal kind or
//!   not empty for a one-object kind, a revision of `u64::MAX`, a history identifier of 0 or more
//!   than 32 bytes) is refused with [`SyncError::Protocol`]. A `Start` whose control protocol
//!   numbers share none with this node's, or are not of their form, is refused with
//!   [`SyncError::ControlProtocol`]: the stream ends before anything is applied.
//! - **Revisions never go back within one history.** A `Put` below the held revision, and a
//!   `Remove` below it, are refused ([`SyncError::Stale`]). When a stream's history differs from
//!   the one of the last stream that reached `Compared` (a controller restored from an older
//!   backup, whose revisions are lower), that stream is a *rebase*: during its comparison a `Put`
//!   and a `Remove` are taken whatever their revision. After it the normal rules apply again. A
//!   node with no such stream yet that holds something (its first comparison was cut) is in a
//!   rebase too: what it holds may be of a history the store no longer has.
//! - **The fence.** The node keeps the store history it last acted on and the highest revision
//!   it acted on in it ([`SyncState::fence`], kept on disk by the agent:
//!   [`crate::controllers::Fence`]). A `Compared` of that history at a lower revision (a leader
//!   deposed but not told yet, met after a restart) is refused ([`SyncError::BelowFence`]): the
//!   handlers get nothing from that stream. A comparison of another history starts the fence
//!   again.
//! - **A `Remove` drops the object** at once: it is no longer held, listed or in the digest, and
//!   its handler, which works from what is held, does what it does with an object it is not sent.
//!   A `Remove` of an object not held does nothing.
//! - **The handlers act on a complete comparison only.** Between a stream's `Start` and its
//!   `Compared` the state is partly updated; [`SyncState::compared`] is false until the
//!   `Compared`, and the caller hands nothing to the handlers before it. A stream that ends
//!   before its `Compared` (an incomplete answer, a controller that stopped serving) leaves the
//!   handlers with what the last complete comparison and its changes gave them; the next stream
//!   compares again from what is held, so nothing is stopped or dropped on such a stream's word.
//! - **Unknown kinds are skipped.** A message whose kind this node does not know (a newer
//!   controller) moves `seq` on, changes nothing else, and is counted ([`SyncState::skipped`]).
//!
//! A refused message (any [`SyncError`]) changes nothing, not even `seq`: the caller is expected
//! to open a new stream, which compares again.
//!
//! # The digest
//!
//! [`SyncState::digest`] is the XOR of the first 16 bytes of SHA-256 over an unambiguous encoding
//! of `(kind, id, revision)` of each held object (bytes are not part of it). The controller
//! computes the same digest from what it sent the node, at the same `seq`. Each change updates
//! the digest with at most two XORs, whatever the number of objects. It is a drift check between
//! two honest parties, not a security control: a node can only misreport itself.

use std::collections::BTreeMap;
use std::time::Duration;

use torngat_proto::protocol::{Mismatch, Speaks};
use torngat_proto::sync::{KNOWN_KINDS, is_single_object, known_kind as known, leaf, xor};
use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{Held, Kind, SyncDown};

/// Most objects held per kind; a `Put` of a new object beyond it is refused. Shared with the
/// controller, which refuses an inventory beyond it.
pub use torngat_proto::sync::MAX_OBJECTS_PER_KIND;

/// Longest id, in bytes.
pub use torngat_proto::sync::MAX_ID_BYTES;

/// Most bytes of JSON held in all. Shared with the controller, which keeps what it sends within
/// it.
pub use torngat_proto::sync::MAX_TOTAL_BYTES;

/// Longest history identifier, in bytes.
pub use torngat_proto::sync::MAX_HISTORY_BYTES;

/// Largest object (its JSON), in bytes. Shared with the controller.
pub use torngat_proto::sync::MAX_OBJECT_BYTES;

/// Most `Held` entries in one inventory page.
pub use torngat_proto::sync::INVENTORY_PAGE;

/// Bounds of the heartbeat interval the controller may set, in milliseconds.
pub const INTERVAL_MS: std::ops::RangeInclusive<u32> = 1_000..=30_000;

/// Longest retry hint accepted, in milliseconds.
pub const MAX_RETRY_HINT_MS: u64 = 60_000;

/// The heartbeat interval to use: `sent_ms` from the controller if it is within [`INTERVAL_MS`],
/// otherwise (0 means "keep" too) it keeps the current one.
pub fn accepted_interval(current: Duration, sent_ms: u32) -> Duration {
    if INTERVAL_MS.contains(&sent_ms) {
        Duration::from_millis(u64::from(sent_ms))
    } else {
        current
    }
}

/// How long the controller asked the node to wait before coming back, cut to
/// [`MAX_RETRY_HINT_MS`]. The caller still adds its own randomness.
pub fn accepted_retry_hint(sent_ms: u64) -> Duration {
    Duration::from_millis(sent_ms.min(MAX_RETRY_HINT_MS))
}

/// Why a message was refused. Nothing was applied.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SyncError {
    /// `seq` is not the previous one plus one: open a new stream (compare again).
    #[error("message {got} where {expected} was due: compare again")]
    CompareAgain { expected: u64, got: u64 },
    /// The message's revision is lower than the held object's.
    #[error("revision {got} is lower than the held {held}")]
    Stale { held: u64, got: u64 },
    /// The message is malformed for this state of the stream, or out of range.
    #[error("protocol error: {0}")]
    Protocol(&'static str),
    /// A `Put` that would take the JSON held beyond [`MAX_TOTAL_BYTES`].
    #[error("too much data held")]
    TooMuchData,
    /// A `Put` of a new object beyond [`MAX_OBJECTS_PER_KIND`].
    #[error("too many objects of this kind")]
    TooManyObjects,
    /// A `Put` of more than [`MAX_OBJECT_BYTES`].
    #[error("the object is too large")]
    TooLarge,
    /// A comparison of the history the node last acted on, made at a lower revision than one it
    /// acted on: a controller behind the leader (a deposed one).
    #[error("a comparison at revision {got}, below the revision {fence} this node acted on")]
    BelowFence { fence: u64, got: u64 },
    /// A `Start` whose control protocol numbers share none with this node's, or are not of their
    /// form: nothing of the stream is taken.
    #[error("{0}")]
    ControlProtocol(Mismatch),
}

/// What the node should do about an applied message, for the handler of the object's kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// The object is new or changed: take it from [`SyncState::get`].
    Apply(Kind, String),
    /// The object was dropped: the controller does not want it on this node.
    Removed(Kind, String),
}

/// One held object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The store revision of the held copy.
    pub revision: u64,
    /// The object, as sent (JSON).
    pub json: Vec<u8>,
}

/// What the node holds, and where it is in the current stream. See the module docs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SyncState {
    objects: BTreeMap<Kind, BTreeMap<String, Object>>,
    /// The last `seq` applied on the current stream.
    seq: u64,
    /// Between the start of a stream and its `Compared`.
    comparing: bool,
    /// The history the current stream announced in its `Start`.
    stream_history: Option<Vec<u8>>,
    /// The number the controller gave the current stream in its `Start` (0: none yet).
    stream: u64,
    /// The history of the last stream that reached `Compared`.
    history: Option<Vec<u8>>,
    /// The current stream's history differs from `history`, and its `Compared` is not here yet.
    rebase: bool,
    /// Bytes of JSON held.
    total_bytes: usize,
    digest: [u8; 16],
    skipped: u64,
    /// The history last acted on and the highest revision acted on in it.
    fence: Option<crate::controllers::Fence>,
    /// The control protocol numbers the node speaks ([`crate::controllers::Follow::speaks`]).
    speaks: Speaks,
}

impl Default for SyncState {
    fn default() -> Self {
        Self::new()
    }
}

impl SyncState {
    /// A node that holds nothing, before its first stream.
    pub fn new() -> Self {
        Self {
            objects: BTreeMap::new(),
            seq: 0,
            comparing: true,
            stream_history: None,
            stream: 0,
            history: None,
            rebase: false,
            total_bytes: 0,
            digest: [0; 16],
            skipped: 0,
            fence: None,
            speaks: Speaks::THIS_RELEASE,
        }
    }

    /// The control protocol numbers the node speaks: this release's unless a test says others.
    pub(crate) fn speaks(&self) -> Speaks {
        self.speaks
    }

    /// Speaks `speaks` from now on (tests: a node of another release).
    pub(crate) fn set_speaks(&mut self, speaks: Speaks) {
        self.speaks = speaks;
    }

    /// The fence the node kept (on disk) from an earlier run.
    pub fn set_fence(&mut self, fence: Option<crate::controllers::Fence>) {
        self.fence = fence;
    }

    /// The history last acted on and the highest revision acted on in it, to keep.
    pub fn fence(&self) -> Option<&crate::controllers::Fence> {
        self.fence.as_ref()
    }

    /// Raises the fence to `revision` of the current stream's history, once its comparison is
    /// complete (what the handlers act on).
    fn acted_on(&mut self, revision: u64) {
        if let Some(h) = &self.stream_history {
            self.fence = Some(crate::controllers::Fence::after(
                self.fence.as_ref(),
                h,
                revision,
            ));
        }
    }

    /// A new stream is opened: numbering starts again and the comparison phase begins. What is
    /// held and the remembered history stay.
    pub fn begin_stream(&mut self) {
        self.seq = 0;
        self.comparing = true;
        self.stream_history = None;
        self.stream = 0;
        self.rebase = false;
    }

    /// The inventory for a new stream, in pages of at most [`INVENTORY_PAGE`], ordered by kind
    /// and id. Never empty: a node that holds nothing gets one empty page, so the caller can
    /// still mark a last page. The caller sets `last` on the final one.
    pub fn inventory_pages(&self) -> Vec<Vec<Held>> {
        let all: Vec<Held> = self
            .iter()
            .map(|(kind, id, o)| Held {
                kind: kind as i32,
                id: id.to_owned(),
                revision: o.revision,
            })
            .collect();
        if all.is_empty() {
            return vec![Vec::new()];
        }
        all.chunks(INVENTORY_PAGE).map(<[Held]>::to_vec).collect()
    }

    /// Applies one message from the controller. See the module docs for the rules; on error
    /// nothing changed.
    pub fn apply(&mut self, down: SyncDown) -> Result<Vec<Action>, SyncError> {
        let expected = self.seq.saturating_add(1);
        if down.seq != expected {
            return Err(SyncError::CompareAgain {
                expected,
                got: down.seq,
            });
        }
        let first = self.seq == 0;
        match (&down.msg, first) {
            (Some(Msg::Start(_)), true) => {}
            (Some(Msg::Start(_)), false) => return Err(SyncError::Protocol("a second Start")),
            (_, true) => return Err(SyncError::Protocol("a stream starts with Start")),
            _ => {}
        }
        if let Some(m) = &down.msg {
            validate(m)?;
        }
        let actions = match down.msg {
            Some(Msg::Start(st)) => {
                if st.history.is_empty() || st.history.len() > MAX_HISTORY_BYTES {
                    return Err(SyncError::Protocol("a history of 1 to 32 bytes"));
                }
                if st.stream == 0 {
                    return Err(SyncError::Protocol("a stream number of 0"));
                }
                Mismatch::check(self.speaks, st.protocol, st.protocol_oldest)
                    .map_err(SyncError::ControlProtocol)?;
                // As the controller decides it: another history, or none yet while holding
                // something (a first comparison that was cut).
                self.rebase = match &self.history {
                    Some(e) => *e != st.history,
                    None => !self.objects.is_empty(),
                };
                self.stream_history = Some(st.history);
                self.stream = st.stream;
                Vec::new()
            }
            Some(Msg::Put(p)) => {
                let revision = p.revision;
                let actions = match known(p.kind) {
                    Some(kind) => self.put(kind, p.id, revision, p.json)?,
                    None => self.skip(),
                };
                if !self.comparing {
                    self.acted_on(revision);
                }
                actions
            }
            Some(Msg::Remove(r)) => {
                let revision = r.revision;
                let actions = match known(r.kind) {
                    Some(kind) => self.remove(kind, r.id, revision)?,
                    None => self.skip(),
                };
                if !self.comparing {
                    self.acted_on(revision);
                }
                actions
            }
            Some(Msg::Compared(c)) => {
                if !self.comparing {
                    return Err(SyncError::Protocol("a second Compared"));
                }
                if let (Some(f), Some(h)) = (&self.fence, &self.stream_history)
                    && f.refuses(h, c.revision)
                {
                    return Err(SyncError::BelowFence {
                        fence: f.revision,
                        got: c.revision,
                    });
                }
                self.comparing = false;
                self.rebase = false;
                self.history = self.stream_history.clone();
                self.acted_on(c.revision);
                Vec::new()
            }
            // A message of a type the node does not know how to read.
            None => self.skip(),
        };
        self.seq = expected;
        Ok(actions)
    }

    /// The held object, if any.
    pub fn get(&self, kind: Kind, id: &str) -> Option<&Object> {
        self.objects.get(&kind)?.get(id)
    }

    /// Everything held, ordered by kind and id.
    pub fn iter(&self) -> impl Iterator<Item = (Kind, &str, &Object)> {
        self.objects
            .iter()
            .flat_map(|(k, m)| m.iter().map(move |(id, o)| (*k, id.as_str(), o)))
    }

    /// How many objects are held.
    pub fn len(&self) -> usize {
        self.objects.values().map(BTreeMap::len).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The history of the last stream that reached `Compared`, for the first page of `SyncUp`
    /// (empty: none yet).
    pub fn history(&self) -> &[u8] {
        self.history.as_deref().unwrap_or_default()
    }

    /// The kinds this node handles, for the first page of `SyncUp`.
    pub fn handled_kinds() -> &'static [Kind] {
        &KNOWN_KINDS
    }

    /// The number the controller gave the current stream (0: none yet), for the heartbeat.
    pub fn stream(&self) -> u64 {
        self.stream
    }

    /// The last `seq` applied on the current stream (0: none), for the heartbeat.
    pub fn seq(&self) -> u64 {
        self.seq
    }

    /// The digest of what is held, for the heartbeat. See the module docs.
    pub fn digest(&self) -> [u8; 16] {
        self.digest
    }

    /// The digest computed again from what is held: for tests of [`SyncState::digest`].
    pub fn recompute_digest(&self) -> [u8; 16] {
        let mut d = [0; 16];
        for (kind, id, o) in self.iter() {
            xor(&mut d, &leaf(kind, id, o.revision));
        }
        d
    }

    /// Messages skipped so far because of a kind (or message type) this node does not know.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// The comparison of the current stream is complete (its `Compared` was applied).
    pub fn compared(&self) -> bool {
        !self.comparing
    }

    fn skip(&mut self) -> Vec<Action> {
        self.skipped = self.skipped.saturating_add(1);
        Vec::new()
    }

    fn put(
        &mut self,
        kind: Kind,
        id: String,
        revision: u64,
        json: Vec<u8>,
    ) -> Result<Vec<Action>, SyncError> {
        let done = self.put_in(kind, id, revision, json);
        // A refused `Put` leaves no trace, not even an empty map for its kind.
        if self.objects.get(&kind).is_some_and(BTreeMap::is_empty) {
            self.objects.remove(&kind);
        }
        done
    }

    fn put_in(
        &mut self,
        kind: Kind,
        id: String,
        revision: u64,
        json: Vec<u8>,
    ) -> Result<Vec<Action>, SyncError> {
        if json.len() > MAX_OBJECT_BYTES {
            return Err(SyncError::TooLarge);
        }
        let rebase = self.rebase;
        let map = self.objects.entry(kind).or_default();
        match map.get_mut(&id) {
            Some(held) => {
                if !rebase && revision < held.revision {
                    return Err(SyncError::Stale {
                        held: held.revision,
                        got: revision,
                    });
                }
                if self.total_bytes - held.json.len() + json.len() > MAX_TOTAL_BYTES {
                    return Err(SyncError::TooMuchData);
                }
                self.total_bytes = self.total_bytes - held.json.len() + json.len();
                xor(&mut self.digest, &leaf(kind, &id, held.revision));
                xor(&mut self.digest, &leaf(kind, &id, revision));
                *held = Object { revision, json };
            }
            None => {
                if map.len() >= MAX_OBJECTS_PER_KIND {
                    return Err(SyncError::TooManyObjects);
                }
                if self.total_bytes + json.len() > MAX_TOTAL_BYTES {
                    return Err(SyncError::TooMuchData);
                }
                self.total_bytes += json.len();
                xor(&mut self.digest, &leaf(kind, &id, revision));
                map.insert(id.clone(), Object { revision, json });
            }
        }
        Ok(vec![Action::Apply(kind, id)])
    }

    fn remove(&mut self, kind: Kind, id: String, revision: u64) -> Result<Vec<Action>, SyncError> {
        let Some(map) = self.objects.get_mut(&kind) else {
            // Nothing held: nothing to take away.
            return Ok(Vec::new());
        };
        let Some(held) = map.get(&id) else {
            return Ok(Vec::new());
        };
        if !self.rebase && revision < held.revision {
            return Err(SyncError::Stale {
                held: held.revision,
                got: revision,
            });
        }
        if let Some(o) = map.remove(&id) {
            self.total_bytes -= o.json.len();
            xor(&mut self.digest, &leaf(kind, &id, o.revision));
        }
        if map.is_empty() {
            self.objects.remove(&kind);
        }
        Ok(vec![Action::Removed(kind, id)])
    }
}

/// Checks that need no state: ranges, and the shape of ids of the kinds the node knows.
fn validate(msg: &Msg) -> Result<(), SyncError> {
    let (revision, ident) = match msg {
        Msg::Put(p) => (Some(p.revision), Some((p.kind, &p.id))),
        Msg::Remove(r) => (Some(r.revision), Some((r.kind, &r.id))),
        Msg::Compared(c) => (Some(c.revision), None),
        Msg::Start(_) => (None, None),
    };
    if revision == Some(u64::MAX) {
        return Err(SyncError::Protocol("revision out of range"));
    }
    if let Some((kind, id)) = ident
        && let Some(kind) = known(kind)
    {
        if id.len() > MAX_ID_BYTES {
            return Err(SyncError::Protocol("id too long"));
        }
        // One object per node for these kinds, with no id; every other kind needs one.
        let single = is_single_object(kind);
        if single != id.is_empty() {
            return Err(SyncError::Protocol(if single {
                "an id for a kind of one object"
            } else {
                "no id"
            }));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests;

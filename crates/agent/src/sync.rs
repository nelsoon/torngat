//! The node's side of the `Sync` protocol, as a state machine with no I/O and no async: the
//! session feeds it what arrives and acts on what it returns.
//!
//! What it keeps is, for each `(kind, id)` the node holds, the revision and the object's bytes
//! (JSON of the `torngat_api` type of that kind; it never looks inside), plus a small standing:
//! wanted, unclaimed, or to be removed. From that it answers four questions:
//!
//! - what to list to the controller when a stream opens ([`SyncState::inventory_pages`]);
//! - what each message from the controller changes, and what a kind's handler must then do
//!   ([`SyncState::apply`] and [`Action`]);
//! - what to put in a heartbeat ([`SyncState::cursor`], [`SyncState::seq`],
//!   [`SyncState::digest`]);
//! - which values from the controller to accept ([`accepted_interval`], [`accepted_retry_hint`]).
//!
//! Rules it enforces:
//!
//! - **Order.** A message is applied only if its `seq` is the previous one plus one. Otherwise
//!   nothing is applied and [`SyncError::CompareAgain`] tells the caller to open a new stream.
//! - **Every stream starts with `Start`** (seq 1, once), which carries the identifier of the
//!   controller's store history (random, not a time). A message that is malformed for where the stream is (a second
//!   `Start` or `Compared`, an `Unknown` after `Compared`, an id that is too long, empty for a
//!   normal kind or not empty for a one-object kind, a revision of `u64::MAX`, a history identifier
//!   of 0 or more than 32 bytes) is refused with [`SyncError::Protocol`].
//! - **Revisions never go back within one history.** A `Put` below the held revision, and a
//!   `Remove` below it, are refused ([`SyncError::Stale`]). When a stream's history differs from the
//!   one of the last stream that reached `Compared` (a controller restored from an older backup,
//!   whose revisions are lower), that stream is a *rebase*: during its comparison a `Put` and a
//!   `Remove` are taken whatever their revision, and `Compared` sets the cursor to its revision,
//!   also if that is lower. After it the normal rules apply again.
//! - **Nothing leaves by itself.** An object is dropped from the state only by
//!   [`SyncState::removed`], which the caller calls once the work of a `Remove` is done, and only
//!   for an object a `Remove` marked. Absence from the controller's answer, an `Unknown`, a kind
//!   this node does not know: none of them removes anything.
//! - **Unknown kinds are skipped.** A message whose kind this node does not know (a newer
//!   controller), and a `Remove` whose reason is not one of the known ones, move `seq` on, change
//!   nothing else, and are counted ([`SyncState::skipped`]). Such a `Remove` never removes.
//! - **A removal goes on until a `Put` cancels it.** An object the node is removing is listed in
//!   the inventory with `removing` set. If the comparison sends nothing for it, or says `Unknown`
//!   (a restored controller with no record), the removal continues and the object is not marked
//!   unclaimed: the removal came from a real `Remove`. Only a newer `Put` (any `Put` in a
//!   rebase) cancels it.
//! - **Unclaimed lasts one stream.** An `Unknown` marks the object unclaimed; the next
//!   [`SyncState::begin_stream`] makes it wanted again, and the new comparison says `Unknown`
//!   again if it is still true.
//!
//! A refused message (any [`SyncError`]) changes nothing, not even `seq`: the caller is expected
//! to open a new stream, which compares again.
//!
//! # The cursor
//!
//! [`SyncState::cursor`] is the highest store revision `R` such that every message the controller
//! sent with a revision up to `R` has been recorded here (taken into the state; the work behind
//! it may still run). Messages of one stream are applied one at a time, in order, so received
//! means recorded. What follows from that:
//!
//! - In the answer to the inventory the controller sends differences in any order, so a message's
//!   revision says nothing about the ones still to come. The cursor therefore does not move
//!   during the comparison. [`Compared`](torngat_proto::v1::Compared)`{ revision }` says that
//!   node and controller agree as of that revision: on it the cursor goes up to that revision.
//!   A stream that ends before `Compared` leaves the cursor where it was.
//! - After `Compared`, changes arrive in store order. Each `Put`, `Remove` (and each skipped
//!   message of an unknown kind that carries a revision) raises the cursor to its revision once
//!   applied. `Unknown` carries none. A skipped `Remove` (unknown kind, or a reason the node does
//!   not know) does not move it: the node did not record a removal, and the controller keeps its
//!   record only as long as the cursor is below it. A later message with a higher revision still
//!   carries the cursor past it; the object then stays held, and the next comparison finds it
//!   without a record: unclaimed, never removed.
//! - The cursor never goes down within one history, also not on a new stream: records the
//!   controller dropped because of it must not come back. Only the `Compared` of a rebase stream
//!   sets it, to the revision of the restored history.
//! - A message refused for any reason does not move it.
//!
//! # Revisions of the old history
//!
//! At the `Compared` of a rebase stream, every held object that is not wanted (unclaimed, or
//! being removed) gets revision 0, and the revision of a removal becomes 0 too: those revisions
//! belong to the history that was replaced, and keeping them would make the node refuse for ever
//! an object that is created later in the new history at a lower revision. Wanted objects keep
//! theirs (they were put in this stream or match). The digest is not touched: only wanted
//! objects are in it.
//!
//! # The digest
//!
//! [`SyncState::digest`] is the XOR of the first 16 bytes of SHA-256 over an unambiguous encoding
//! of `(kind, id, revision)` of each held object whose standing is [`Standing::Wanted`] (bytes are
//! not part of it). The controller computes the same digest from what it wants on the node, at
//! the same `seq`: it has no unclaimed objects, and it stops wanting an object at its `Remove`,
//! not when the work ends. So a `Remove` that marks an object and an `Unknown` take it out at that
//! message, [`SyncState::removed`] does not change the digest, and a `Put` that makes an object
//! wanted again puts it back. Each change updates the digest with at most two XORs, whatever the
//! number of objects. It is a drift check between two honest parties, not a security control: a
//! node can only misreport itself.

use std::collections::BTreeMap;
use std::time::Duration;

use torngat_proto::sync::{KNOWN_KINDS, is_single_object, known_kind as known, leaf, xor};
use torngat_proto::v1::sync_down::Msg;
use torngat_proto::v1::{Held, Kind, SyncDown, remove::Reason};

/// Most objects held per kind, whatever their standing; a `Put` of a new object beyond it is
/// refused. Shared with the controller, which refuses an inventory beyond it.
pub use torngat_proto::sync::MAX_OBJECTS_PER_KIND;

/// Longest id, in bytes.
pub use torngat_proto::sync::MAX_ID_BYTES;

/// Most bytes of JSON held in all, whatever the standing of the objects. Shared with the
/// controller, which keeps what it sends within it.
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
}

/// What the node should do about an applied message, for the handler of the object's kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    /// The object is new or changed: take it from [`SyncState::get`].
    Apply(Kind, String),
    /// The object was being removed and is wanted again (a newer `Put`): the handler decides what
    /// to do with the work in progress. Always followed by `Apply` for the same object.
    CancelRemoval(Kind, String),
    /// Start taking the object away. When it is gone, call [`SyncState::removed`].
    StartRemoval(Kind, String, Reason),
    /// The controller has no record of the object: keep it, show it as unclaimed.
    MarkUnclaimed(Kind, String),
}

/// How the controller stands towards a held object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// Assigned by the controller.
    Wanted,
    /// The controller said it has no record of it.
    Unclaimed,
    /// To be taken away, as a `Remove` asked; held until [`SyncState::removed`].
    Removing { reason: Reason, revision: u64 },
}

/// One held object.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Object {
    /// The store revision of the held copy.
    pub revision: u64,
    /// The object, as sent (JSON).
    pub json: Vec<u8>,
    pub standing: Standing,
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
    cursor: u64,
    digest: [u8; 16],
    skipped: u64,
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
            cursor: 0,
            digest: [0; 16],
            skipped: 0,
        }
    }

    /// A new stream is opened: numbering starts again and the comparison phase begins. What is
    /// held, the cursor and the remembered history stay. Unclaimed objects become wanted again (the
    /// comparison says `Unknown` again if it is still true); no action is emitted for that.
    pub fn begin_stream(&mut self) {
        self.seq = 0;
        self.comparing = true;
        self.stream_history = None;
        self.stream = 0;
        self.rebase = false;
        for (kind, map) in &mut self.objects {
            for (id, o) in map
                .iter_mut()
                .filter(|(_, o)| o.standing == Standing::Unclaimed)
            {
                o.standing = Standing::Wanted;
                xor(&mut self.digest, &leaf(*kind, id, o.revision));
            }
        }
    }

    /// The inventory for a new stream, in pages of at most [`INVENTORY_PAGE`], ordered by kind
    /// and id. Everything held is listed, including objects to be removed and unclaimed ones.
    /// Never empty: a node that holds nothing gets one empty page, so the caller can still mark
    /// a last page. The caller sets `last` on the final one.
    pub fn inventory_pages(&self) -> Vec<Vec<Held>> {
        let all: Vec<Held> = self
            .iter()
            .map(|(kind, id, o)| Held {
                kind: kind as i32,
                id: id.to_owned(),
                revision: o.revision,
                removing: matches!(o.standing, Standing::Removing { .. }),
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
        // The revision the message carries, if any, and what the handlers must do.
        let (actions, revision) = match down.msg {
            Some(Msg::Start(st)) => {
                if st.history.is_empty() || st.history.len() > MAX_HISTORY_BYTES {
                    return Err(SyncError::Protocol("a history of 1 to 32 bytes"));
                }
                if st.stream == 0 {
                    return Err(SyncError::Protocol("a stream number of 0"));
                }
                self.rebase = self.history.as_ref().is_some_and(|e| *e != st.history);
                self.stream_history = Some(st.history);
                self.stream = st.stream;
                (Vec::new(), None)
            }
            Some(Msg::Put(p)) => match known(p.kind) {
                Some(kind) => (self.put(kind, p.id, p.revision, p.json)?, Some(p.revision)),
                None => (self.skip(), Some(p.revision)),
            },
            Some(Msg::Remove(r)) => match (known(r.kind), removal_reason(r.reason)) {
                (Some(kind), Some(reason)) => (
                    self.remove(kind, r.id, r.revision, reason)?,
                    Some(r.revision),
                ),
                // Not a removal this node can carry out: it moves nothing, the cursor included.
                _ => (self.skip(), None),
            },
            Some(Msg::Unknown(u)) => {
                if !self.comparing {
                    return Err(SyncError::Protocol("Unknown after Compared"));
                }
                match known(u.kind) {
                    Some(kind) => (self.unclaim(kind, u.id), None),
                    None => (self.skip(), None),
                }
            }
            Some(Msg::Compared(c)) => {
                if !self.comparing {
                    return Err(SyncError::Protocol("a second Compared"));
                }
                self.comparing = false;
                if std::mem::take(&mut self.rebase) {
                    self.cursor = c.revision;
                    // The revisions of what is not wanted belong to the old history: a later
                    // `Put` of the new history, at a lower revision, must not be refused as
                    // stale for ever. They are not in the digest.
                    for o in self.objects.values_mut().flat_map(BTreeMap::values_mut) {
                        if o.standing != Standing::Wanted {
                            o.revision = 0;
                            if let Standing::Removing { revision, .. } = &mut o.standing {
                                *revision = 0;
                            }
                        }
                    }
                }
                self.history = self.stream_history.clone();
                (Vec::new(), Some(c.revision))
            }
            // A message of a type the node does not know how to read.
            None => (self.skip(), None),
        };
        self.seq = expected;
        if let (false, Some(r)) = (self.comparing, revision) {
            self.cursor = self.cursor.max(r);
        }
        Ok(actions)
    }

    /// The work of a `Remove` for this object is done: drops it from the state. Does nothing and
    /// returns false unless the object is held and marked by a `Remove`.
    pub fn removed(&mut self, kind: Kind, id: &str) -> bool {
        let Some(map) = self.objects.get_mut(&kind) else {
            return false;
        };
        match map.get(id) {
            Some(o) if matches!(o.standing, Standing::Removing { .. }) => {
                // Already out of the digest since its `Remove`.
                if let Some(o) = map.remove(id) {
                    self.total_bytes -= o.json.len();
                }
                true
            }
            _ => false,
        }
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

    /// The highest store revision up to which everything sent is recorded here. See the module
    /// docs.
    pub fn cursor(&self) -> u64 {
        self.cursor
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

    /// The digest of the wanted objects, for the heartbeat. See the module docs.
    pub fn digest(&self) -> [u8; 16] {
        self.digest
    }

    /// The digest computed again from the wanted objects: for tests of [`SyncState::digest`].
    pub fn recompute_digest(&self) -> [u8; 16] {
        let mut d = [0; 16];
        for (kind, id, o) in self
            .iter()
            .filter(|(_, _, o)| o.standing == Standing::Wanted)
        {
            xor(&mut d, &leaf(kind, id, o.revision));
        }
        d
    }

    /// Messages skipped so far because of a kind (or message type) this node does not know.
    pub fn skipped(&self) -> u64 {
        self.skipped
    }

    /// The comparison phase of the current stream is over.
    pub fn compared(&self) -> bool {
        !self.comparing
    }

    /// The current stream is a rebase (its history is not the one of the last stream that
    /// reached `Compared`), and its `Compared` is not here yet.
    pub fn rebasing(&self) -> bool {
        self.rebase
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
                // Against a removal, the removal's revision counts: a `Put` must be newer than it (and
                // not below the held revision, which a rebase may have left above it).
                let (floor, cancels) = match held.standing {
                    Standing::Removing { revision, .. } => {
                        (revision.saturating_add(1).max(held.revision), true)
                    }
                    _ => (held.revision, false),
                };
                if !rebase && revision < floor {
                    return Err(SyncError::Stale {
                        held: floor,
                        got: revision,
                    });
                }
                if self.total_bytes - held.json.len() + json.len() > MAX_TOTAL_BYTES {
                    return Err(SyncError::TooMuchData);
                }
                self.total_bytes = self.total_bytes - held.json.len() + json.len();
                if held.standing == Standing::Wanted {
                    xor(&mut self.digest, &leaf(kind, &id, held.revision));
                }
                xor(&mut self.digest, &leaf(kind, &id, revision));
                *held = Object {
                    revision,
                    json,
                    standing: Standing::Wanted,
                };
                if cancels {
                    return Ok(vec![
                        Action::CancelRemoval(kind, id.clone()),
                        Action::Apply(kind, id),
                    ]);
                }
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
                map.insert(
                    id.clone(),
                    Object {
                        revision,
                        json,
                        standing: Standing::Wanted,
                    },
                );
            }
        }
        Ok(vec![Action::Apply(kind, id)])
    }

    fn remove(
        &mut self,
        kind: Kind,
        id: String,
        revision: u64,
        reason: Reason,
    ) -> Result<Vec<Action>, SyncError> {
        let Some(held) = self.objects.get_mut(&kind).and_then(|m| m.get_mut(&id)) else {
            // Nothing held: nothing to take away.
            return Ok(Vec::new());
        };
        if matches!(held.standing, Standing::Removing { .. }) {
            // Already on its way (the comparison of a new stream asks again, also after a rebase
            // took it below the object's revision).
            return Ok(Vec::new());
        }
        if !self.rebase && revision < held.revision {
            return Err(SyncError::Stale {
                held: held.revision,
                got: revision,
            });
        }
        if held.standing == Standing::Wanted {
            xor(&mut self.digest, &leaf(kind, &id, held.revision));
        }
        held.standing = Standing::Removing { reason, revision };
        Ok(vec![Action::StartRemoval(kind, id, reason)])
    }

    fn unclaim(&mut self, kind: Kind, id: String) -> Vec<Action> {
        match self.objects.get_mut(&kind).and_then(|m| m.get_mut(&id)) {
            Some(held) if held.standing == Standing::Wanted => {
                xor(&mut self.digest, &leaf(kind, &id, held.revision));
                held.standing = Standing::Unclaimed;
                vec![Action::MarkUnclaimed(kind, id)]
            }
            _ => Vec::new(),
        }
    }
}

/// The reason of a removal, if it is one the node knows.
fn removal_reason(reason: i32) -> Option<Reason> {
    Reason::try_from(reason)
        .ok()
        .filter(|r| *r != Reason::Unspecified)
}

/// Checks that need no state: ranges, and the shape of ids of the kinds the node knows.
fn validate(msg: &Msg) -> Result<(), SyncError> {
    let (revision, ident) = match msg {
        Msg::Put(p) => (Some(p.revision), Some((p.kind, &p.id))),
        Msg::Remove(r) => (Some(r.revision), Some((r.kind, &r.id))),
        Msg::Unknown(u) => (None, Some((u.kind, &u.id))),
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

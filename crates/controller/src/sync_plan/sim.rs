//! Random operations against the node's real state machine (`torngat_agent::sync::SyncState`).
//!
//! A model store holds objects (assigned to one of two nodes), removal records and the
//! store's revision and history. The controller side is the code under test: [`plan`],
//! [`Outgoing`] and [`may_prune`]. Per node, connections drop at random points (also before
//! `Compared`), messages are lost or replaced by a message the node skips, removals finish long
//! after they began, the store is restored to an older snapshot under a new history, records are
//! pruned by the rule from the node's cursor, late heartbeats of an earlier stream arrive, and a
//! node sometimes lies in its inventory about what it is removing. One node may not declare a
//! kind the store has objects of, and some objects have ids the node would refuse.
//!
//! The controller learns about the node only from what a `SyncUp` carries (its history, its kinds,
//! its inventory) and what a heartbeat carries (stream, seq, cursor, digest).
//!
//! What is checked, after each comparison and at quiet points:
//! - the node's wanted objects are exactly what the store wants on it, of the kinds it declared
//!   and that it can take;
//! - both digests agree at equal `seq`, and a heartbeat verdict tells the truth;
//! - a `Remove` is only ever planned or queued while a record for it exists, and the node starts
//!   a removal only for one of those;
//! - an object the store wants is never left in removal after a comparison;
//! - a record is never pruned while the node holds the object, and after pruning and
//!   reconnecting the node holds nothing a pruned record should have removed except as
//!   unclaimed (shown by `Unknown`) or already on its way out;
//! - the faults of a comparison are exactly the ones the model expects;
//! - a node that lies about `removing` only affects itself, and the next honest comparison
//!   repairs it.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use torngat_agent::sync::{Action, Standing, SyncError, SyncState};

use super::*;

const NODES: usize = 2;
const KINDS: [Kind; 5] = [
    Kind::Instance,
    Kind::Volume,
    Kind::Pool,
    Kind::Image,
    Kind::Networks,
];
/// A kind number this controller does not know.
const FUTURE_KIND: i32 = 99;

struct Rng(u64);
impl Rng {
    /// splitmix64.
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A node and an object of it.
type SKey = (usize, ObjectKey);

/// What the model store keeps, and what a restore brings back.
#[derive(Clone)]
struct Store {
    rev: u64,
    history: u8,
    objects: BTreeMap<SKey, (u64, Vec<u8>)>,
    records: BTreeMap<SKey, RemovalRecord>,
    /// The store revision at which an object's own "gone" report was accepted (a report of the
    /// current history).
    gone_reports: BTreeMap<SKey, u64>,
}

impl Store {
    fn wanted_for(&self, n: usize) -> BTreeMap<ObjectKey, Wanted<Vec<u8>>> {
        self.objects
            .iter()
            .filter(|((m, _), _)| *m == n)
            .map(|((_, k), (rev, json))| {
                (
                    k.clone(),
                    Wanted {
                        revision: *rev,
                        json: json.clone(),
                    },
                )
            })
            .collect()
    }

    fn records_for(&self, n: usize) -> BTreeMap<ObjectKey, RemovalRecord> {
        self.records
            .iter()
            .filter(|((m, _), _)| *m == n)
            .map(|((_, k), r)| (k.clone(), *r))
            .collect()
    }
}

/// What a heartbeat carried: stream, seq, cursor.
type Heartbeat = (u64, u64, u64);

/// One node and the controller's stream to it.
struct Link {
    node: SyncState,
    out: Outgoing,
    /// The kind this node leaves out of its declaration, though the store has objects of it.
    omit: Option<Kind>,
    /// A stream that reached `Compared` is open.
    up: bool,
    /// The number the next stream gets.
    next_stream: u64,
    /// The last heartbeat received, and the one before the current stream (a late one can still
    /// arrive).
    hb: Heartbeat,
    old_hb: Option<Heartbeat>,
    /// What the last comparison found: the keys the node listed, the records it found absent
    /// (with their revision), the objects it was to hold unclaimed, and the ones it was removing
    /// without a record.
    listed: BTreeSet<ObjectKey>,
    absent: BTreeMap<ObjectKey, u64>,
    unclaimed: BTreeSet<ObjectKey>,
    lingering: BTreeSet<ObjectKey>,
    /// Keys a `Put` was emitted for since that comparison.
    put_since: BTreeSet<ObjectKey>,
    /// What the controller has sent as wanted: the digest's truth.
    sent_wanted: BTreeMap<ObjectKey, u64>,
    /// Keys for which a `Remove` was planned or queued with a record in the store.
    planned_removes: BTreeSet<ObjectKey>,
    /// Removals the node finished whose report has not reached the store.
    pending_reports: BTreeSet<ObjectKey>,
    /// Records pruned since the last comparison.
    pruned: Vec<ObjectKey>,
    /// The last comparison was made from a lying inventory.
    lied: bool,
}

impl Link {
    fn new(omit: Option<Kind>) -> Self {
        Self {
            node: SyncState::new(),
            out: Outgoing::new(6, 500, 3),
            omit,
            up: false,
            next_stream: 1,
            hb: (0, 0, 0),
            old_hb: None,
            listed: BTreeSet::new(),
            absent: BTreeMap::new(),
            unclaimed: BTreeSet::new(),
            lingering: BTreeSet::new(),
            put_since: BTreeSet::new(),
            sent_wanted: BTreeMap::new(),
            planned_removes: BTreeSet::new(),
            pending_reports: BTreeSet::new(),
            pruned: Vec::new(),
            lied: false,
        }
    }

    fn node_wanted(&self) -> BTreeMap<ObjectKey, (u64, Vec<u8>)> {
        self.node
            .iter()
            .filter(|(_, _, o)| o.standing == Standing::Wanted)
            .map(|(k, id, o)| ((k, id.to_owned()), (o.revision, o.json.clone())))
            .collect()
    }

    fn marked(&self) -> Vec<ObjectKey> {
        self.node
            .iter()
            .filter(|(_, _, o)| matches!(o.standing, Standing::Removing { .. }))
            .map(|(k, id, _)| (k, id.to_owned()))
            .collect()
    }

    /// The kinds the node puts in its `SyncUp`: what it handles, less `omit`, and one this
    /// controller does not know.
    fn declared_kinds(&self) -> Vec<i32> {
        SyncState::handled_kinds()
            .iter()
            .filter(|k| Some(**k) != self.omit)
            .map(|k| *k as i32)
            .chain([FUTURE_KIND])
            .collect()
    }
}

/// An id the node would refuse.
fn too_long(id: &str) -> bool {
    id.len() > MAX_ID_BYTES
}

struct Sim {
    rng: Rng,
    store: Store,
    links: Vec<Link>,
    snapshot: Option<Store>,
    /// Faults (drops, lost and replaced messages, lies, late heartbeats) are off while settling.
    faults: bool,
    /// A connection was opened since the flag was last cleared.
    connected: bool,
}

impl Sim {
    fn new(seed: u64) -> Self {
        let omit = seed.is_multiple_of(2).then_some(Kind::Pool);
        Self {
            rng: Rng(seed),
            store: Store {
                rev: 1,
                history: 1,
                objects: BTreeMap::new(),
                records: BTreeMap::new(),
                gone_reports: BTreeMap::new(),
            },
            links: vec![Link::new(None), Link::new(omit)],
            snapshot: None,
            faults: true,
            connected: false,
        }
    }

    fn bytes(&mut self) -> Vec<u8> {
        let n = self.rng.below(24);
        (0..n).map(|_| self.rng.next() as u8).collect()
    }

    fn fault(&mut self, one_in: usize) -> bool {
        self.faults && self.rng.below(one_in) == 0
    }

    /// Does the node get objects of this kind.
    fn declares(&self, n: usize, kind: Kind) -> bool {
        Some(kind) != self.links[n].omit
    }

    /// What the store wants on node `n` that the node declared and can take.
    fn eff_wanted(&self, n: usize) -> BTreeMap<ObjectKey, Wanted<Vec<u8>>> {
        let mut w = self.store.wanted_for(n);
        w.retain(|k, _| self.declares(n, k.0) && !too_long(&k.1));
        w
    }

    /// The objects and records of node `n` the model expects a fault for.
    fn expected_faults(&self, n: usize) -> BTreeSet<ObjectKey> {
        self.store
            .objects
            .keys()
            .chain(self.store.records.keys())
            .filter(|(m, (kind, id))| *m == n && self.declares(n, *kind) && too_long(id))
            .map(|(_, k)| k.clone())
            .collect()
    }

    /// Delivers one message to the node and checks what must hold after any delivery.
    fn deliver(&mut self, n: usize, d: SyncDown) -> Result<(), SyncError> {
        let l = &mut self.links[n];
        let actions = l.node.apply(d)?;
        for a in actions {
            if let Action::StartRemoval(kind, id, _) = a {
                let k = (kind, id);
                assert!(
                    l.planned_removes.remove(&k),
                    "the node started removing {k:?} with no Remove planned from a record"
                );
            }
        }
        assert_eq!(l.node.digest(), l.node.recompute_digest(), "node digest");
        Ok(())
    }

    /// Opens a new stream to node `n` and runs the comparison, with a chance of a drop at any
    /// point before `Compared`.
    fn connect(&mut self, n: usize) {
        self.connected = true;
        let store = self.store.clone();
        let lie = self.fault(8);
        let drop_at = self.fault(3).then(|| self.rng.below(12));
        let extra_kind = self.fault(4);
        let l = &mut self.links[n];
        l.up = false;
        l.old_hb = Some(l.hb);
        l.node.begin_stream();
        // The first page of the node's `SyncUp`: all the controller learns about the node.
        let mut inventory: Vec<Held> = l.node.inventory_pages().concat();
        if extra_kind {
            inventory.push(Held {
                kind: FUTURE_KIND,
                id: "future".into(),
                revision: 3,
                removing: false,
            });
        }
        let history_bytes = [store.history];
        let first = SyncUp {
            api_version: "v1alpha1".into(),
            held: inventory.clone(),
            last: true,
            history: l.node.history().to_vec(),
            kinds: l.declared_kinds(),
        };
        let honest_inventory = inventory.clone();
        let mut lied = false;
        if lie && !inventory.is_empty() {
            let i = self.rng.below(inventory.len());
            inventory[i].removing = !inventory[i].removing;
            lied = true;
        }
        let declared = Declared::from_first_page(&first, &history_bytes);
        let wanted = store.wanted_for(n);
        let records = store.records_for(n);
        let p =
            plan(&wanted, &records, &inventory, &declared).expect("the node's inventory is good");
        // The faults are the ones the model expects, and nothing else.
        let faulted: BTreeSet<ObjectKey> = p
            .faults
            .iter()
            .map(|f| match f {
                Fault::Undeliverable {
                    kind,
                    id,
                    why: Undeliverable::IdTooLong,
                } => (*kind, id.clone()),
                other => panic!("an unexpected fault: {other:?}"),
            })
            .collect();
        assert_eq!(faulted, self.expected_faults(n), "node {n}: faults");
        assert_eq!(
            p.unknown_kinds,
            u64::from(extra_kind) + self.unknown_listed(n, &inventory)
        );
        for m in &p.messages {
            if let Msg::Remove(r) = m {
                let k = (known_kind(r.kind).unwrap(), r.id.clone());
                let rec = records
                    .get(&k)
                    .unwrap_or_else(|| panic!("Remove for {k:?} planned with no record"));
                assert_eq!((rec.revision, rec.reason as i32), (r.revision, r.reason));
                self.links[n].planned_removes.insert(k);
            }
        }
        let l = &mut self.links[n];
        let stream = l.next_stream;
        l.next_stream += 1;
        let start = l
            .out
            .begin(&history_bytes, stream, &wanted, &declared)
            .unwrap();
        let mut bodies = p.messages.clone();
        for i in (1..bodies.len()).rev() {
            let j = self.rng.below(i + 1);
            bodies.swap(i, j);
        }
        let mut msgs = vec![start];
        msgs.extend(self.links[n].out.answer(bodies, store.rev));
        let last = msgs.len() - 1;
        for (i, m) in msgs.into_iter().enumerate() {
            // The connection drops before this message, possibly before `Compared`.
            if i > 0 && drop_at == Some(i) {
                return;
            }
            if let Err(e) = self.deliver(n, m) {
                panic!("the answer to an inventory is refused: {e:?} (message {i} of {last})");
            }
        }
        let eff = self.eff_wanted(n);
        let l = &mut self.links[n];
        l.up = true;
        l.lied = lied;
        l.listed = honest_inventory
            .iter()
            .filter_map(|h| known_kind(h.kind).map(|k| (k, h.id.clone())))
            .collect();
        l.lingering = honest_inventory
            .iter()
            .filter(|h| h.removing)
            .filter_map(|h| known_kind(h.kind).map(|k| (k, h.id.clone())))
            .filter(|k| !wanted.contains_key(k) && !records.contains_key(k))
            .collect();
        l.absent = p.gone.iter().cloned().collect();
        l.unclaimed = p.unclaimed.iter().cloned().collect();
        // What the comparison itself sent counts as sent.
        l.put_since = p
            .messages
            .iter()
            .filter_map(|m| match m {
                Msg::Put(p) => Some((known_kind(p.kind)?, p.id.clone())),
                _ => None,
            })
            .collect();
        l.sent_wanted = eff.iter().map(|(k, w)| (k.clone(), w.revision)).collect();
        // Everything pruned is gone from the node or on its way out, or shown as unknown.
        for k in std::mem::take(&mut l.pruned) {
            if wanted.contains_key(&k) {
                continue;
            }
            if let Some(o) = l.node.get(k.0, &k.1) {
                assert!(
                    o.standing != Standing::Wanted,
                    "{k:?} kept running after its record was pruned"
                );
            }
        }
        // A lying node is only checked for not breaking anything else; the next honest
        // comparison repairs it.
        if !lied {
            self.check_compared(n, true);
        }
    }

    /// Inventory entries the controller counts as unknown: kinds it does not know (but not the
    /// extra one, counted by the caller) or that the node did not declare.
    fn unknown_listed(&self, n: usize, inventory: &[Held]) -> u64 {
        inventory
            .iter()
            .filter(|h| h.kind != FUTURE_KIND)
            .filter(|h| known_kind(h.kind).is_none_or(|k| !self.declares(n, k)))
            .count() as u64
    }

    /// The node and the store agree on what is wanted, and the digests agree.
    fn check_compared(&self, n: usize, just_compared: bool) {
        let l = &self.links[n];
        let store_wanted: BTreeMap<ObjectKey, (u64, Vec<u8>)> = self
            .eff_wanted(n)
            .into_iter()
            .map(|(k, w)| (k, (w.revision, w.json)))
            .collect();
        assert_eq!(l.node_wanted(), store_wanted, "node {n}: wanted objects");
        assert!(l.node.compared());
        for (kind, id, o) in l.node.iter() {
            let k = (kind, id.to_owned());
            match o.standing {
                Standing::Wanted => {}
                Standing::Unclaimed => {
                    assert!(l.unclaimed.contains(&k), "{k:?} unclaimed without Unknown");
                    assert!(!self.store.objects.contains_key(&(n, k.clone())));
                }
                Standing::Removing { .. } => {
                    assert!(
                        !self.store.objects.contains_key(&(n, k.clone())),
                        "{k:?} wanted and still in removal"
                    );
                    if just_compared {
                        assert!(
                            self.store.records.contains_key(&(n, k.clone()))
                                || l.lingering.contains(&k),
                            "{k:?} in removal with no record"
                        );
                    }
                }
            }
        }
        if just_compared {
            let unclaimed: BTreeSet<ObjectKey> = l
                .node
                .iter()
                .filter(|(_, _, o)| o.standing == Standing::Unclaimed)
                .map(|(k, id, _)| (k, id.to_owned()))
                .collect();
            assert_eq!(unclaimed, l.unclaimed, "node {n}: unclaimed");
        }
        if l.node.seq() == l.out.seq() {
            assert_eq!(l.node.digest(), l.out.digest(), "node {n}: digests");
        }
    }

    /// Queues a change for node `n` if its stream is up; a comparison covers it otherwise.
    fn emit(&mut self, n: usize, change: Change) {
        match &change {
            Change::Put { kind, id, .. } => {
                let k = (*kind, id.clone());
                self.links[n].pending_reports.remove(&k);
                self.links[n].put_since.insert(k);
            }
            Change::Remove {
                kind,
                id,
                revision,
                reason,
            } => {
                let k = (*kind, id.clone());
                let rec = self.store.records.get(&(n, k.clone())).expect("a record");
                assert_eq!((rec.revision, rec.reason), (*revision, *reason));
                self.links[n].planned_removes.insert(k);
            }
        }
        if !self.links[n].up {
            return;
        }
        let (kind, id) = match &change {
            Change::Put { kind, id, .. } | Change::Remove { kind, id, .. } => (*kind, id.clone()),
        };
        match self.links[n].out.enqueue(change) {
            Enqueued::Queued => assert!(self.declares(n, kind) && !too_long(&id)),
            Enqueued::Ignored => assert!(!self.declares(n, kind)),
            Enqueued::Undeliverable(why) => {
                assert!(self.declares(n, kind));
                assert_eq!((why, too_long(&id)), (Undeliverable::IdTooLong, true));
            }
            Enqueued::CompareAgain | Enqueued::Broken => self.connect(n),
        }
    }

    fn random_key(&mut self) -> (usize, ObjectKey) {
        let n = self.rng.below(NODES);
        let kind = KINDS[self.rng.below(KINDS.len())];
        let id = if is_single_object(kind) {
            String::new()
        } else if self.rng.below(12) == 0 {
            format!("{}{}", "x".repeat(MAX_ID_BYTES), self.rng.below(2))
        } else {
            format!("o{}", self.rng.below(8))
        };
        (n, (kind, id))
    }

    fn pick<T: Clone>(&mut self, from: Vec<T>) -> Option<T> {
        (!from.is_empty()).then(|| from[self.rng.below(from.len())].clone())
    }

    fn create(&mut self, n: usize, k: ObjectKey) -> bool {
        let sk = (n, k.clone());
        if self.store.objects.contains_key(&sk) || self.store.records.contains_key(&sk) {
            return false;
        }
        self.store.rev += 1;
        let json = self.bytes();
        self.store
            .objects
            .insert(sk, (self.store.rev, json.clone()));
        self.emit(
            n,
            Change::Put {
                kind: k.0,
                id: k.1,
                revision: self.store.rev,
                json,
            },
        );
        true
    }

    fn delete(&mut self, sk: SKey, reason: Reason) {
        self.store.rev += 1;
        self.store.objects.remove(&sk);
        let revision = self.store.rev;
        self.store
            .records
            .insert(sk.clone(), RemovalRecord { revision, reason });
        self.emit(
            sk.0,
            Change::Remove {
                kind: (sk.1).0,
                id: (sk.1).1,
                revision,
                reason,
            },
        );
    }

    fn step(&mut self) {
        let n = self.rng.below(NODES);
        match self.rng.below(100) {
            0..=19 => {
                let (n, k) = self.random_key();
                self.create(n, k);
            }
            20..=34 => {
                let keys: Vec<SKey> = self.store.objects.keys().cloned().collect();
                if let Some(sk) = self.pick(keys) {
                    self.store.rev += 1;
                    let json = self.bytes();
                    self.store
                        .objects
                        .insert(sk.clone(), (self.store.rev, json.clone()));
                    self.emit(
                        sk.0,
                        Change::Put {
                            kind: (sk.1).0,
                            id: (sk.1).1,
                            revision: self.store.rev,
                            json,
                        },
                    );
                }
            }
            35..=44 => {
                let keys: Vec<SKey> = self.store.objects.keys().cloned().collect();
                if let Some(sk) = self.pick(keys) {
                    let reason = [Reason::Deleted, Reason::Operator][self.rng.below(2)];
                    self.delete(sk, reason);
                }
            }
            // Moved away: a record on one node, the object on the other.
            45..=49 => {
                let keys: Vec<SKey> = self.store.objects.keys().cloned().collect();
                if let Some(sk) = self.pick(keys) {
                    let to = 1 - sk.0;
                    let k = sk.1.clone();
                    let target = (to, k.clone());
                    if !self.store.objects.contains_key(&target)
                        && !self.store.records.contains_key(&target)
                    {
                        self.delete(sk, Reason::Moved);
                        self.create(to, k);
                    }
                }
            }
            // An object being removed is wanted again.
            50..=54 => {
                let marked: Vec<SKey> = (0..NODES)
                    .flat_map(|n| self.links[n].marked().into_iter().map(move |k| (n, k)))
                    .collect();
                if let Some((n, k)) = self.pick(marked) {
                    self.store.records.remove(&(n, k.clone()));
                    self.create(n, k);
                }
            }
            55..=69 => {
                let count = 1 + self.rng.below(4);
                self.pump(n, count);
            }
            // A removal finishes on the node, long after it began.
            70..=76 => {
                let marked = self.links[n].marked();
                if let Some(k) = self.pick(marked) {
                    assert!(self.links[n].node.removed(k.0, &k.1));
                    self.links[n].pending_reports.insert(k);
                    let l = &self.links[n];
                    assert_eq!(l.node.digest(), l.node.recompute_digest());
                }
            }
            77..=81 => self.flush_reports(n),
            82..=88 => self.heartbeat(n),
            89..=93 => self.prune(n),
            94 => self.snapshot = Some(self.store.clone()),
            95 => self.restore(),
            96..=97 => {
                // The connection drops.
                self.links[n].up = false;
            }
            _ => self.connect(n),
        }
        for n in 0..NODES {
            if !self.links[n].up && self.rng.below(8) == 0 {
                self.connect(n);
            }
        }
    }

    /// Sends up to `count` queued messages, with faults: lost, or replaced by a message the node
    /// skips (the same `seq`, a kind it does not know).
    fn pump(&mut self, n: usize, count: usize) {
        for _ in 0..count {
            if !self.links[n].up {
                return;
            }
            let Ok(next) = self.links[n].out.take_next() else {
                // The stream is broken: end it, the node compares again.
                self.connect(n);
                return;
            };
            let Some(mut d) = next else {
                return;
            };
            match d.msg.as_ref().unwrap() {
                Msg::Put(p) => {
                    self.links[n]
                        .sent_wanted
                        .insert((known_kind(p.kind).unwrap(), p.id.clone()), p.revision);
                }
                Msg::Remove(r) => {
                    self.links[n]
                        .sent_wanted
                        .remove(&(known_kind(r.kind).unwrap(), r.id.clone()));
                }
                other => panic!("unexpected {other:?}"),
            }
            if self.fault(30) {
                continue;
            }
            if self.fault(30) {
                d.msg = Some(Msg::Put(Put {
                    kind: FUTURE_KIND,
                    id: "x".into(),
                    revision: 1,
                    json: Vec::new(),
                }));
            }
            match self.deliver(n, d) {
                Ok(()) => {}
                Err(SyncError::CompareAgain { .. }) => {
                    // The node opens a new stream.
                    self.connect(n);
                    return;
                }
                Err(e) => panic!("a change was refused: {e:?}"),
            }
        }
    }

    fn flush_reports(&mut self, n: usize) {
        if !self.links[n].up {
            return;
        }
        // A report says what the node holds now: nothing, or it is not a report of "gone".
        for k in std::mem::take(&mut self.links[n].pending_reports) {
            if self.links[n].node.get(k.0, &k.1).is_none() {
                self.store.gone_reports.insert((n, k), self.store.rev);
            }
        }
    }

    fn heartbeat(&mut self, n: usize) {
        // A late heartbeat of an earlier stream arrives: it says nothing and is not trusted.
        if self.fault(4)
            && let Some(old) = self.links[n].old_hb.filter(|h| h.0 != 0)
        {
            let l = &mut self.links[n];
            assert_ne!(old.0, l.out.stream());
            let digest = l.node.digest();
            assert_eq!(l.out.check(old.0, old.1, &digest), Verdict::NotYet);
            assert!(!l.out.cursor_trusted(old.0, old.1));
            l.hb = old;
            return;
        }
        let l = &mut self.links[n];
        if !l.up {
            return;
        }
        l.hb = (l.node.stream(), l.node.seq(), l.node.cursor());
        let truth: BTreeMap<ObjectKey, u64> = l
            .node_wanted()
            .into_iter()
            .map(|(k, (r, _))| (k, r))
            .collect();
        let same_seq = l.node.seq() == l.out.seq();
        let digest = l.node.digest();
        match l.out.check(l.hb.0, l.hb.1, &digest) {
            Verdict::Agree => {
                assert!(same_seq);
                assert_eq!(truth, l.sent_wanted, "node {n}: agreed but differs");
            }
            Verdict::Differ => {
                assert!(same_seq);
                assert_ne!(truth, l.sent_wanted, "node {n}: differed but agrees");
                self.connect(n);
            }
            Verdict::Stalled => {
                assert!(
                    l.node.seq() < l.out.seq(),
                    "node {n}: stalled but caught up"
                );
                self.connect(n);
            }
            Verdict::NotYet => assert!(!same_seq, "node {n}: no verdict at equal seq"),
        }
    }

    /// Deletes the records of node `n` that the rule allows, and checks the node holds nothing
    /// of them.
    fn prune(&mut self, n: usize) {
        let keys: Vec<ObjectKey> = self.store.records_for(n).into_keys().collect();
        for k in keys {
            let l = &self.links[n];
            let rec = self.store.records[&(n, k.clone())];
            let sk = (n, k.clone());
            let settled = Settled {
                never_held: l.up && !l.listed.contains(&k) && !l.put_since.contains(&k),
                reported_gone: self.store.gone_reports.get(&sk).copied(),
                absent_from_inventory: l.absent.get(&k).copied(),
            };
            let trusted = l.out.cursor_trusted(l.hb.0, l.hb.1);
            if may_prune(rec.revision, l.hb.2, trusted, settled) {
                assert!(
                    l.node.get(k.0, &k.1).is_none(),
                    "node {n}: the record of {k:?} was pruned while the node holds it: {rec:?} {settled:?} hb {:?} store rev {} node {:?} up {}",
                    l.hb,
                    self.store.rev,
                    l.node.get(k.0, &k.1),
                    l.up
                );
                self.store.records.remove(&sk);
                self.links[n].pruned.push(k);
            }
        }
    }

    /// The store is restored from an older snapshot under a new history. The controller restarts:
    /// every stream ends and its memory of them is gone.
    fn restore(&mut self) {
        let Some(mut s) = self.snapshot.clone() else {
            return;
        };
        s.history = self.store.history + 1;
        // Reports are the nodes' word, of the current history: none yet.
        s.gone_reports.clear();
        self.store = s;
        for l in &mut self.links {
            l.up = false;
            l.out = Outgoing::new(6, 500, 3);
            l.absent.clear();
            l.listed.clear();
            l.put_since.clear();
        }
    }

    /// Connects what is down, sends what is queued, and checks the heartbeats, until nothing
    /// changes, with no faults.
    fn settle(&mut self) {
        self.faults = false;
        for _ in 0..12 {
            self.connected = false;
            for n in 0..NODES {
                if !self.links[n].up || self.links[n].lied {
                    self.connect(n);
                }
                self.pump(n, usize::MAX);
                self.heartbeat(n);
            }
            // A last message that was lost shows as `Stalled` after a few heartbeats.
            let caught_up = self.links.iter().all(|l| l.node.seq() == l.out.seq());
            if !self.connected && caught_up {
                return;
            }
        }
        panic!("the streams do not settle");
    }

    /// A quiet point: all agree, then every removal finishes and every record goes.
    fn quiet(&mut self) {
        self.settle();
        for n in 0..NODES {
            assert_eq!(self.links[n].node.seq(), self.links[n].out.seq());
            self.check_compared(n, false);
        }
        // A comparison first: it settles what a lost message left unknown.
        for n in 0..NODES {
            self.connect(n);
        }
        // Removals finish, their reports arrive, the nodes report their cursors, records go.
        for n in 0..NODES {
            for k in self.links[n].marked() {
                assert!(self.links[n].node.removed(k.0, &k.1));
                self.links[n].pending_reports.insert(k);
            }
            self.flush_reports(n);
            self.heartbeat(n);
            self.prune(n);
            // What is left is a record the node cannot be told about: a kind it did not
            // declare, or an id it would refuse.
            for ((_, (kind, id)), rec) in self.store.records.iter().filter(|((m, _), _)| *m == n) {
                assert!(
                    !self.declares(n, *kind) || too_long(id),
                    "node {n}: a record left: {kind:?} {id} {rec:?}"
                );
            }
        }
        // Reconnecting after the prune changes nothing but the unclaimed.
        for n in 0..NODES {
            self.connect(n);
            assert!(self.links[n].marked().is_empty(), "node {n} still removing");
        }
        self.faults = true;
    }
}

fn run_seed(seed: u64) {
    let mut sim = Sim::new(seed);
    for n in 0..NODES {
        sim.connect(n);
    }
    for i in 0..600 {
        sim.step();
        if i % 40 == 20 {
            sim.snapshot = Some(sim.store.clone());
        }
        if i % 40 == 39 {
            sim.quiet();
        }
    }
    sim.quiet();
}

#[test]
fn random_operations_keep_the_node_and_the_controller_in_agreement() {
    for seed in 1..=24u64 {
        if let Err(e) = std::panic::catch_unwind(|| run_seed(seed)) {
            eprintln!("random operations failed with seed {seed}");
            std::panic::resume_unwind(e);
        }
    }
}

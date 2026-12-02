//! Random operations against the node's real state machine (`torngat_agent::sync::SyncState`).
//!
//! A model store holds objects (assigned to one of two nodes), removal records and the
//! store's revision and epoch. The controller side is the code under test: [`plan`],
//! [`Outgoing`] and [`may_prune`]. Per node, connections drop at random points (also before
//! `Compared`), messages are lost or replaced by a message the node skips, removals finish long
//! after they began, the store is restored to an older snapshot under a new epoch, and records
//! are pruned by the rule from the node's cursor.
//!
//! What is checked, after each comparison and at quiet points:
//! - the node's wanted objects are exactly what the store wants on it;
//! - both digests agree at equal `seq`, and a heartbeat verdict tells the truth;
//! - a `Remove` is only ever planned or queued while a record for it exists, and the node starts
//!   a removal only for one of those;
//! - an object the store wants is never left in removal after a comparison;
//! - a record is never pruned while the node holds the object, and after pruning and
//!   reconnecting the node holds nothing a pruned record should have removed except as
//!   unclaimed (shown by `Unknown`) or already on its way out.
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
    epoch: u8,
    objects: BTreeMap<SKey, (u64, Vec<u8>)>,
    records: BTreeMap<SKey, RemovalRecord>,
    /// Objects whose own report says gone (a report of the current epoch).
    gone_reports: BTreeSet<SKey>,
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

/// One node and the controller's stream to it.
struct Link {
    node: SyncState,
    out: Outgoing,
    /// A stream that reached `Compared` is open.
    up: bool,
    /// The current stream reached `Compared` in the current epoch.
    trusted: bool,
    compared_epoch: Option<u8>,
    /// The cursor of the last heartbeat.
    hb_cursor: u64,
    /// What the last comparison found: the keys the node listed, the records it found absent, the
    /// objects it was to hold unclaimed, and the ones it was removing without a record.
    listed: BTreeSet<ObjectKey>,
    absent: BTreeSet<ObjectKey>,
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
}

impl Link {
    fn new() -> Self {
        Self {
            node: SyncState::new(),
            out: Outgoing::new(6),
            up: false,
            trusted: false,
            compared_epoch: None,
            hb_cursor: 0,
            listed: BTreeSet::new(),
            absent: BTreeSet::new(),
            unclaimed: BTreeSet::new(),
            lingering: BTreeSet::new(),
            put_since: BTreeSet::new(),
            sent_wanted: BTreeMap::new(),
            planned_removes: BTreeSet::new(),
            pending_reports: BTreeSet::new(),
            pruned: Vec::new(),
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
}

struct Sim {
    rng: Rng,
    store: Store,
    links: Vec<Link>,
    snapshot: Option<Store>,
    /// Faults (drops, lost and replaced messages) are off while settling.
    faults: bool,
    /// A connection was opened since the flag was last cleared.
    connected: bool,
}

impl Sim {
    fn new(seed: u64) -> Self {
        Self {
            rng: Rng(seed),
            store: Store {
                rev: 1,
                epoch: 1,
                objects: BTreeMap::new(),
                records: BTreeMap::new(),
                gone_reports: BTreeSet::new(),
            },
            links: (0..NODES).map(|_| Link::new()).collect(),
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
        let l = &mut self.links[n];
        l.up = false;
        l.trusted = false;
        l.node.begin_stream();
        let mut inventory: Vec<Held> = l.node.inventory_pages().concat();
        let expect_unknown_kinds = u64::from(self.faults && self.rng.below(4) == 0);
        if expect_unknown_kinds == 1 {
            inventory.push(Held {
                kind: FUTURE_KIND,
                id: "future".into(),
                revision: 3,
                removing: false,
            });
        }
        let wanted = store.wanted_for(n);
        let records = store.records_for(n);
        let rebase = l.compared_epoch.is_some_and(|e| e != store.epoch);
        let p = plan(&wanted, &records, &inventory, rebase).expect("the node's inventory is good");
        assert!(p.faults.is_empty(), "fault: {:?}", p.faults);
        assert_eq!(p.unknown_kinds, expect_unknown_kinds);
        for m in &p.messages {
            if let Msg::Remove(r) = m {
                let k = (known_kind(r.kind).unwrap(), r.id.clone());
                let rec = records
                    .get(&k)
                    .unwrap_or_else(|| panic!("Remove for {k:?} planned with no record"));
                assert_eq!((rec.revision, rec.reason as i32), (r.revision, r.reason));
                l.planned_removes.insert(k);
            }
        }
        let start = l
            .out
            .begin(
                &[store.epoch],
                wanted.iter().map(|(k, w)| (k.clone(), w.revision)),
            )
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
            if i > 0 && self.fault(16) {
                return;
            }
            if let Err(e) = self.deliver(n, m) {
                panic!("the answer to an inventory is refused: {e:?} (message {i} of {last})");
            }
        }
        let l = &mut self.links[n];
        l.up = true;
        l.trusted = true;
        l.compared_epoch = Some(store.epoch);
        l.listed = inventory
            .iter()
            .filter_map(|h| known_kind(h.kind).map(|k| (k, h.id.clone())))
            .collect();
        l.lingering = inventory
            .iter()
            .filter(|h| h.removing)
            .filter_map(|h| known_kind(h.kind).map(|k| (k, h.id.clone())))
            .filter(|k| !wanted.contains_key(k) && !records.contains_key(k))
            .collect();
        l.absent = p.gone.iter().cloned().collect();
        l.unclaimed = p.unclaimed.iter().cloned().collect();
        l.put_since.clear();
        l.sent_wanted = wanted
            .iter()
            .map(|(k, w)| (k.clone(), w.revision))
            .collect();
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
        self.check_compared(n, true);
    }

    /// The node and the store agree on what is wanted, and the digests agree.
    fn check_compared(&self, n: usize, just_compared: bool) {
        let l = &self.links[n];
        let store_wanted: BTreeMap<ObjectKey, (u64, Vec<u8>)> = self
            .store
            .wanted_for(n)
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
            assert_eq!(l.out.check(l.node.seq(), &l.node.digest()), Verdict::Agree);
        }
    }

    fn fresh(&self, n: usize, k: &ObjectKey) -> bool {
        self.links[n].node.get(k.0, &k.1).is_none_or(|o| {
            let floor = match o.standing {
                Standing::Removing { revision, .. } => revision.max(o.revision),
                _ => o.revision,
            };
            floor <= self.store.rev
        })
    }

    /// Queues a change for node `n` if its stream is up; a comparison covers it otherwise.
    fn emit(&mut self, n: usize, change: Change) {
        match &change {
            Change::Put { kind, id, .. } => {
                let k = (*kind, id.clone());
                self.store.gone_reports.remove(&(n, k.clone()));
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
        if self.links[n].up && self.links[n].out.enqueue(change) == Enqueued::CompareAgain {
            self.connect(n);
        }
    }

    fn random_key(&mut self) -> (usize, ObjectKey) {
        let n = self.rng.below(NODES);
        let kind = KINDS[self.rng.below(KINDS.len())];
        let id = if is_single_object(kind) {
            String::new()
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
        if self.store.objects.contains_key(&sk)
            || self.store.records.contains_key(&sk)
            || !self.fresh(n, &k)
        {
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
        match self.rng.below(100) {
            0..=19 => {
                let (n, k) = self.random_key();
                self.create(n, k);
            }
            20..=34 => {
                let keys: Vec<SKey> = self.store.objects.keys().cloned().collect();
                if let Some(sk) = self.pick(keys).filter(|(n, k)| self.fresh(*n, k)) {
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
                if let Some(sk) = self.pick(keys).filter(|(n, k)| self.fresh(*n, k)) {
                    let reason = [Reason::Deleted, Reason::Operator][self.rng.below(2)];
                    self.delete(sk, reason);
                }
            }
            // Moved away: a record on one node, the object on the other.
            45..=49 => {
                let keys: Vec<SKey> = self.store.objects.keys().cloned().collect();
                if let Some(sk) = self.pick(keys).filter(|(n, k)| self.fresh(*n, k)) {
                    let to = 1 - sk.0;
                    let k = sk.1.clone();
                    let target = (to, k.clone());
                    if !self.store.objects.contains_key(&target)
                        && !self.store.records.contains_key(&target)
                        && self.fresh(to, &k)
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
                if let Some((n, k)) = self.pick(marked).filter(|(n, k)| self.fresh(*n, k)) {
                    self.store.records.remove(&(n, k.clone()));
                    self.create(n, k);
                }
            }
            55..=69 => {
                let n = self.rng.below(NODES);
                let count = 1 + self.rng.below(4);
                self.pump(n, count);
            }
            // A removal finishes on the node, long after it began.
            70..=76 => {
                let n = self.rng.below(NODES);
                let marked = self.links[n].marked();
                if let Some(k) = self.pick(marked) {
                    assert!(self.links[n].node.removed(k.0, &k.1));
                    self.links[n].pending_reports.insert(k);
                    let l = &self.links[n];
                    assert_eq!(l.node.digest(), l.node.recompute_digest());
                }
            }
            77..=81 => {
                let n = self.rng.below(NODES);
                self.flush_reports(n);
            }
            82..=88 => {
                let n = self.rng.below(NODES);
                self.heartbeat(n);
            }
            89..=93 => {
                let n = self.rng.below(NODES);
                self.prune(n);
            }
            94 => self.snapshot = Some(self.store.clone()),
            95 => self.restore(),
            96..=97 => {
                // The connection drops.
                let n = self.rng.below(NODES);
                self.links[n].up = false;
                self.links[n].trusted = false;
            }
            _ => {
                let n = self.rng.below(NODES);
                self.connect(n);
            }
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
            let Some(mut d) = self.links[n].out.take_next() else {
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
                self.store.gone_reports.insert((n, k));
            }
        }
    }

    fn heartbeat(&mut self, n: usize) {
        let l = &mut self.links[n];
        if !l.up {
            return;
        }
        l.hb_cursor = l.node.cursor();
        let truth: BTreeMap<ObjectKey, u64> = l
            .node_wanted()
            .into_iter()
            .map(|(k, (r, _))| (k, r))
            .collect();
        let same_seq = l.node.seq() == l.out.seq();
        match l.out.check(l.node.seq(), &l.node.digest()) {
            Verdict::Agree => {
                assert!(same_seq);
                assert_eq!(truth, l.sent_wanted, "node {n}: agreed but differs");
            }
            Verdict::Differ => {
                assert!(same_seq);
                assert_ne!(truth, l.sent_wanted, "node {n}: differed but agrees");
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
            let put = l.put_since.contains(&k);
            let settled = Settled {
                never_held: l.up && !l.listed.contains(&k) && !put,
                reported_gone: self.store.gone_reports.contains(&sk),
                absent_from_inventory: l.absent.contains(&k) && !put,
            };
            if may_prune(rec.revision, l.hb_cursor, l.trusted, settled) {
                assert!(
                    l.node.get(k.0, &k.1).is_none(),
                    "node {n}: the record of {k:?} was pruned while the node holds it"
                );
                self.store.records.remove(&sk);
                self.links[n].pruned.push(k);
            }
        }
    }

    /// The store is restored from an older snapshot under a new epoch; every stream ends.
    fn restore(&mut self) {
        let Some(mut s) = self.snapshot.clone() else {
            return;
        };
        s.epoch = self.store.epoch + 1;
        // Reports are the nodes' word, of the current epoch: none yet.
        s.gone_reports.clear();
        self.store = s;
        for l in &mut self.links {
            l.up = false;
            l.trusted = false;
        }
    }

    /// Connects what is down, sends what is queued, and checks the heartbeats, until nothing
    /// changes, with no faults.
    fn settle(&mut self) {
        self.faults = false;
        for _ in 0..8 {
            self.connected = false;
            for n in 0..NODES {
                if !self.links[n].up {
                    self.connect(n);
                }
                self.pump(n, usize::MAX);
                // A last message that was lost leaves the node behind for good: a digest gives
                // no verdict about a node that is behind, so the caller must time that out. A
                // heartbeat that still finds the node behind after the queue is empty stands for
                // that timeout.
                let l = &self.links[n];
                if l.up && l.node.seq() < l.out.seq() {
                    self.connect(n);
                }
                self.heartbeat(n);
            }
            if !self.connected {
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
            assert!(
                self.store.records_for(n).is_empty(),
                "node {n}: records left: {:?}",
                self.store.records_for(n)
            );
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

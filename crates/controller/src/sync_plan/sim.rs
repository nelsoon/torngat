//! Random operations against the node's real state machine (`torngat_agent::sync::SyncState`).
//!
//! A model store holds objects (assigned to one of two nodes) and the store's revision and
//! history. The controller side is the code under test: [`plan`] and [`Outgoing`]. Per node,
//! connections drop at random points (also before `Compared`), messages are lost or replaced by a
//! message the node skips, the store is restored to an older snapshot under a new history, late
//! heartbeats of an earlier stream arrive, and a node sometimes lists objects it does not hold.
//! One node may not declare a kind the store has objects of, and some objects have ids the node
//! would refuse.
//!
//! The controller learns about the node only from what a `SyncUp` carries (its history, its kinds,
//! its inventory) and what a heartbeat carries (stream, seq, digest).
//!
//! What is checked:
//! - after each complete comparison from an honest inventory, the node holds exactly what the
//!   store wants on it, of the kinds it declared and that it can take: what the store does not
//!   want there is gone, whatever its history;
//! - a `Remove` is only ever planned or queued for an object the store does not want on that node
//!   (at the plan's snapshot, or by the change that queued it);
//! - a comparison cut short leaves the node not compared, and the next one brings it to the store;
//! - both digests agree at equal `seq`, and a heartbeat verdict tells the truth;
//! - the faults of a comparison are exactly the ones the model expects;
//! - a node that lists objects it does not hold only affects itself.
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeSet;

use torngat_agent::sync::{SyncError, SyncState};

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
}

/// What a heartbeat carried: stream, seq.
type Heartbeat = (u64, u64);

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
    /// What the controller has sent as wanted: the digest's truth.
    sent_wanted: BTreeMap<ObjectKey, u64>,
}

impl Link {
    fn new(omit: Option<Kind>) -> Self {
        Self {
            node: SyncState::new(),
            out: Outgoing::new(6, 500, 3),
            omit,
            up: false,
            next_stream: 1,
            hb: (0, 0),
            old_hb: None,
            sent_wanted: BTreeMap::new(),
        }
    }

    fn held(&self) -> BTreeMap<ObjectKey, (u64, Vec<u8>)> {
        self.node
            .iter()
            .map(|(k, id, o)| ((k, id.to_owned()), (o.revision, o.json.clone())))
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
    fn eff_wanted(&self, n: usize) -> BTreeMap<ObjectKey, (u64, Vec<u8>)> {
        self.store
            .wanted_for(n)
            .into_iter()
            .filter(|(k, _)| self.declares(n, k.0) && !too_long(&k.1))
            .map(|(k, w)| (k, (w.revision, w.json)))
            .collect()
    }

    /// The objects of node `n` the model expects a fault for.
    fn expected_faults(&self, n: usize) -> BTreeSet<ObjectKey> {
        self.store
            .objects
            .keys()
            .filter(|(m, (kind, id))| *m == n && self.declares(n, *kind) && too_long(id))
            .map(|(_, k)| k.clone())
            .collect()
    }

    /// Delivers one message to the node and checks what must hold after any delivery.
    fn deliver(&mut self, n: usize, d: SyncDown) -> Result<(), SyncError> {
        let l = &mut self.links[n];
        l.node.apply(d)?;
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
            });
        }
        // A lying node lists an object it does not hold (another node's, say): it gets a `Remove`
        // for it, which changes nothing on it.
        if lie {
            inventory.push(Held {
                kind: Kind::Instance as i32,
                id: "ghost".into(),
                revision: 1,
            });
        }
        let history_bytes = [store.history];
        let first = SyncUp {
            api_version: "v1alpha1".into(),
            held: inventory.clone(),
            last: true,
            history: l.node.history().to_vec(),
            kinds: l.declared_kinds(),
            ..Default::default()
        };
        let declared = Declared::from_first_page(&first, &history_bytes);
        let wanted = store.wanted_for(n);
        let p =
            plan(&wanted, &inventory, &declared, store.rev).expect("the node's inventory is good");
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
            if let Change::Remove { kind, id, revision } = m {
                let k = (*kind, id.clone());
                assert!(
                    !wanted.contains_key(&k),
                    "a Remove planned for {k:?}, which the store wants there"
                );
                assert_eq!(*revision, store.rev, "at the comparison's revision");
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
                assert!(
                    !self.links[n].node.compared(),
                    "node {n}: an answer cut short is not complete"
                );
                return;
            }
            if let Err(e) = self.deliver(n, m) {
                panic!("the answer to an inventory is refused: {e:?} (message {i} of {last})");
            }
        }
        let eff = self.eff_wanted(n);
        let l = &mut self.links[n];
        l.up = true;
        l.sent_wanted = eff.iter().map(|(k, (rev, _))| (k.clone(), *rev)).collect();
        self.check_compared(n);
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

    /// The node holds exactly what the store wants on it (of what it can take), and the digests
    /// agree.
    fn check_compared(&self, n: usize) {
        let l = &self.links[n];
        assert!(l.node.compared());
        assert_eq!(l.held(), self.eff_wanted(n), "node {n}: held objects");
        if l.node.seq() == l.out.seq() {
            assert_eq!(l.node.digest(), l.out.digest(), "node {n}: digests");
        }
    }

    /// Queues a change for node `n` if its stream is up; a comparison covers it otherwise.
    fn emit(&mut self, n: usize, change: Change) {
        if let Change::Remove { kind, id, .. } = &change {
            let k = (n, (*kind, id.clone()));
            assert!(
                !self.store.objects.contains_key(&k),
                "a Remove queued for {k:?}, which the store wants there"
            );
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
        if self.store.objects.contains_key(&sk) {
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
                json: json.into(),
            },
        );
        true
    }

    /// The object leaves its node (deleted, or moved away): a `Remove` at the change's revision.
    fn delete(&mut self, sk: SKey) {
        self.store.rev += 1;
        self.store.objects.remove(&sk);
        let revision = self.store.rev;
        self.emit(
            sk.0,
            Change::Remove {
                kind: (sk.1).0,
                id: (sk.1).1,
                revision,
            },
        );
    }

    fn step(&mut self) {
        let n = self.rng.below(NODES);
        match self.rng.below(100) {
            0..=24 => {
                let (n, k) = self.random_key();
                self.create(n, k);
            }
            25..=39 => {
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
                            json: json.into(),
                        },
                    );
                }
            }
            40..=49 => {
                let keys: Vec<SKey> = self.store.objects.keys().cloned().collect();
                if let Some(sk) = self.pick(keys) {
                    self.delete(sk);
                }
            }
            // Moved: a `Remove` on one node, a `Put` on the other.
            50..=54 => {
                let keys: Vec<SKey> = self.store.objects.keys().cloned().collect();
                if let Some(sk) = self.pick(keys) {
                    let to = 1 - sk.0;
                    let k = sk.1.clone();
                    if !self.store.objects.contains_key(&(to, k.clone())) {
                        self.delete(sk);
                        self.create(to, k);
                    }
                }
            }
            55..=74 => {
                let count = 1 + self.rng.below(4);
                self.pump(n, count);
            }
            75..=86 => self.heartbeat(n),
            87..=88 => self.snapshot = Some(self.store.clone()),
            89..=90 => self.restore(),
            91..=94 => {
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

    fn heartbeat(&mut self, n: usize) {
        // A late heartbeat of an earlier stream arrives: it says nothing.
        if self.fault(4)
            && let Some(old) = self.links[n].old_hb.filter(|h| h.0 != 0)
        {
            let l = &mut self.links[n];
            assert_ne!(old.0, l.out.stream());
            let digest = l.node.digest();
            assert_eq!(l.out.check(old.0, old.1, &digest), Verdict::NotYet);
            l.hb = old;
            return;
        }
        let l = &mut self.links[n];
        if !l.up {
            return;
        }
        l.hb = (l.node.stream(), l.node.seq());
        let truth: BTreeMap<ObjectKey, u64> =
            l.held().into_iter().map(|(k, (r, _))| (k, r)).collect();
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

    /// The store is restored from an older snapshot under a new history. The controller restarts:
    /// every stream ends and its memory of them is gone.
    fn restore(&mut self) {
        let Some(mut s) = self.snapshot.clone() else {
            return;
        };
        s.history = self.store.history + 1;
        self.store = s;
        for l in &mut self.links {
            l.up = false;
            l.out = Outgoing::new(6, 500, 3);
        }
    }

    /// Connects what is down, sends what is queued, and checks the heartbeats, until nothing
    /// changes, with no faults.
    fn settle(&mut self) {
        self.faults = false;
        for _ in 0..12 {
            self.connected = false;
            for n in 0..NODES {
                if !self.links[n].up {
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

    /// A quiet point: the live changes brought every node to what the store wants on it, and a
    /// comparison changes nothing.
    fn quiet(&mut self) {
        self.settle();
        for n in 0..NODES {
            assert_eq!(self.links[n].node.seq(), self.links[n].out.seq());
            self.check_compared(n);
            self.connect(n);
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

//! The scheduler's old algorithm, kept as an oracle (#157): the pass as it was before the decision
//! core ([`super::decide`]), written over data, scanning every node for every pending instance.
//! A property test runs generated histories and checks, after every step, that the core places
//! what the oracle places. "The same" is on a fixed input with no writer in between: under a race
//! both depend on timing, and the store's conditions decide.
//!
//! In this history every write succeeds: each placement is taken as written. The retry after
//! "node changed" and the path of instances with disks are covered by the tests of
//! `scheduler.rs` (and `takes_now` by its own test below). A later PR adds failed writes and
//! `Candidates::release` to the history.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Value, json};
use torngat_api::Name;
use torngat_api::compute::{Instance, PowerState};
use torngat_api::node::{Node, NodePhase};
use torngat_seam::record::Record;
use torngat_store::{Key, Versioned};
use uuid::Uuid;

use super::decide::Candidates;
use super::{Suspended, Tally, decode_node, node_memory_mib, tally, tally_suspended};
use crate::keys;
use crate::node_index::tests::{ikey, in_project, instance, n, projects};

type Rows = Vec<(Key, Versioned)>;

/// A placement: the instance, the node record it goes to, and that node's id.
type Placement = (Key, Name, Uuid);

/// What the pass did before the core: the placements it makes, in order, each taken as written.
/// No disks (the pass without a `World`). `is_live(i, id)` is asked when the `i`th pending
/// instance is decided, for every node, as the pass asked it.
fn oracle(
    nodes: &[(Node, u64)],
    instances: Rows,
    is_live: impl Fn(usize, Uuid) -> bool,
    max_per_node: usize,
) -> Vec<Placement> {
    let refused = |_| false;
    oracle_refusing(nodes, instances, is_live, max_per_node, refused, &[])
}

/// [`oracle`], the write of the `i`th pending instance refused when `refused(i)` (its instance
/// changed since read): the old pass counted nothing for it and went on. `suspended`: the prefixes of
/// the instances' keys under a suspension (#552), none of them to place.
fn oracle_refusing(
    nodes: &[(Node, u64)],
    instances: Rows,
    is_live: impl Fn(usize, Uuid) -> bool,
    max_per_node: usize,
    refused: impl Fn(usize) -> bool,
    suspended: &[&str],
) -> Vec<Placement> {
    let uids: HashMap<_, Uuid> = nodes
        .iter()
        .map(|(n, _)| (&n.metadata.name, n.metadata.uid))
        .collect();
    let mut used: HashMap<Uuid, u64> = HashMap::new();
    let mut count: HashMap<Uuid, usize> = HashMap::new();
    let mut pending = Vec::new();
    for (k, v) in instances {
        let Ok(i) = Instance::decode(&k, &v.value) else {
            continue;
        };
        match &i.status.node {
            Some(n) => {
                if let Some(u) = i.status.node_uid.filter(|u| uids.get(n) == Some(u)) {
                    // A parked one has its place on the node, and none of its memory (#145).
                    let parked = i.status.parked && i.spec.power_state == PowerState::Stopped;
                    *used.entry(u).or_default() += if parked { 0 } else { i.spec.memory_mib };
                    *count.entry(u).or_default() += 1;
                }
            }
            None if i.spec.power_state == PowerState::Running
                && i.metadata.delete_time.is_none()
                && !suspended.iter().any(|f| k.as_str().starts_with(f)) =>
            {
                pending.push((k, i));
            }
            None => {}
        }
    }
    let mut out = Vec::new();
    for (decision, (key, inst)) in pending.into_iter().enumerate() {
        let room = |n: &Node| -> Option<u64> {
            let uid = n.metadata.uid;
            let fit = n.takes_instances()
                && n.status.phase == NodePhase::Active
                && is_live(decision, uid)
                && count.get(&uid).copied().unwrap_or(0) < max_per_node;
            let free = node_memory_mib(n).saturating_sub(used.get(&uid).copied().unwrap_or(0));
            (fit && free >= inst.spec.memory_mib).then_some(free)
        };
        let best = nodes
            .iter()
            .filter_map(|(n, _)| room(n).map(|free| (free, n)))
            .max_by_key(|(free, _)| *free);
        let Some((_, node)) = best else { continue };
        if refused(decision) {
            continue;
        }
        let uid = node.metadata.uid;
        *used.entry(uid).or_default() += inst.spec.memory_mib;
        *count.entry(uid).or_default() += 1;
        out.push((key, node.metadata.name.clone(), uid));
    }
    out
}

/// What the core places from the same input, every placement taken as written, with the pass's
/// shape: liveness is asked per decision, in the filter of `best`.
fn decide(
    nodes: &[(Node, u64)],
    instances: Rows,
    is_live: impl Fn(usize, Uuid) -> bool,
    max_per_node: usize,
) -> Vec<Placement> {
    decide_from(nodes, tally(nodes, instances), is_live, max_per_node)
}

/// [`decide`], from what the instances say.
fn decide_from(
    nodes: &[(Node, u64)],
    tally: Tally,
    is_live: impl Fn(usize, Uuid) -> bool,
    max_per_node: usize,
) -> Vec<Placement> {
    let Tally {
        used,
        count,
        pending,
    } = tally;
    let mut cands = Candidates::new(nodes, used, count, max_per_node);
    let mut out = Vec::new();
    for (decision, (key, _, inst)) in pending.into_iter().enumerate() {
        let mem = inst.spec.memory_mib;
        if let Some(pos) = cands.best(mem, |p| is_live(decision, nodes[p].0.metadata.uid)) {
            cands.assume(pos, mem);
            let node = &nodes[pos].0;
            out.push((key, node.metadata.name.clone(), node.metadata.uid));
        }
    }
    out
}

/// What the core places with writes in flight, as the pass does (#157 PR A2): each placement is
/// assumed when decided; its answer comes once `window` placements are in flight (1: before the
/// next decision), in the order they were sent; a refused one (`refused(i)` for the `i`th pending
/// instance) is released. The placements written, in order of their answers, and the core after
/// the last answer.
fn decide_in_flight(
    nodes: &[(Node, u64)],
    instances: Rows,
    is_live: impl Fn(usize, Uuid) -> bool,
    max_per_node: usize,
    refused: impl Fn(usize) -> bool,
    window: usize,
) -> (Vec<Placement>, Candidates) {
    let Tally {
        used,
        count,
        pending,
    } = tally(nodes, instances);
    let mut cands = Candidates::new(nodes, used, count, max_per_node);
    let mut in_flight = std::collections::VecDeque::new();
    let mut out = Vec::new();
    let mut answer = |cands: &mut Candidates,
                      (decision, pos, mem, key): (usize, usize, u64, Key)| {
        if refused(decision) {
            cands.release(pos, mem);
        } else {
            let node = &nodes[pos].0;
            out.push((key, node.metadata.name.clone(), node.metadata.uid));
        }
    };
    for (decision, (key, _, inst)) in pending.into_iter().enumerate() {
        let mem = inst.spec.memory_mib;
        if let Some(pos) = cands.best(mem, |p| is_live(decision, nodes[p].0.metadata.uid)) {
            cands.assume(pos, mem);
            in_flight.push_back((decision, pos, mem, key));
        }
        while in_flight.len() >= window {
            let first = in_flight.pop_front().unwrap();
            answer(&mut cands, first);
        }
    }
    while let Some(first) = in_flight.pop_front() {
        answer(&mut cands, first);
    }
    (out, cands)
}

/// A node as the generator holds it.
#[derive(Clone)]
struct NodeM {
    uid: Uuid,
    mem_mib: u64,
    compute: bool,
    active: bool,
    live: bool,
    /// The record does not decode.
    garbage: bool,
    /// How many times it was written: its revision.
    revision: u64,
}

/// An instance as the generator holds it.
enum InstM {
    /// A record that does not decode.
    Garbage,
    Good {
        mem_mib: u64,
        /// The node it is on, by name, and the id its status carries.
        node: Option<(String, Uuid)>,
        deleting: bool,
        stopped: bool,
        parked: bool,
    },
}

struct Model {
    nodes: BTreeMap<String, NodeM>,
    instances: BTreeMap<String, InstM>,
    next_instance: usize,
}

/// SplitMix64: a seed fixes the whole history.
struct Rng(u64);

impl Rng {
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

    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    /// An id at random: its order is not the order of the node names.
    fn uid(&mut self) -> Uuid {
        Uuid::from_u128((u128::from(self.next()) << 64) | u128::from(self.next()))
    }
}

/// Nodes of a history, but for the one seed [`MANY_NODES_SEED`].
const NODES: usize = 8;
/// The seed of the history with many nodes.
const MANY_NODES_SEED: u64 = 5;
const MANY_NODES: usize = 64;
/// Memory of the nodes, MiB: few values, so that nodes are often equal.
const NODE_MEM: [u64; 3] = [1024, 2048, 4096];
/// Memory of the instances, MiB (an instance has 64 at least: `validate`); 1000 is not a divisor
/// of the nodes' memory.
const INSTANCE_MEM: [u64; 6] = [64, 128, 256, 512, 1000, 1024];
/// Most instances on a node, per step: small values fill nodes by count, the last never does.
const MAX_PER_NODE: [usize; 5] = [1, 2, 3, 6, 1000];

/// The name of node `i`: in key order, as `i` is.
fn node_name(i: usize) -> String {
    format!("n{i:02}")
}

impl Model {
    fn new(rng: &mut Rng, nodes: usize) -> Self {
        let equal = rng.chance(50);
        let nodes = (0..nodes)
            .map(|i| {
                let mem_mib = if equal {
                    NODE_MEM[0]
                } else {
                    NODE_MEM[rng.below(NODE_MEM.len())]
                };
                let m = NodeM {
                    uid: rng.uid(),
                    mem_mib,
                    compute: true,
                    active: true,
                    live: true,
                    garbage: false,
                    revision: 1,
                };
                (node_name(i), m)
            })
            .collect();
        Self {
            nodes,
            instances: BTreeMap::new(),
            next_instance: 0,
        }
    }

    fn node_rows(&self) -> Rows {
        self.nodes
            .iter()
            .map(|(name, m)| {
                let value = if m.garbage {
                    b"not a node".to_vec()
                } else {
                    let roles: &[&str] = if m.compute { &["compute"] } else { &[] };
                    serde_json::to_vec(&json!({
                        "metadata": {"name": name, "scope": torngat_api::Scope::Platform, "uid": m.uid, "generation": 1},
                        "spec": {"roles": roles},
                        "status": {
                            "phase": if m.active { "active" } else { "decommissioned" },
                            "compute": {"state": "active"},
                            "inventory": {"arch": "x86_64", "numa_nodes": [{"id": 0, "cpus": [0], "memory_bytes": m.mem_mib * 1024 * 1024}]},
                        },
                    }))
                    .unwrap()
                };
                (
                    keys::node(&n(name)).unwrap(),
                    Versioned {
                        revision: m.revision,
                        value,
                    },
                )
            })
            .collect()
    }

    /// The nodes as the pass reads them.
    fn read_nodes(&self) -> Vec<(Node, u64)> {
        self.node_rows()
            .iter()
            .filter_map(|(k, v)| decode_node(k, v))
            .collect()
    }

    fn instance_rows(&self) -> Rows {
        self.instances
            .iter()
            .enumerate()
            .map(|(rev, (name, m))| {
                let value = match m {
                    InstM::Garbage => b"{\"metadata\": 7".to_vec(),
                    InstM::Good {
                        mem_mib,
                        node,
                        deleting,
                        stopped,
                        parked,
                    } => {
                        let mut v: Value =
                            serde_json::from_slice(&instance(name, None, &[])).unwrap();
                        v["spec"]["memory_mib"] = json!(mem_mib);
                        if *stopped {
                            v["spec"]["power_state"] = json!("stopped");
                        }
                        if *parked {
                            v["status"]["parked"] = json!(true);
                        }
                        if *deleting {
                            v["metadata"]["delete_time"] = json!("2026-12-04T00:00:00Z");
                        }
                        if let Some((node, uid)) = node {
                            v["status"]["node"] = json!(node);
                            v["status"]["node_uid"] = json!(uid);
                        }
                        serde_json::to_vec(&v).unwrap()
                    }
                };
                (
                    ikey(name),
                    Versioned {
                        revision: rev as u64 + 1,
                        value,
                    },
                )
            })
            .collect()
    }

    fn live(&self) -> HashSet<Uuid> {
        self.nodes
            .values()
            .filter(|m| m.live)
            .map(|m| m.uid)
            .collect()
    }

    fn new_instance(&mut self, rng: &mut Rng, node: Option<(String, Uuid)>) {
        let name = format!("i{:04}", self.next_instance);
        self.next_instance += 1;
        let mem_mib = INSTANCE_MEM[rng.below(INSTANCE_MEM.len())];
        // By its number, so that a seed's history has the draws it had: one in four on a node is parked,
        // and one in eight says so and is wanted running, which counts as any other.
        let parked = node.is_some() && self.next_instance.is_multiple_of(4);
        let off = parked && !self.next_instance.is_multiple_of(8);
        self.instances.insert(
            name,
            InstM::Good {
                mem_mib,
                stopped: off || (node.is_none() && rng.chance(5)),
                parked,
                node,
                deleting: false,
            },
        );
    }

    /// One event of the history; returns what it was.
    fn event(&mut self, rng: &mut Rng) -> &'static str {
        let node = node_name(rng.below(self.nodes.len()));
        let names: Vec<String> = self.instances.keys().cloned().collect();
        let any = |rng: &mut Rng| names.get(rng.below(names.len().max(1))).cloned();
        match rng.below(17) {
            0..=3 => {
                self.new_instance(rng, None);
                "create"
            }
            4 => {
                if let Some(name) = any(rng) {
                    self.instances.remove(&name);
                }
                "delete"
            }
            5 => {
                // An instance on a node: with the node's id, a stale id, or a node that is not
                // there.
                if let Some(name) = any(rng)
                    && let Some(InstM::Good { node: on, .. }) = self.instances.get_mut(&name)
                {
                    let uid = self.nodes[&node].uid;
                    *on = match rng.below(6) {
                        0 => None,
                        1 => Some((node, Uuid::from_u128(0xdead))),
                        2 => Some(("nowhere".to_owned(), uid)),
                        _ => Some((node, uid)),
                    };
                }
                "move"
            }
            6 => {
                if let Some(name) = any(rng)
                    && let Some(InstM::Good { deleting, .. }) = self.instances.get_mut(&name)
                {
                    *deleting = !*deleting;
                }
                "deleting"
            }
            7 => {
                if let Some(name) = any(rng) {
                    self.instances.insert(name, InstM::Garbage);
                }
                "garbage instance"
            }
            8 => {
                let m = self.nodes.get_mut(&node).unwrap();
                m.compute = !m.compute;
                m.revision += 1;
                "compute lost or regained"
            }
            9 => {
                let m = self.nodes.get_mut(&node).unwrap();
                m.live = !m.live;
                "liveness"
            }
            10 => {
                let m = self.nodes.get_mut(&node).unwrap();
                m.active = !m.active;
                m.revision += 1;
                "phase"
            }
            11 => {
                let m = self.nodes.get_mut(&node).unwrap();
                m.mem_mib = NODE_MEM[rng.below(NODE_MEM.len())];
                m.revision += 1;
                "report"
            }
            12 => {
                let m = self.nodes.get_mut(&node).unwrap();
                m.garbage = rng.chance(30);
                m.revision += 1;
                "garbage node"
            }
            13 => {
                // Another node under the same id as this one (a record copied, or a restore).
                let other = node_name(rng.below(self.nodes.len()));
                let uid = self.nodes[&other].uid;
                let m = self.nodes.get_mut(&node).unwrap();
                m.uid = uid;
                m.revision += 1;
                "two records, one id"
            }
            14 => {
                // The node joins again: the same name, a new id. What it held under the old id
                // counts on no node.
                let uid = rng.uid();
                let m = self.nodes.get_mut(&node).unwrap();
                m.uid = uid;
                m.revision += 1;
                "rejoin"
            }
            _ => {
                // Fill a node: instances put on it, as earlier passes would have.
                let uid = self.nodes[&node].uid;
                for _ in 0..rng.below(4) {
                    self.new_instance(rng, Some((node.clone(), uid)));
                }
                "fill"
            }
        }
    }
}

/// Seeds run, each its own history (as the store simulation and the node index).
const SEEDS: u64 = 8;
/// Steps of each history.
const STEPS: usize = 150;

/// After every step of generated histories (creates, deletes, nodes that fill up, report, lose
/// `compute`, change phase or stop being live, also in the middle of a pass; equal nodes; node ids
/// at random, two records with one id, a node that joins again under a new id; instances on no
/// node or on a node that is not there; records that do not decode; one history with 64 nodes),
/// the core places what the old algorithm places, in the same order, on the same nodes. The
/// failure names its seed and step.
#[test]
fn the_core_places_what_the_old_pass_places_after_every_step() {
    // The environment may only raise the count.
    let seeds = std::env::var("TORNGAT_SCHED_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(SEEDS, |n| n.max(SEEDS));
    let (mut placed, mut waiting, mut mixed, mut mid_pass) = (0, 0, 0, 0);
    for seed in 0..seeds {
        let mut rng = Rng(seed);
        let many = if seed == MANY_NODES_SEED {
            MANY_NODES
        } else {
            NODES
        };
        let mut model = Model::new(&mut rng, many);
        for step in 0..STEPS {
            let mut what = Vec::new();
            for _ in 0..=rng.below(3) {
                what.push(model.event(&mut rng));
            }
            let max = MAX_PER_NODE[rng.below(MAX_PER_NODE.len())];
            let nodes = model.read_nodes();
            let live = model.live();
            // A node that is live now may go silent while the pass decides.
            let silent: Option<(Uuid, usize)> = rng.chance(25).then(|| {
                let pick = rng.below(model.nodes.len());
                (model.nodes.values().nth(pick).unwrap().uid, rng.below(20))
            });
            let is_live = |decision: usize, uid: Uuid| {
                live.contains(&uid) && silent.is_none_or(|(s, from)| s != uid || decision < from)
            };
            let old = oracle(&nodes, model.instance_rows(), is_live, max);
            let new = decide(&nodes, model.instance_rows(), is_live, max);
            assert_eq!(
                new, old,
                "seed {seed} step {step} ({what:?}, at most {max} a node, silent {silent:?})"
            );
            placed += new.len();
            let pending = tally(&nodes, model.instance_rows()).pending.len();
            waiting += pending - new.len();
            mixed += usize::from(!new.is_empty() && pending > new.len());
            // Steps where going silent changed what the oracle places.
            if silent.is_some() {
                let still = oracle(&nodes, model.instance_rows(), |_, u| live.contains(&u), max);
                mid_pass += usize::from(still != old);
            }
        }
    }
    // The histories reach what they are meant to: placements, instances left waiting, steps where
    // some are placed and the rest do not fit, and a liveness that changes within a pass.
    let steps = (seeds as usize) * STEPS;
    assert!(placed >= steps, "{placed} placements in {steps} steps");
    assert!(waiting >= steps, "{waiting} waiting in {steps} steps");
    assert!(mixed >= steps / 20, "{mixed} mixed steps of {steps}");
    assert!(mid_pass >= 5, "{mid_pass} steps with a node going silent");
}

/// The same under the operator's suspensions (#552), of an organization or of one of its two
/// projects: what is suspended is not placed, takes no room, and the rest is placed as the old
/// algorithm places it.
#[test]
fn the_core_places_nothing_suspended_and_the_rest_as_the_old_pass() {
    let web = "compute/orgs/acme/projects/web/";
    let db = "compute/orgs/acme/projects/db/";
    let (mut placed, mut fewer) = (0, 0);
    for seed in 0..SEEDS {
        let mut rng = Rng(seed);
        let mut model = Model::new(&mut rng, NODES);
        for step in 0..STEPS {
            for _ in 0..=rng.below(3) {
                model.event(&mut rng);
            }
            let max = MAX_PER_NODE[rng.below(MAX_PER_NODE.len())];
            let nodes = model.read_nodes();
            let live = model.live();
            let is_live = |_: usize, u: Uuid| live.contains(&u);
            // Every other instance in the other project.
            let rows: Rows = model
                .instance_rows()
                .into_iter()
                .enumerate()
                .map(|(i, (k, v))| match i % 2 {
                    0 => (k, v),
                    _ => {
                        let v = Versioned {
                            value: in_project(&projects()[1], v.value),
                            ..v
                        };
                        (Key::try_from(k.as_str().replace(web, db)).unwrap(), v)
                    }
                })
                .collect();
            let (record, below) = [
                ("holds/orgs/acme", "compute/orgs/acme/"),
                ("holds/orgs/acme/projects/web", web),
                ("holds/orgs/acme/projects/db", db),
                ("holds/orgs/other", "compute/orgs/other/"),
            ][rng.below(4)];
            let mut suspended = Suspended::default();
            suspended.apply(&Key::try_from(record.to_owned()).unwrap(), Some(b"any"));
            let none = |_| false;
            let old = oracle_refusing(&nodes, rows.clone(), is_live, max, none, &[below]);
            let tally = tally_suspended(&nodes, rows.clone(), &suspended);
            let new = decide_from(&nodes, tally, is_live, max);
            assert_eq!(new, old, "seed {seed} step {step} ({record})");
            assert!(new.iter().all(|(k, ..)| !k.as_str().starts_with(below)));
            placed += new.len();
            fewer += usize::from(new.len() < decide(&nodes, rows, is_live, max).len());
        }
    }
    assert!(placed >= 100, "{placed} placed");
    assert!(
        fewer >= 100,
        "{fewer} steps where the suspension left some out"
    );
}

/// Nodes with the same free memory are filled from the last in key order, then the one before:
/// the order of `max_by_key`, which keeps the last of equal maxima.
#[test]
fn equal_nodes_are_filled_in_the_old_order() {
    let mut rng = Rng(0);
    let mut model = Model::new(&mut rng, NODES);
    for m in model.nodes.values_mut() {
        m.mem_mib = 4096;
    }
    for i in 0..10 {
        model.instances.insert(
            format!("i{i:04}"),
            InstM::Good {
                mem_mib: 1024,
                node: None,
                deleting: false,
                stopped: false,
                parked: false,
            },
        );
    }
    let nodes = model.read_nodes();
    let live = model.live();
    let is_live = |_: usize, u: Uuid| live.contains(&u);
    let placed = decide(&nodes, model.instance_rows(), is_live, 1000);
    let names: Vec<String> = placed.iter().map(|(_, name, _)| name.to_string()).collect();
    // All equal: the last (n07) first; then it has less, so n06, n05 ... n00; then all are equal
    // again: n07.
    let expected = [
        "n07", "n06", "n05", "n04", "n03", "n02", "n01", "n00", "n07", "n06",
    ];
    assert_eq!(names, expected);
    assert_eq!(placed, oracle(&nodes, model.instance_rows(), is_live, 1000));
}

/// `release` is the mirror of `assume`: after any run of placements and their release, in any
/// order, what is counted and the order of the nodes are exactly as before, also with two records
/// of one id and with a node that was at its maximum.
#[test]
fn release_restores_the_earlier_state() {
    for seed in 0..SEEDS {
        let mut rng = Rng(seed);
        let mut model = Model::new(&mut rng, NODES);
        for _ in 0..30 {
            model.event(&mut rng);
        }
        let nodes = model.read_nodes();
        let Tally { used, count, .. } = tally(&nodes, model.instance_rows());
        let max = MAX_PER_NODE[rng.below(4)];
        let mut cands = Candidates::new(&nodes, used, count, max);
        let before = cands.snapshot();
        let mut done = Vec::new();
        for _ in 0..40 {
            let mem = INSTANCE_MEM[rng.below(INSTANCE_MEM.len())];
            if let Some(pos) = cands.best(mem, |_| true) {
                cands.assume(pos, mem);
                done.push((pos, mem));
            }
        }
        assert!(!done.is_empty(), "seed {seed}: nothing was assumed");
        // Not in the order they were made.
        while !done.is_empty() {
            let (pos, mem) = done.swap_remove(rng.below(done.len()));
            cands.release(pos, mem);
        }
        assert!(cands.snapshot() == before, "seed {seed}");
    }
}

/// The check of a node read again for a retry (`takes_now`) is the old room check: a node
/// changed since it was read (its memory, `compute`, its phase, its liveness) is accepted exactly
/// when the old pass accepted it, with what the pass has assumed on it.
#[test]
fn a_node_read_again_is_checked_as_the_old_pass_checked_it() {
    let mut compared = [0usize; 2];
    for seed in 0..SEEDS {
        let mut rng = Rng(seed);
        let mut model = Model::new(&mut rng, NODES);
        for _ in 0..40 {
            model.event(&mut rng);
        }
        let nodes = model.read_nodes();
        let Tally { used, count, .. } = tally(&nodes, model.instance_rows());
        let max = MAX_PER_NODE[rng.below(MAX_PER_NODE.len())];
        let mut cands = Candidates::new(&nodes, used.clone(), count.clone(), max);
        let (mut used, mut count) = (used, count);
        // The pass assumed some placements.
        for _ in 0..10 {
            let mem = INSTANCE_MEM[rng.below(INSTANCE_MEM.len())];
            if let Some(pos) = cands.best(mem, |_| true) {
                cands.assume(pos, mem);
                let uid = nodes[pos].0.metadata.uid;
                *used.entry(uid).or_default() += mem;
                *count.entry(uid).or_default() += 1;
            }
        }
        for name in model.nodes.keys().cloned().collect::<Vec<_>>() {
            let before = model.nodes[&name].clone();
            for change in 0..6 {
                let m = model.nodes.get_mut(&name).unwrap();
                match change {
                    0 => {}
                    1 => m.mem_mib = NODE_MEM[rng.below(NODE_MEM.len())],
                    2 => m.mem_mib /= 2,
                    3 => m.compute = !m.compute,
                    4 => m.active = !m.active,
                    _ => m.live = !m.live,
                }
                let live = model.nodes[&name].live;
                let uid = model.nodes[&name].uid;
                let rows = model.node_rows();
                let (key, row) = rows
                    .iter()
                    .find(|(k, _)| k.as_str().ends_with(&format!("/{name}")))
                    .unwrap();
                if let Some((n, _)) = decode_node(key, row) {
                    for mem in INSTANCE_MEM {
                        let old = n.takes_instances()
                            && n.status.phase == NodePhase::Active
                            && live
                            && count.get(&uid).copied().unwrap_or(0) < max
                            && node_memory_mib(&n)
                                .saturating_sub(used.get(&uid).copied().unwrap_or(0))
                                >= mem;
                        assert_eq!(
                            cands.takes_now(&n, live, mem),
                            old,
                            "seed {seed} node {name} change {change} mem {mem}"
                        );
                        compared[usize::from(old)] += 1;
                    }
                }
                *model.nodes.get_mut(&name).unwrap() = before.clone();
            }
        }
    }
    // Both answers were compared.
    assert!(compared.iter().all(|&c| c >= 100), "{compared:?}");
}
/// Windows of writes in flight tried (#157 PR A2): 1 is an answer before the next decision; 64 is
/// the pass's own.
const WINDOWS: [usize; 4] = [1, 2, 8, super::WINDOW];

/// #157 PR A2, the history of [`the_core_places_what_the_old_pass_places_after_every_step`] with
/// writes in flight, some refused (their instance changed since read) and their room given back
/// ([`Candidates::release`]):
/// - with no write refused, the core places what the old algorithm places whatever the window:
///   writes in flight change no decision;
/// - with an answer before the next decision (window 1), it places what the old algorithm places
///   when it counts nothing for a refused write;
/// - in every window, after the last answer, what the core counts and the order of its nodes are
///   exactly those of the placements written: a refused write leaves nothing behind.
///
/// The failure names its seed, step and window.
#[test]
fn writes_in_flight_and_refused_change_nothing_but_what_was_refused() {
    let (mut refusals, mut differs) = (0, 0);
    for seed in 0..SEEDS {
        let mut rng = Rng(seed ^ 0xA2);
        let mut model = Model::new(&mut rng, NODES);
        for step in 0..STEPS {
            for _ in 0..=rng.below(3) {
                model.event(&mut rng);
            }
            let max = MAX_PER_NODE[rng.below(MAX_PER_NODE.len())];
            let nodes = model.read_nodes();
            let live = model.live();
            let is_live = |_: usize, u: Uuid| live.contains(&u);
            let pending = tally(&nodes, model.instance_rows()).pending.len();
            let refused: HashSet<usize> = (0..pending).filter(|_| rng.chance(20)).collect();
            let refuses = |i: usize| refused.contains(&i);
            let old = oracle(&nodes, model.instance_rows(), is_live, max);
            let old_refusing =
                oracle_refusing(&nodes, model.instance_rows(), is_live, max, refuses, &[]);
            for window in WINDOWS {
                let at = format!("seed {seed} step {step} window {window}");
                let (all, _) = decide_in_flight(
                    &nodes,
                    model.instance_rows(),
                    is_live,
                    max,
                    |_| false,
                    window,
                );
                assert_eq!(all, old, "{at}, none refused");
                let (written, cands) =
                    decide_in_flight(&nodes, model.instance_rows(), is_live, max, refuses, window);
                if window == 1 {
                    assert_eq!(written, old_refusing, "{at}");
                } else {
                    differs += usize::from(written != old_refusing);
                }
                // What is counted: what was there, and what was written.
                let Tally {
                    mut used,
                    mut count,
                    pending,
                } = tally(&nodes, model.instance_rows());
                let mem: HashMap<Key, u64> = pending
                    .into_iter()
                    .map(|(k, _, i)| (k, i.spec.memory_mib))
                    .collect();
                for (key, _, uid) in &written {
                    *used.entry(*uid).or_default() += mem[key];
                    *count.entry(*uid).or_default() += 1;
                }
                let fresh = Candidates::new(&nodes, used, count, max);
                assert!(
                    cands.snapshot() == fresh.snapshot(),
                    "{at}: room left behind"
                );
            }
            refusals += refused.len();
        }
    }
    // The histories refuse writes, and with a wider window a refusal learnt late changes what
    // follows (the room it held was counted meanwhile).
    let steps = (SEEDS as usize) * STEPS;
    assert!(
        refusals >= steps / 2,
        "{refusals} refusals in {steps} steps"
    );
    assert!(
        differs >= 1,
        "no window changed what was placed after a refusal"
    );
}

//! The scheduler's old algorithm, kept as an oracle (#157): the pass as it was before the decision
//! core ([`super::decide`]), written over data, scanning every node for every pending instance.
//! A property test runs generated histories and checks, after every step, that the core places
//! what the oracle places. "The same" is on a fixed input with no writer in between: under a race
//! both depend on timing, and the store's conditions decide.
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::collections::{BTreeMap, HashMap, HashSet};

use serde_json::{Value, json};
use torngat_api::compute::{Instance, PowerState};
use torngat_api::node::{Node, NodePhase};
use torngat_store::{Key, Versioned};
use uuid::Uuid;

use super::decide::Candidates;
use super::{Tally, decode_node, node_memory_mib, tally};
use crate::keys;
use crate::node_index::tests::{ikey, instance, n};

type Rows = Vec<(Key, Versioned)>;

/// What the pass did before the core: the placements it makes, in order, as (instance, node id),
/// each taken as written. No disks (the pass without a `World`).
fn oracle(
    nodes: &[(Node, u64)],
    instances: Rows,
    is_live: impl Fn(Uuid) -> bool,
    max_per_node: usize,
) -> Vec<(Key, Uuid)> {
    let uids: HashMap<_, Uuid> = nodes
        .iter()
        .map(|(n, _)| (&n.metadata.name, n.metadata.uid))
        .collect();
    let mut used: HashMap<Uuid, u64> = HashMap::new();
    let mut count: HashMap<Uuid, usize> = HashMap::new();
    let mut pending = Vec::new();
    for (k, v) in instances {
        let Ok(i) = serde_json::from_slice::<Instance>(&v.value) else {
            continue;
        };
        match &i.status.node {
            Some(n) => {
                if let Some(u) = i.status.node_uid.filter(|u| uids.get(n) == Some(u)) {
                    *used.entry(u).or_default() += i.spec.memory_mib;
                    *count.entry(u).or_default() += 1;
                }
            }
            None if i.spec.power_state == PowerState::Running
                && i.metadata.delete_time.is_none() =>
            {
                pending.push((k, i));
            }
            None => {}
        }
    }
    let mut out = Vec::new();
    for (key, inst) in pending {
        let room = |n: &Node| -> Option<u64> {
            let uid = n.metadata.uid;
            let fit = n.takes_instances()
                && n.status.phase == NodePhase::Active
                && is_live(uid)
                && count.get(&uid).copied().unwrap_or(0) < max_per_node;
            let free = node_memory_mib(n).saturating_sub(used.get(&uid).copied().unwrap_or(0));
            (fit && free >= inst.spec.memory_mib).then_some(free)
        };
        let best = nodes
            .iter()
            .filter_map(|(n, _)| room(n).map(|free| (free, n)))
            .max_by_key(|(free, _)| *free);
        let Some((_, node)) = best else { continue };
        let uid = node.metadata.uid;
        *used.entry(uid).or_default() += inst.spec.memory_mib;
        *count.entry(uid).or_default() += 1;
        out.push((key, uid));
    }
    out
}

/// What the core places from the same input, every placement taken as written.
fn decide(
    nodes: &[(Node, u64)],
    instances: Rows,
    live: &HashSet<Uuid>,
    max_per_node: usize,
) -> Vec<(Key, Uuid)> {
    let Tally {
        used,
        count,
        pending,
    } = tally(nodes, instances);
    let mut cands = Candidates::new(nodes, used, count, live, max_per_node);
    let mut out = Vec::new();
    for (key, _, inst) in pending {
        let mem = inst.spec.memory_mib;
        if let Some(pos) = cands.best(mem, |_| true) {
            cands.assume(pos, mem);
            out.push((key, nodes[pos].0.metadata.uid));
        }
    }
    out
}

/// A node as the generator holds it.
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
}

const NODES: usize = 8;
/// Memory of the nodes, MiB: few values, so that nodes are often equal.
const NODE_MEM: [u64; 3] = [1024, 2048, 4096];
/// Memory of the instances, MiB.
const INSTANCE_MEM: [u64; 5] = [64, 128, 256, 512, 1024];
/// Most instances on a node, per step: small values fill nodes by count, the last never does.
const MAX_PER_NODE: [usize; 5] = [1, 2, 3, 6, 1000];

fn node_name(i: usize) -> String {
    format!("n{i}")
}

fn node_uid(i: usize) -> Uuid {
    Uuid::from_u128(0x5000 + i as u128)
}

impl Model {
    fn new(rng: &mut Rng) -> Self {
        let equal = rng.chance(50);
        let nodes = (0..NODES)
            .map(|i| {
                let mem_mib = if equal {
                    NODE_MEM[0]
                } else {
                    NODE_MEM[rng.below(NODE_MEM.len())]
                };
                let m = NodeM {
                    uid: node_uid(i),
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
                    } => {
                        let mut v: Value =
                            serde_json::from_slice(&instance(name, None, &[])).unwrap();
                        v["spec"]["memory_mib"] = json!(mem_mib);
                        if *stopped {
                            v["spec"]["power_state"] = json!("stopped");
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

    /// One event of the history; returns what it was.
    fn event(&mut self, rng: &mut Rng) -> &'static str {
        let node = node_name(rng.below(NODES));
        let names: Vec<String> = self.instances.keys().cloned().collect();
        let any = |rng: &mut Rng| names.get(rng.below(names.len().max(1))).cloned();
        match rng.below(14) {
            0..=3 => {
                // Names grow in key order, but a deleted name never comes back: no reuse.
                let name = format!("i{:04}", self.next_instance);
                self.next_instance += 1;
                let mem_mib = INSTANCE_MEM[rng.below(INSTANCE_MEM.len())];
                self.instances.insert(
                    name,
                    InstM::Good {
                        mem_mib,
                        node: None,
                        deleting: false,
                        stopped: rng.chance(5),
                    },
                );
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
            _ => {
                // Fill a node: instances put on it, as earlier passes would have.
                let uid = self.nodes[&node].uid;
                for _ in 0..rng.below(4) {
                    let name = format!("i{:04}", self.next_instance);
                    self.next_instance += 1;
                    let mem_mib = INSTANCE_MEM[rng.below(INSTANCE_MEM.len())];
                    self.instances.insert(
                        name,
                        InstM::Good {
                            mem_mib,
                            node: Some((node.clone(), uid)),
                            deleting: false,
                            stopped: false,
                        },
                    );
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
/// `compute`, change phase or stop being live, equal nodes, instances on no node or on a node
/// that is not there, records that do not decode), the core places what the old algorithm places,
/// in the same order, on the same nodes. The failure names its seed and step.
#[test]
fn the_core_places_what_the_old_pass_places_after_every_step() {
    // The environment may only raise the count.
    let seeds = std::env::var("TORNGAT_SCHED_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(SEEDS, |n| n.max(SEEDS));
    let (mut placed, mut waiting, mut full_steps) = (0, 0, 0);
    for seed in 0..seeds {
        let mut rng = Rng(seed);
        let mut model = Model::new(&mut rng);
        for step in 0..STEPS {
            let mut what = Vec::new();
            for _ in 0..=rng.below(3) {
                what.push(model.event(&mut rng));
            }
            let max = MAX_PER_NODE[rng.below(MAX_PER_NODE.len())];
            let nodes: Vec<(Node, u64)> = model
                .node_rows()
                .iter()
                .filter_map(|(k, v)| decode_node(k, v))
                .collect();
            let live = model.live();
            let old = oracle(&nodes, model.instance_rows(), |u| live.contains(&u), max);
            let new = decide(&nodes, model.instance_rows(), &live, max);
            assert_eq!(
                new, old,
                "seed {seed} step {step} ({what:?}, at most {max} a node)"
            );
            placed += new.len();
            let pending = tally(&nodes, model.instance_rows()).pending.len();
            waiting += pending - new.len();
            full_steps += usize::from(!new.is_empty() && pending > new.len());
        }
    }
    // The histories reach what they are meant to: placements, instances left waiting, and
    // steps where some are placed and the rest do not fit.
    let steps = (seeds as usize) * STEPS;
    assert!(placed >= steps, "{placed} placements in {steps} steps");
    assert!(waiting >= steps, "{waiting} waiting in {steps} steps");
    assert!(full_steps >= steps / 20, "{full_steps} steps of {steps}");
}

/// Nodes with the same free memory are filled from the last in key order, then the one before:
/// the order of `max_by_key`, which keeps the last of equal maxima.
#[test]
fn equal_nodes_are_filled_in_the_old_order() {
    let mut rng = Rng(0);
    let mut model = Model::new(&mut rng);
    for m in model.nodes.values_mut() {
        m.mem_mib = 4096;
    }
    // 10 instances of the same size, two of them fit on a node, on n0..n7 (key order).
    for i in 0..10 {
        model.instances.insert(
            format!("i{i:04}"),
            InstM::Good {
                mem_mib: 1024,
                node: None,
                deleting: false,
                stopped: false,
            },
        );
    }
    let nodes: Vec<(Node, u64)> = model
        .node_rows()
        .iter()
        .filter_map(|(k, v)| decode_node(k, v))
        .collect();
    let live = model.live();
    let placed = decide(&nodes, model.instance_rows(), &live, 1000);
    let names: Vec<String> = placed
        .iter()
        .map(|(_, uid)| format!("n{}", uid.as_u128() - 0x5000))
        .collect();
    // All equal: n7 first; then n7 has less, so n6, n5 ... n0; then all equal again: n7.
    let expected = ["n7", "n6", "n5", "n4", "n3", "n2", "n1", "n0", "n7", "n6"];
    assert_eq!(names, expected);
    let old = oracle(&nodes, model.instance_rows(), |u| live.contains(&u), 1000);
    assert_eq!(placed, old);
}

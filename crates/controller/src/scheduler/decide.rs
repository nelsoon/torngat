//! The scheduler's decision core: which node takes the next instance, from data alone. It makes
//! no store call and reads no lock: the nodes, the room used on each, and who is live are given
//! (#157).
//!
//! The rules are those the pass has always had: [`Node::takes_instances`], phase `active`, live,
//! fewer than the most instances on a node, enough free memory; the node with the most free
//! memory wins, and among equals the last in key order (what `Iterator::max_by_key` gives). The
//! nodes that can take instances are kept ordered by free memory, so the best one is found
//! without looking at the others.

use std::collections::{BTreeSet, HashMap, HashSet};

use torngat_api::node::{Node, NodePhase};
use uuid::Uuid;

use super::node_memory_mib;

/// The nodes of a pass with their room, ordered by free memory.
pub(super) struct Candidates {
    /// Memory committed, and instances held, by node id: what the instances of the pass say, and
    /// what [`Candidates::assume`] added.
    used: HashMap<Uuid, u64>,
    count: HashMap<Uuid, usize>,
    max_per_node: usize,
    /// Each node of the pass, in key order: its id, and its free memory while it is a candidate.
    nodes: Vec<(Uuid, Option<u64>)>,
    /// The candidates as (free memory, position in key order): the last is the best.
    by_free: BTreeSet<(u64, usize)>,
}

impl Candidates {
    /// The nodes in key order, `used` memory and `count` of instances per node id, `live` the
    /// ids heard recently.
    pub(super) fn new(
        nodes: &[(Node, u64)],
        used: HashMap<Uuid, u64>,
        count: HashMap<Uuid, usize>,
        live: &HashSet<Uuid>,
        max_per_node: usize,
    ) -> Self {
        let mut c = Self {
            used,
            count,
            max_per_node,
            nodes: Vec::with_capacity(nodes.len()),
            by_free: BTreeSet::new(),
        };
        for (pos, (n, _)) in nodes.iter().enumerate() {
            let uid = n.metadata.uid;
            let free = (takes(n) && live.contains(&uid) && c.has_a_place(uid)).then(|| c.free(n));
            if let Some(f) = free {
                c.by_free.insert((f, pos));
            }
            c.nodes.push((uid, free));
        }
        c
    }

    fn has_a_place(&self, uid: Uuid) -> bool {
        self.count.get(&uid).copied().unwrap_or(0) < self.max_per_node
    }

    /// `n`'s free memory, MiB.
    fn free(&self, n: &Node) -> u64 {
        node_memory_mib(n).saturating_sub(self.used.get(&n.metadata.uid).copied().unwrap_or(0))
    }

    /// Whether `n`, as it is now, can take an instance of `mem` MiB: for a node read again.
    /// `live` is whether it is heard now.
    pub(super) fn takes_now(&self, n: &Node, live: bool, mem: u64) -> bool {
        takes(n) && live && self.has_a_place(n.metadata.uid) && self.free(n) >= mem
    }

    /// The position (in the order the nodes were given) of the best node for `mem` MiB that
    /// `extra` also accepts, if any. Nothing is changed: [`Candidates::assume`] counts a placement.
    pub(super) fn best(&self, mem: u64, extra: impl Fn(usize) -> bool) -> Option<usize> {
        self.by_free
            .range((mem, 0)..)
            .rev()
            .map(|&(_, pos)| pos)
            .find(|&pos| extra(pos))
    }

    /// An instance of `mem` MiB is on the node at `pos`.
    pub(super) fn assume(&mut self, pos: usize, mem: u64) {
        let (uid, free) = self.nodes[pos];
        *self.used.entry(uid).or_default() += mem;
        *self.count.entry(uid).or_default() += 1;
        let Some(free) = free else { return };
        self.by_free.remove(&(free, pos));
        self.nodes[pos].1 = self.has_a_place(uid).then(|| {
            let free = free.saturating_sub(mem);
            self.by_free.insert((free, pos));
            free
        });
    }
}

/// What the node's record says about taking instances: `compute` held, neither the node nor the
/// role made ineligible, and the role `ready` (one function of `api/`, #167), and the node
/// `active`.
fn takes(n: &Node) -> bool {
    n.takes_instances() && n.status.phase == NodePhase::Active
}

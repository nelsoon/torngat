//! The scheduler's decision core: which node takes the next instance, from data alone. It makes
//! no store call and reads no lock: the nodes, the room used on each, and (asked per decision,
//! by the caller's filter) who is live are given (#157).
//!
//! The rules are those the pass has always had: [`Node::takes_instances`], phase `active`, live,
//! fewer than the most instances on a node, enough free memory; the node with the most free
//! memory wins, and among equals the last in key order (what `Iterator::max_by_key` gives; the
//! key order of nodes is the order of their names). The nodes that can take instances are kept
//! ordered by free memory, so the best one is found without looking at the others.

use std::collections::{BTreeSet, HashMap};

use torngat_api::Name;
use torngat_api::node::{Node, NodePhase};
use uuid::Uuid;

use super::node_memory_mib;

/// One node of a pass.
struct Entry {
    uid: Uuid,
    name: Name,
    /// Its memory, MiB.
    total_mib: u64,
    /// What its record says ([`takes`]).
    takes: bool,
}

/// The nodes of a pass with their room, ordered by free memory.
pub(super) struct Candidates {
    /// Memory committed, and instances held, by node id: what the instances of the pass say, and
    /// what [`Candidates::assume`] added. Two records with one id share them, as they always did.
    used: HashMap<Uuid, u64>,
    count: HashMap<Uuid, usize>,
    max_per_node: usize,
    /// Each node of the pass, in the order given.
    nodes: Vec<Entry>,
    /// The positions of the nodes of each id.
    by_uid: HashMap<Uuid, Vec<usize>>,
    /// The nodes that take instances and have a place, as (free memory, name, position): the last
    /// is the best. The name breaks ties, so the order does not depend on the nodes given with it.
    by_free: BTreeSet<(u64, Name, usize)>,
}

impl Candidates {
    /// The nodes in key order, `used` memory and `count` of instances per node id.
    pub(super) fn new(
        nodes: &[(Node, u64)],
        used: HashMap<Uuid, u64>,
        count: HashMap<Uuid, usize>,
        max_per_node: usize,
    ) -> Self {
        let mut c = Self {
            used,
            count,
            max_per_node,
            nodes: Vec::with_capacity(nodes.len()),
            by_uid: HashMap::new(),
            by_free: BTreeSet::new(),
        };
        for (pos, (n, _)) in nodes.iter().enumerate() {
            c.by_uid.entry(n.metadata.uid).or_default().push(pos);
            c.nodes.push(Entry {
                uid: n.metadata.uid,
                name: n.metadata.name.clone(),
                total_mib: node_memory_mib(n),
                takes: takes(n),
            });
            c.index(pos);
        }
        c
    }

    fn has_a_place(&self, uid: Uuid) -> bool {
        self.count.get(&uid).copied().unwrap_or(0) < self.max_per_node
    }

    /// The one fit rule: a node that takes instances, has a place, and `mem` MiB free of `total`.
    fn fit(&self, takes: bool, uid: Uuid, total_mib: u64, mem: u64) -> bool {
        takes
            && self.has_a_place(uid)
            && total_mib.saturating_sub(self.used.get(&uid).copied().unwrap_or(0)) >= mem
    }

    /// The set key of the node at `pos`, now, if it can take an instance at all.
    fn key(&self, pos: usize) -> Option<(u64, Name, usize)> {
        let e = &self.nodes[pos];
        self.fit(e.takes, e.uid, e.total_mib, 0).then(|| {
            let free = e
                .total_mib
                .saturating_sub(self.used.get(&e.uid).copied().unwrap_or(0));
            (free, e.name.clone(), pos)
        })
    }

    fn index(&mut self, pos: usize) {
        if let Some(k) = self.key(pos) {
            self.by_free.insert(k);
        }
    }

    /// Whether `n`, as it is now, can take an instance of `mem` MiB: for a node read again, the
    /// old room check. It reads what the pass counted on the node (`self.used`, which includes
    /// what was assumed). `live` is whether it is heard now.
    pub(super) fn takes_now(&self, n: &Node, live: bool, mem: u64) -> bool {
        live && self.fit(takes(n), n.metadata.uid, node_memory_mib(n), mem)
    }

    /// The position (in the order the nodes were given) of the best node for `mem` MiB that
    /// `accept` also takes (liveness, and what the instance's volumes need, asked now), if any.
    /// The scan goes from the most free memory down and stops at the first node accepted. Nothing
    /// is changed: [`Candidates::assume`] counts a placement.
    pub(super) fn best(&self, mem: u64, accept: impl Fn(usize) -> bool) -> Option<usize> {
        self.by_free
            .iter()
            .rev()
            .take_while(|(free, ..)| *free >= mem)
            .map(|&(_, _, pos)| pos)
            .find(|&pos| accept(pos))
    }

    /// Takes the nodes of the id of the node at `pos` out of the order, changes what is counted
    /// on that id by an instance of `mem` MiB (`add`: one more, or one less), and puts them back
    /// where they now belong. Every record of the id changes, as the pass counted by the id.
    fn change(&mut self, pos: usize, mem: u64, add: bool) {
        let uid = self.nodes[pos].uid;
        let positions = self.by_uid.get(&uid).cloned().unwrap_or_default();
        for &p in &positions {
            if let Some(k) = self.key(p) {
                self.by_free.remove(&k);
            }
        }
        if add {
            *self.used.entry(uid).or_default() += mem;
            *self.count.entry(uid).or_default() += 1;
        } else {
            let count = self.count.entry(uid).or_default();
            *count = count.saturating_sub(1);
            let used = self.used.entry(uid).or_default();
            *used = used.saturating_sub(mem);
            // Back to nothing counted: as if never counted.
            if self.count[&uid] == 0 {
                self.count.remove(&uid);
                self.used.remove(&uid);
            }
        }
        for p in positions {
            self.index(p);
        }
    }

    /// What is counted and ordered, for the tests that compare two states.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    pub(super) fn snapshot(
        &self,
    ) -> (
        HashMap<Uuid, u64>,
        HashMap<Uuid, usize>,
        BTreeSet<(u64, Name, usize)>,
    ) {
        (self.used.clone(), self.count.clone(), self.by_free.clone())
    }

    /// An instance of `mem` MiB is on the node at `pos`.
    pub(super) fn assume(&mut self, pos: usize, mem: u64) {
        self.change(pos, mem, true);
    }

    /// The mirror of [`Candidates::assume`]: the instance is not on the node at `pos` after all.
    /// Not used by the pass yet (a write that fails after its placement was assumed gives its room
    /// back: #157 PR A2); the tests hold it to restoring the earlier state exactly.
    #[cfg(test)]
    pub(super) fn release(&mut self, pos: usize, mem: u64) {
        self.change(pos, mem, false);
    }
}

/// What the node's record says about taking instances: `compute` held, neither the node nor the
/// role made ineligible, and the role `ready` (one function of `api/`, #167), and the node
/// `active`.
fn takes(n: &Node) -> bool {
    n.takes_instances() && n.status.phase == NodePhase::Active
}

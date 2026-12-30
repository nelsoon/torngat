//! The folders above the node that a user asks about (#559), which only the tree of the organization
//! says, and so a second read after it: their states and role bindings.
//!
//! Both reads are one view. Whoever changes something that the first finds puts again, in the same
//! transaction, the state key of its organization or node, or the record that the caller was checked
//! against (`every_writer_of_what_a_decision_reads_moves_a_state_key`), but for a stop of a provider sent
//! again, which changes nothing that is read. Only a freeze that is lifted does not either: who read it is
//! refused by it. The second reads all of these again: with each at the revision that
//! the first found it at, all that the first found was still so when the second was made. If one moved,
//! both are made again.

use torngat_api::Name;
use torngat_api::iam::Node;
use torngat_iam::{FolderTree, NodeFacts, Tags, folder_tree_path};
use torngat_seam::Seam;
use torngat_store::{Key, ReadSet, Rows, SetRead, Versioned};
use uuid::Uuid;

use super::{Loaded, Loads, NodeRead, Stamp, decoded, folder_of, given_on, unreadable};
use crate::ApiError;
use crate::handlers::store_key;
use crate::tenancy::{read_state, record_key, state_key};

/// The folders above a node, as the tree says: there is one at least.
#[derive(Debug)]
pub(super) struct Above {
    tree: Stamp,
    /// From the top.
    folders: Vec<Folder>,
}

/// One of them, where it is and which of that name.
#[derive(Debug)]
struct Folder {
    of: Node,
    name: Name,
    uid: Uuid,
    state: Key,
}

impl Above {
    /// What is above `node`, by the tree of its organization `org` in `value`: `None` when it is
    /// directly under it. `in_folder` is the folder that a project's record names, whose tree is not
    /// looked at without one. `Err`: the key of the tree, which cannot be read, or does not have that
    /// folder, or this one as it is.
    pub(super) fn of(
        node: &NodeRead,
        in_folder: Option<&Name>,
        key: Key,
        value: Option<Versioned>,
    ) -> Result<Option<Self>, Key> {
        let (org, folder, itself) = match (&node.of, in_folder) {
            (Node::Project { org, .. }, Some(folder)) => (org, folder, false),
            (Node::Folder { org, folder }, _) => (org, folder, true),
            _ => return Ok(None),
        };
        let revision = value.as_ref().map(|v| v.revision);
        let tree = match value.map(|v| FolderTree::decode(&v.value)) {
            None => FolderTree::default(),
            Some(Ok(tree)) => tree,
            Some(Err(_)) => return Err(key),
        };
        let mut folders = tree.down_to(folder).unwrap_or_default();
        let is_known = if itself {
            folders.pop().map(|(_, uid)| uid) == node.state.map(|s| s.uid)
        } else {
            !folders.is_empty()
        };
        if !is_known {
            return Err(key);
        }
        let place = |(name, uid): (&Name, Uuid)| {
            let of = Node::Folder {
                org: org.clone(),
                folder: name.clone(),
            };
            let state = state_key(&of)?;
            let name = name.clone();
            Ok::<_, ApiError>(Folder {
                of,
                name,
                uid,
                state,
            })
        };
        let folders: Result<Vec<_>, _> = folders.into_iter().map(place).collect();
        let folders = folders.map_err(|_| key.clone())?;
        let tree = Stamp { key, revision };
        Ok((!folders.is_empty()).then_some(Self { tree, folders }))
    }

    /// What the first read found that says whether all of it is still so.
    fn seen<'a>(&'a self, first: &'a Loaded) -> impl Iterator<Item = &'a Stamp> {
        let nodes = first.nodes.iter().map(|n| &n.stamp);
        let at_home = first.at_home.iter().flat_map(|home| &home.stamps);
        nodes
            .chain([&self.tree])
            .chain(&first.checked)
            .chain(at_home)
    }

    /// The second read, beside what the `first` found.
    pub(super) fn set(&self, first: &Loaded) -> Result<ReadSet, ApiError> {
        let seen = self.seen(first).map(|s| &s.key);
        let keys = seen.chain(self.folders.iter().map(|f| &f.state));
        let bindings = self.folders.iter().map(|f| given_on(&f.of, "bindings"));
        let bindings = bindings.collect::<Result<_, _>>()?;
        Ok(ReadSet::new(keys.cloned().collect(), bindings)?)
    }

    /// Puts the folders that [`Self::set`] found into the chain of `first`: `false`, and nothing of
    /// them, when what the first read found is not what is there now. `Err`: the key whose value refuses
    /// the decision.
    pub(super) fn found(&self, read: SetRead, first: &mut Loaded) -> Result<bool, Key> {
        let mut values = read.keys.into_iter();
        let is_still =
            |(seen, now): (&Stamp, Option<Versioned>)| seen.revision == now.map(|v| v.revision);
        if !self.seen(first).zip(values.by_ref()).all(is_still) {
            return Ok(false);
        }
        let (nodes, chain) = self.nodes(values, read.prefixes)?;
        if let Some(itself) = first.facts.chain.last_mut() {
            itself.parent = self.folders.last().map(|f| f.name.clone());
        }
        // Below the organization, which is the first of each.
        first.nodes.splice(1..1, nodes);
        first.facts.chain.splice(1..1, chain);
        Ok(true)
    }

    /// The folders as they were read: their states in `values`, and their role bindings in `rows`.
    fn nodes(
        &self,
        values: impl Iterator<Item = Option<Versioned>>,
        rows: Vec<Rows>,
    ) -> Result<(Vec<NodeRead>, Vec<NodeFacts>), Key> {
        let (mut nodes, mut chain) = (Vec::new(), Vec::new());
        let mut parent = None;
        let mut rows = rows.into_iter();
        for (folder, value) in self.folders.iter().zip(values) {
            let (of, key) = (folder.of.clone(), folder.state.clone());
            let state = value.as_ref().and_then(|v| read_state(&of, v).ok());
            let Some(state) = state.filter(|s| s.uid == folder.uid) else {
                return Err(key);
            };
            let revision = value.map(|v| v.revision);
            chain.push(NodeFacts {
                node: of.clone(),
                parent: parent.replace(folder.name.clone()),
                state: Some(state),
                bindings: decoded(rows.next().unwrap_or_default()),
                // Tags are the organization's and the project's alone.
                tags: Some(Tags::new()),
            });
            nodes.push(NodeRead {
                of,
                stamp: Stamp { key, revision },
                state: Some(state),
            });
        }
        Ok((nodes, chain))
    }
}

/// A folder or a project as one read found it, and where it is in the tree.
#[derive(Debug)]
pub(crate) struct Placed {
    /// Without a state when nothing of the name is there.
    pub(crate) node: NodeRead,
    above: Option<Above>,
}

impl Placed {
    /// Whether it is below the folder `of`, the one of `uid`.
    pub(crate) fn is_below(&self, of: &Node, uid: Uuid) -> bool {
        let mut folders = self.above.iter().flat_map(|above| &above.folders);
        folders.any(|f| f.of == *of && f.uid == uid)
    }

    /// What a write rests on so that it is still there and in the same folders: its state key, which a move
    /// of itself puts again, and of what is in a folder the tree, which a move of any folder above it writes.
    pub(crate) fn stamps(&self) -> impl Iterator<Item = &Stamp> {
        let tree = self.above.as_ref().map(|above| &above.tree);
        [&self.node.stamp].into_iter().chain(tree)
    }
}

/// Where `on`, a project or a folder, is now. It is refused for what is neither: that nothing is above it is
/// not known here.
pub(crate) async fn placed(loads: &Loads, seam: &Seam, on: &Node) -> Result<Placed, ApiError> {
    // Where a folder is, only the tree says; a project's record names its folder.
    let (org, record) = match on {
        Node::Folder { org, .. } => (org, None),
        Node::Project { org, .. } => (org, Some(record_key(on)?)),
        _ => return Err(ApiError::Internal(format!("{on}: it is in no folder"))),
    };
    let cannot = |key: Key| unreadable(on, format!("{} cannot be read", key.as_str()));
    let (keyspace, at) = folder_tree_path(org);
    let tree = store_key(keyspace, &at)?;
    let key = state_key(on)?;
    let keys = [key.clone(), tree.clone()].into_iter();
    let set = ReadSet::new(keys.chain(record.clone()).collect(), Vec::new())?;
    let mut read = seam.read_set(set, loads.by()).await?.keys.into_iter();
    let (value, in_tree) = (read.next().flatten(), read.next().flatten());
    let revision = value.as_ref().map(|v| v.revision);
    let state = value.map(|v| read_state(on, &v)).transpose();
    let state = state.map_err(|_| cannot(key.clone()))?;
    let node = NodeRead {
        of: on.clone(),
        stamp: Stamp { key, revision },
        state,
    };
    if state.is_none() {
        return Ok(Placed { node, above: None });
    }
    let in_folder = match record {
        None => None,
        Some(record) => folder_of(read.next().flatten(), state).ok_or_else(|| cannot(record))?,
    };
    let above = Above::of(&node, in_folder.as_ref(), tree, in_tree).map_err(cannot)?;
    Ok(Placed { node, above })
}

/// The folders above `node`, a project or a folder, for who is answered what is on them and whose decision
/// reads none: the administrator's key and the emergency account. Nothing is decided on it.
pub(crate) async fn above(
    loads: &Loads,
    seam: &Seam,
    node: &NodeRead,
) -> Result<Vec<NodeRead>, ApiError> {
    let on = &node.of;
    let placed = placed(loads, seam, on).await?;
    let uid = |n: &NodeRead| n.state.map(|s| s.uid);
    if uid(&placed.node) != uid(node) {
        let key = placed.node.stamp.key;
        return Err(unreadable(on, format!("{} is of another", key.as_str())));
    }
    let Some(above) = placed.above else {
        return Ok(Vec::new());
    };
    let by = loads.by();
    let states = above.folders.iter().map(|f| f.state.clone()).collect();
    let read = seam.read_set(ReadSet::new(states, Vec::new())?, by).await?;
    let nodes = above.nodes(read.keys.into_iter(), Vec::new());
    let cannot = |key: Key| unreadable(on, format!("{} cannot be read", key.as_str()));
    Ok(nodes.map_err(cannot)?.0)
}

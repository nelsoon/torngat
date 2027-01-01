//! `Node.Remove` (owner's decisions Q323 a and Q332 a).

use torngat_api::Name;
use torngat_api::node::{Node, NodePhase, Role};
use torngat_store::{Condition, Key, Operation, Store, StoreError, Transaction};

use super::OpError;

/// How many times it reads and tries its write when what it read changed meanwhile (the node's
/// agent keeps reporting to a decommissioned node's record).
const TRIES: usize = 5;

/// The keys `Node.Remove` deletes: node `n`'s record, identity, boot record and removal record of
/// `compute`.
struct Keys {
    node: Key,
    identity: Key,
    boot: Key,
    removal: Key,
}

impl Keys {
    fn of(n: &Name) -> Result<Self, OpError> {
        let (boot_space, boot_path) = torngat_pki::boot_record_path(n);
        Ok(Self {
            node: Key::new("platform", ["nodes", n.as_str()])?,
            identity: Key::new("platform", ["nodeidentities", n.as_str()])?,
            boot: Key::new(boot_space, boot_path)?,
            removal: torngat_members::removal::removal_key(n, Role::Compute)?,
        })
    }
}

/// `Node.Remove`: the last step of a node's removal. The node's identity (it is revoked), its boot
/// record, its record and its removal record of `compute` are deleted in one write ([`deletion`]).
/// Checked again on its own reads, as the API checks before it asks (Q323 a): refused for `own`
/// (the node of this controller), for a record that is not decommissioned, and while anything is on
/// the node ([`crate::on_node`]). A node that has neither a record nor an identity is removed
/// already: nothing is written.
///
/// It takes no proof of its caller's decision, for good (#556): it ends what a proved commit of the
/// API began, the mark of the node as decommissioned, or, where only its identity is left, the delete
/// of the absent record. Stopped by a right lost in between it would leave the node half removed.
///
/// Not covered (S2-N7, Q330 a): its caller, the operators' program (#571), writes the node's record
/// itself and its pools', so it can make a node look empty and decommissioned, then ask.
pub async fn remove_node(store: &Store, own: Option<&Name>, n: &Name) -> Result<(), OpError> {
    remove_between(store, own, n, async || {}).await
}

/// [`remove_node`], with `between` awaited after its reads and before its write (where a test
/// changes the node's record).
pub(crate) async fn remove_between(
    store: &Store,
    own: Option<&Name>,
    n: &Name,
    mut between: impl AsyncFnMut(),
) -> Result<(), OpError> {
    if own == Some(n) {
        return Err(OpError::Refused(format!(
            "{n} runs the controller: it cannot be removed"
        )));
    }
    let keys = Keys::of(n)?;
    for _ in 0..TRIES {
        let node = match store.get(&keys.node).await? {
            Some(c) => {
                let found: Node = serde_json::from_slice(&c.value)?;
                if found.status.phase != NodePhase::Decommissioned {
                    return Err(OpError::Conflict(
                        "the node changed; re-read it and retry".into(),
                    ));
                }
                Some(c.revision)
            }
            None => None,
        };
        let enrolled = store.get(&keys.identity).await?.is_some();
        if node.is_none() && !enrolled {
            return Ok(());
        }
        let left = crate::on_node(store, n).await?;
        if !left.is_empty() {
            return Err(OpError::Holds(left));
        }
        let removal = crate::compute_removal(store, n)
            .await?
            .map_err(|left| OpError::Holds(vec![left]))?;
        between().await;
        match store
            .transact(deletion(&keys, node, enrolled, removal))
            .await
        {
            Ok(_) => {
                tracing::info!(node = %n, enrolled, "node removed by the controller program");
                return Ok(());
            }
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(OpError::Conflict(
        "the node kept changing; re-read it and retry".into(),
    ))
}

/// The one write of [`remove_node`] (#240 RR-6, owner's decision Q246 c): the node's identity, its
/// boot record, its record and its removal record of `compute` deleted together, on the conditions
/// that the node record is still at `node` (decommissioned; `None`: absent), the identity as read
/// (`enrolled`: it exists, else absent) and the removal record as read (at `removal`, an ended one;
/// `None`: absent), so that one opened since (the leader's repair) is never deleted. A delete of an
/// absent key writes nothing. Sent again after a first that committed, its node condition fails and
/// it writes nothing.
fn deletion(keys: &Keys, node: Option<u64>, enrolled: bool, removal: Option<u64>) -> Transaction {
    let at = |revision: Option<u64>, key: &Key| match revision {
        Some(revision) => Condition::Revision {
            key: key.clone(),
            revision,
        },
        None => Condition::Absent { key: key.clone() },
    };
    let identity = match enrolled {
        true => Condition::Exists {
            key: keys.identity.clone(),
        },
        false => Condition::Absent {
            key: keys.identity.clone(),
        },
    };
    Transaction::new(
        vec![at(node, &keys.node), identity, at(removal, &keys.removal)],
        [&keys.identity, &keys.boot, &keys.node, &keys.removal]
            .into_iter()
            .map(|key| Operation::Delete { key: key.clone() })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use torngat_members::removal::{self, Removal};
    use torngat_store::Precondition;

    /// A removal of `compute` opened between the deletion's read and its write (the leader's
    /// repair) fails the deletion's condition on the record: nothing is deleted, neither the node
    /// nor the open record. (In the API's `handlers.rs` before S2-2, whose deletion this was.)
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_opened_since_the_read_is_never_deleted_with_its_node() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::tests::open(dir.path()).await;
        let n1 = Name::new("n1").unwrap();
        let keys = Keys::of(&n1).unwrap();
        let value = serde_json::to_vec(&serde_json::json!({
            "metadata": {"name": "n1", "scope": {"kind": "platform"}},
            "spec": {"roles": []}, "status": {}}))
        .unwrap();
        let rev = store
            .put(keys.node.clone(), value.clone(), Precondition::Absent)
            .await
            .unwrap();
        let txn = deletion(&keys, Some(rev), false, None);
        let now = time::OffsetDateTime::now_utc();
        removal::change(&store, &n1, Role::Compute, |_| Some(Removal::open(1, now)))
            .await
            .unwrap();
        let r = store.transact(txn).await;
        assert!(
            matches!(r, Err(StoreError::ConditionFailed { ref failed }) if failed.len() == 1),
            "{r:?}"
        );
        let stored = store.get(&keys.node).await.unwrap().unwrap();
        assert_eq!((stored.revision, stored.value), (rev, value));
        assert!(store.get(&keys.removal).await.unwrap().is_some());
        store.shutdown().await.unwrap();
    }
}

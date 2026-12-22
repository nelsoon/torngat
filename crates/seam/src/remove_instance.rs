//! The write that removes an instance's record. Both sides make it, so it is here: the API for an
//! instance on no node, and the scheduling program's delete pass for one its node reported
//! stopped. What becomes of its boot disk is decided in it, from the instance's own
//! `boot_disk.keep` (#602).

use torngat_api::compute::Instance;
use torngat_api::storage::{Volume, VolumeOwner};
use torngat_api::{Name, Scope};
use torngat_store::{Condition, Key, Kv, Operation, StoreError, Transaction};

use crate::allocations::as_read;

/// Removes `inst`, read at `revision`, and in the same transaction settles its boot volume as
/// `boot_disk.keep` says in that record: kept, the volume loses its owner and nothing deletes it
/// with the instance any more; not kept, it is marked to go with its owner, and the disks pass
/// deletes it. The volume is written only if it is this instance's, and on the condition that it
/// is as read here (or still absent). The mark it had before (`delete_with_it`) follows `keep`
/// only once a disks pass has run, so it decides nothing here.
///
/// `with` gives what the caller writes in the same transaction (its operation done, its create
/// cancelled) and on which conditions. It runs after the volume's read, so not at all when that
/// volume does not decode; nothing is written if it fails.
///
/// Fails as a conditional delete of the instance: `PreconditionFailed` when the instance (`None`:
/// it is gone), the volume or what a condition of `with` names changed meanwhile; nothing was
/// written, read again. A volume that does not decode is an error, and the instance stays: whose
/// it is cannot be told.
pub async fn remove_instance<E: From<StoreError>>(
    kv: &impl Kv,
    inst: &Instance,
    revision: u64,
    with: impl Future<Output = Result<(Vec<Condition>, Vec<Operation>), E>>,
) -> Result<u64, E> {
    let (scope, name) = (&inst.metadata.scope, &inst.metadata.name);
    let ikey = key("compute", scope, "instances", name)?;
    let mut conditions = vec![Condition::Revision {
        key: ikey.clone(),
        revision,
    }];
    let mut operations = vec![Operation::Delete { key: ikey }];
    // An instance's name too long for its boot volume's: none could be made.
    if let (Some(boot), Ok(Some(volume))) = (&inst.spec.boot_disk, inst.spec.boot_volume(name)) {
        let vkey = key("storage", scope, "volumes", &volume)?;
        let read = kv.get(&vkey).await?;
        conditions.push(as_read(&vkey, read.as_ref()));
        if let Some(read) = read {
            let mut v: Volume = serde_json::from_slice(&read.value).map_err(json)?;
            let owner = (!boot.keep).then_some(VolumeOwner::Instance {
                instance: inst.metadata.uid,
                delete_with_it: true,
            });
            let its_own = v.status.owner.and_then(|o| o.instance()) == Some(inst.metadata.uid);
            if its_own && v.status.owner != owner {
                v.status.owner = owner;
                v.metadata.etag = None;
                let value = serde_json::to_vec(&v).map_err(json)?;
                operations.push(Operation::Put { key: vkey, value });
            }
        }
    }
    let (and_if, and_write) = with.await?;
    conditions.extend(and_if);
    operations.extend(and_write);
    let written = kv.transact(Transaction::new(conditions, operations)).await;
    written.map_err(|e| match e {
        // The instance's condition is the first; where it held, something else changed.
        StoreError::ConditionFailed { failed } => E::from(StoreError::PreconditionFailed {
            current: failed
                .iter()
                .find(|f| f.position == 0)
                .map_or(Some(revision), |f| f.current),
        }),
        e => e.into(),
    })
}

fn key(keyspace: &str, scope: &Scope, kind: &str, name: &Name) -> Result<Key, StoreError> {
    let mut segs = scope.segments();
    segs.extend([kind, name.as_str()]);
    Key::new(keyspace, segs).map_err(|e| StoreError::Refused(e.to_string()))
}

fn json(e: serde_json::Error) -> StoreError {
    StoreError::Io(e.into())
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

    use serde_json::{Value, json};
    use tempfile::TempDir;
    use torngat_store::{Precondition, Store};
    use uuid::Uuid;

    use super::*;
    use crate::tests::{key, open};

    const INSTANCE: &str = "compute/orgs/acme/projects/web/instances/vm";
    const VOLUME: &str = "storage/orgs/acme/projects/web/volumes/vm-boot";

    async fn put(store: &Store, at: &str, v: &Value) -> u64 {
        let at = key(at);
        let v = serde_json::to_vec(v).unwrap();
        store.put(at, v, Precondition::None).await.unwrap()
    }

    async fn read(store: &Store, at: &str) -> Option<Value> {
        let v = store.get(&key(at)).await.unwrap()?;
        Some(serde_json::from_slice(&v.value).unwrap())
    }

    fn object(name: &str, uid: Uuid, spec: Value, status: Value) -> Value {
        let scope = json!({"kind": "project", "org": "acme", "project": "web"});
        json!({"metadata": {"name": name, "scope": scope, "uid": uid, "generation": 1},
               "spec": spec, "status": status})
    }

    /// What another writes between the reads and the write makes the removal fail whole, and says
    /// which it was: `keep` set (`current` is the instance's new revision), the instance gone
    /// (`None`), the boot volume reported on, or made only then (the instance as it was). The next
    /// attempt, on what is there then, keeps the disk and loses nothing of that write.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_removal_that_races_another_write_writes_nothing() {
        let dir = TempDir::new().unwrap();
        let store = open(dir.path()).await;
        let (uid, boot) = (Uuid::now_v7(), Uuid::now_v7());
        let instance = |keep: bool| {
            let disk = json!({"volume_type": "fast", "size_gib": 1, "keep": keep});
            let spec = json!({"vcpus": 1, "memory_mib": 64, "boot_disk": disk});
            object("vm", uid, spec, json!({}))
        };
        let volume = |bytes: u64| {
            let owner = json!({"instance": uid, "delete_with_it": true});
            let spec = json!({"volume_type": "fast", "size_gib": 1});
            object(
                "vm-boot",
                boot,
                spec,
                json!({"owner": owner, "size_bytes": bytes}),
            )
        };
        let inst = |keep: bool| serde_json::from_value::<Instance>(instance(keep)).unwrap();
        let failed = |r: Result<u64, StoreError>| match r {
            Err(StoreError::PreconditionFailed { current }) => current,
            r => panic!("{r:?}"),
        };

        // `keep` set meanwhile.
        put(&store, VOLUME, &volume(0)).await;
        let rev = put(&store, INSTANCE, &instance(false)).await;
        let mut kept = 0;
        let patch = async {
            kept = put(&store, INSTANCE, &instance(true)).await;
            Ok(Default::default())
        };
        let r = remove_instance(&store, &inst(false), rev, patch).await;
        assert_eq!(failed(r), Some(kept));
        assert!(read(&store, INSTANCE).await.is_some());
        assert_eq!(read(&store, VOLUME).await, Some(volume(0)));

        // The volume reported on meanwhile, then made only meanwhile.
        for made in [false, true] {
            if made {
                let at = key(VOLUME);
                store.delete(at, Precondition::None).await.unwrap();
            }
            let report = async {
                put(&store, VOLUME, &volume(7)).await;
                Ok(Default::default())
            };
            let r = remove_instance(&store, &inst(true), kept, report).await;
            assert_eq!(failed(r), Some(kept), "made: {made}");
            assert!(read(&store, INSTANCE).await.is_some());
            assert_eq!(read(&store, VOLUME).await, Some(volume(7)));
        }

        // What the caller writes with it is on a condition that fails: nothing is written either.
        let other = async {
            let at = key("ops/other");
            let exists = Condition::Exists { key: at.clone() };
            let value = b"{}".to_vec();
            Ok((vec![exists], vec![Operation::Put { key: at, value }]))
        };
        let r = remove_instance(&store, &inst(true), kept, other).await;
        assert_eq!(failed(r), Some(kept));
        assert!(read(&store, INSTANCE).await.is_some());
        assert!(read(&store, "ops/other").await.is_none());

        // What the caller writes with it cannot be told: nothing is written.
        let fails = async { Err(StoreError::Closed) };
        let r = remove_instance(&store, &inst(true), kept, fails).await;
        assert!(matches!(r, Err(StoreError::Closed)), "{r:?}");
        assert!(read(&store, INSTANCE).await.is_some());

        let nothing = async { Ok::<_, StoreError>(Default::default()) };
        remove_instance(&store, &inst(true), kept, nothing)
            .await
            .unwrap();
        assert!(read(&store, INSTANCE).await.is_none());
        let left = read(&store, VOLUME).await.unwrap();
        assert_eq!(left["status"].get("owner"), None, "{left}");
        assert_eq!(left["status"]["size_bytes"], 7);

        // Gone meanwhile.
        let rev = put(&store, INSTANCE, &instance(true)).await;
        let gone = async {
            let at = key(INSTANCE);
            store.delete(at, Precondition::None).await.unwrap();
            Ok(Default::default())
        };
        let r = remove_instance(&store, &inst(true), rev, gone).await;
        assert_eq!(failed(r), None);
        store.shutdown().await.unwrap();
    }
}

//! What another writes between a volume's delete's reads and its write.
#![allow(clippy::unwrap_used, clippy::panic)]

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::operation::OperationVerb;

use super::*;
use crate::auth::proof::let_in;
use crate::handlers::{now, op_key, resource_path};
use crate::revision::etag;
use crate::routes::Side;

/// A volume that got its pool meanwhile is marked and not removed: its blocks would be left with nobody
/// to free them. One that the platform marked meanwhile gets the operation, and one that another
/// delete marked answers that one's. One that was made again under its name stays, and with an etag so
/// does one that changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_s_delete_that_races_another_write_looks_again() {
    let dir = TempDir::new().unwrap();
    let store = crate::testing::open_store(dir.path()).await;
    let st = crate::testing::state_of(Side::Tenant, &store, dir.path());
    let scope = project_scope("acme", "web").unwrap();
    let data = Name::new("data").unwrap();
    let key = VOLUMES.key(&scope, &data).unwrap();
    let uid = Uuid::now_v7();
    let volume = |uid: Uuid, marked: bool, status: Value| {
        let mut meta = json!({"name": "data", "scope": scope, "uid": uid, "generation": 1});
        if marked {
            meta["delete_time"] = json!("2026-01-01T00:00:00Z");
        }
        let spec = json!({"volume_type": "fast", "size_gib": 1});
        serde_json::to_vec(&json!({"metadata": meta, "spec": spec, "status": status})).unwrap()
    };
    let pool = json!({"name": "p1", "uid": Uuid::now_v7()});
    let put = async |v| store.put(key.clone(), v, Precondition::None).await.unwrap();

    let other = Uuid::now_v7();
    let recorded = Operation::of_unknown_project(
        &scope,
        other,
        OperationVerb::Delete,
        resource_path(&scope, "volumes", &data),
        now(),
    );
    let value = serde_json::to_vec(&recorded).unwrap();
    let at = op_key(&scope, other).unwrap();
    store.put(at, value, Precondition::None).await.unwrap();

    let placed = volume(uid, false, json!({"phase": "placing", "pool": pool}));
    let deleting = json!({"phase": "deleting", "pool": pool});
    let marked = volume(uid, true, deleting.clone());
    let mut linked = deleting;
    linked["pending_operation"] = json!(other);
    let linked = volume(uid, true, linked);
    let again = volume(Uuid::now_v7(), false, json!({}));
    for (case, meanwhile, with_etag, answers) in [
        ("placed", &placed, false, Some(None)),
        ("placed, with an etag", &placed, true, None),
        ("marked", &marked, true, Some(None)),
        ("marked by another delete", &linked, true, Some(Some(other))),
        ("made again", &again, false, None),
    ] {
        let rev = put(volume(uid, false, json!({}))).await;
        let sent = with_etag.then(|| etag(st.cluster, rev));
        let by = let_in(&st, &scope).await.unwrap();
        let mut tries = 0;
        let between = async || {
            tries += 1;
            if tries == 1 {
                put(meanwhile.clone()).await;
            }
        };
        let on = (&scope, &data);
        let answer = VOLUMES.delete_followed::<VolumeStatus>(&st, &by, on, sent, between);
        let answer = answer.await;
        let left = store.get(&key).await.unwrap().unwrap();
        let Some(op) = answers else {
            assert!(answer.is_err(), "{case}: {answer:?}");
            assert_eq!(&left.value, meanwhile, "{case}");
            continue;
        };
        let answer = answer.unwrap();
        assert!(!answer.done, "{case}");
        let left: Volume = serde_json::from_slice(&left.value).unwrap();
        assert_eq!(left.status.phase, VolumePhase::Deleting, "{case}");
        assert!(left.metadata.delete_time.is_some() && left.status.pool.is_some());
        assert_eq!(left.status.pending_operation, Some(answer.id), "{case}");
        assert_eq!(answer.id == other, op.is_some(), "{case}");
    }
    store.shutdown().await.unwrap();
}

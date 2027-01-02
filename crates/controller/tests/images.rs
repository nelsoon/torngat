//! Images on the controller: a node is chosen, the node's reports make the volumes, and deleting the
//! image deletes them. The node is played by hand.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod common;

use std::time::{Duration, Instant};

use common::{Env, env, n, node_cfg};
use serde::Serialize;
use serde_json::json;
use tonic::Code;
use tonic::transport::Channel;
use torngat_api::Scope;
use torngat_api::image::{Image, ImageFormat, ImagePhase};
use torngat_api::operation::{Operation, OperationVerb};
use torngat_api::storage::{StoragePool, Volume, VolumeOwner, VolumePhase, VolumeUse};
use torngat_controller::keys;
use torngat_proto::v1::control_client::ControlClient;
use torngat_proto::v1::{ImageReport, PoolReport, VolumeKeyRequest, VolumeReport};
use torngat_store::{Key, Precondition, Store};
use uuid::Uuid;

type Client = ControlClient<Channel>;
const GIB: u64 = 1 << 30;

async fn put(store: &Store, key: Key, v: &impl Serialize) {
    store
        .put(key, serde_json::to_vec(v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

async fn read<T: serde::de::DeserializeOwned>(e: &Env, key: Key) -> Option<T> {
    let v = e.store.get(&key).await.unwrap()?;
    Some(serde_json::from_slice(&v.value).unwrap())
}

fn object(
    name: &str,
    scope: &Scope,
    spec: serde_json::Value,
    status: serde_json::Value,
) -> serde_json::Value {
    json!({
        "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
        "spec": spec,
        "status": status,
    })
}

/// Until `f` holds; the controller's passes run every 100 ms.
async fn until<F: Future<Output = bool>>(what: &str, mut f: impl FnMut() -> F) {
    let end = Instant::now() + Duration::from_secs(25);
    while !f().await {
        assert!(Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// An enrolled, active node, and its connection.
async fn node(e: &Env, name: &str) -> Client {
    let mut c = torngat_agent::connect(&node_cfg(e, name, "active").await)
        .await
        .unwrap();
    // Images go only to live nodes.
    c.heartbeat(torngat_proto::v1::HeartbeatRequest::default())
        .await
        .unwrap();
    c
}

/// A pool of `node` that the node reported as ready, in the volume type `fast`.
async fn ready_pool(e: &Env, c: &mut Client, name: &str, node: &str, capacity: u64) {
    let o = object(
        name,
        &Scope::Platform,
        json!({"node": node, "driver": "lvm", "source": "data"}),
        json!({"node_uid": common::node_uid(node)}),
    );
    put(&e.store, keys::storage_pool(&n(name)).unwrap(), &o).await;
    let key = || keys::storage_pool(&n(name)).unwrap();
    until("claimed", || async {
        read::<StoragePool>(e, key()).await.unwrap().status.claimed
    })
    .await;
    let uid: Uuid = serde_json::from_value(o["metadata"]["uid"].clone()).unwrap();
    c.report_pool(PoolReport {
        name: name.into(),
        uid: uid.to_string(),
        ready: true,
        capacity_bytes: capacity,
        allocation_unit_bytes: 4 << 20,
        ..Default::default()
    })
    .await
    .unwrap();
    let t = object(
        "fast",
        &Scope::Platform,
        json!({"pools": [name]}),
        json!(null),
    );
    put(&e.store, keys::volume_type(&n("fast")).unwrap(), &t).await;
}

fn org_project(scope: &Scope) -> (String, String) {
    match scope {
        Scope::Project { org, project } => (org.to_string(), project.to_string()),
        _ => (String::new(), String::new()),
    }
}

async fn image(e: &Env, scope: &Scope, name: &str) -> Image {
    let o = object(
        name,
        scope,
        json!({
            "source": {"url": "https://cloud.example/debian.qcow2",
                       "checksum": {"sha256": "0".repeat(64)}},
            "volume_type": "fast",
        }),
        json!({}),
    );
    put(&e.store, keys::image(scope, &n(name)).unwrap(), &o).await;
    serde_json::from_value(o).unwrap()
}

async fn image_now(e: &Env, i: &Image) -> Option<Image> {
    read(e, keys::image(&i.metadata.scope, &i.metadata.name).unwrap()).await
}

async fn volume_now(e: &Env, scope: &Scope, name: &str) -> Option<Volume> {
    read(e, keys::volume(scope, &n(name)).unwrap()).await
}

fn report(i: &Image) -> ImageReport {
    let (org, project) = org_project(&i.metadata.scope);
    ImageReport {
        org,
        project,
        name: i.metadata.name.to_string(),
        uid: i.metadata.uid.to_string(),
        ..Default::default()
    }
}

async fn send(c: &mut Client, r: ImageReport) -> Result<(), Code> {
    c.report_image(r).await.map(|_| ()).map_err(|s| s.code())
}

fn volume_report(v: &Volume) -> VolumeReport {
    let (org, project) = org_project(&v.metadata.scope);
    VolumeReport {
        org,
        project,
        name: v.metadata.name.to_string(),
        uid: v.metadata.uid.to_string(),
        ..Default::default()
    }
}

async fn key(c: &mut Client, v: &Volume) -> Result<Vec<u8>, Code> {
    let (org, project) = org_project(&v.metadata.scope);
    c.get_volume_key(VolumeKeyRequest {
        org,
        project,
        name: v.metadata.name.to_string(),
        uid: v.metadata.uid.to_string(),
        epoch: v.status.epoch,
    })
    .await
    .map(|r| r.into_inner().key)
    .map_err(|s| s.code())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_platform_image_is_imported_and_deleted() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1").await;
    let mut n2 = node(&e, "n2").await;
    ready_pool(&e, &mut n1, "data", "n1", 10 * GIB).await;
    let p = Scope::Platform;
    let img = image(&e, &p, "debian").await;
    let owner = Some(VolumeOwner::Image {
        image: img.metadata.uid,
    });

    until("given a node", || async {
        let i = image_now(&e, &img).await.unwrap();
        i.status.phase == ImagePhase::Importing && i.status.node == Some(n("n1"))
    })
    .await;
    // Its node is told to import it.
    let mut stream = common::sync(&mut n1).await.unwrap();
    let set = stream.message().await.unwrap().unwrap();
    assert!(!set.storage_unavailable);
    let told: Vec<Image> = set
        .images_json
        .iter()
        .map(|j| serde_json::from_slice(j).unwrap())
        .collect();
    assert_eq!(told.len(), 1);
    assert_eq!(told[0].metadata.uid, img.metadata.uid);

    // Only that node reports, about that image.
    let mut r = report(&img);
    r.download_bytes = 300 << 20;
    assert_eq!(send(&mut n2, r.clone()).await, Err(Code::PermissionDenied));
    let mut other = r.clone();
    other.uid = Uuid::now_v7().to_string();
    assert_eq!(send(&mut n1, other).await, Err(Code::PermissionDenied));
    let mut huge = r.clone();
    huge.download_bytes = u64::MAX;
    assert_eq!(send(&mut n1, huge).await, Err(Code::InvalidArgument));
    // The format comes after the download size.
    let mut early = report(&img);
    early.format = "qcow2".into();
    early.size_bytes = GIB;
    assert_eq!(send(&mut n1, early).await, Err(Code::FailedPrecondition));
    send(&mut n1, r.clone()).await.unwrap();
    // Written once.
    let mut changed = r.clone();
    changed.download_bytes = 400 << 20;
    assert_eq!(send(&mut n1, changed).await, Err(Code::FailedPrecondition));
    send(&mut n1, r.clone()).await.unwrap();

    // The staging volume, placed on that node; its key goes to that node only.
    until("staging placed", || async {
        volume_now(&e, &p, "debian-staging")
            .await
            .is_some_and(|v| v.status.phase == VolumePhase::Placed && !v.status.grants.is_empty())
    })
    .await;
    let staging = volume_now(&e, &p, "debian-staging").await.unwrap();
    assert_eq!(staging.status.owner, owner);
    assert_eq!(staging.spec.size_gib, 1);
    assert_eq!(key(&mut n1, &staging).await.unwrap().len(), 32);
    assert_eq!(key(&mut n2, &staging).await, Err(Code::PermissionDenied));

    // Format and size: the image's volume, of the size rounded up.
    let mut info = report(&img);
    info.format = "vmdk".into();
    info.size_bytes = 2 * GIB + 1;
    assert_eq!(
        send(&mut n1, info.clone()).await,
        Err(Code::InvalidArgument)
    );
    info.format = "qcow2".into();
    let mut alone = info.clone();
    alone.size_bytes = 0;
    assert_eq!(send(&mut n1, alone).await, Err(Code::InvalidArgument));
    send(&mut n1, info.clone()).await.unwrap();
    // Written once, as the download size.
    for (format, size_bytes) in [("raw", info.size_bytes), ("qcow2", GIB)] {
        let changed = ImageReport {
            format: format.into(),
            size_bytes,
            ..info.clone()
        };
        assert_eq!(send(&mut n1, changed).await, Err(Code::FailedPrecondition));
    }
    until("image volume placed", || async {
        volume_now(&e, &p, "debian-image")
            .await
            .is_some_and(|v| v.status.phase == VolumePhase::Placed)
    })
    .await;
    let target = volume_now(&e, &p, "debian-image").await.unwrap();
    assert_eq!((target.status.owner, target.spec.size_gib), (owner, 3));
    let i = image_now(&e, &img).await.unwrap();
    assert_eq!(
        (i.status.format, i.status.size_bytes),
        (Some(ImageFormat::Qcow2), 2 * GIB + 1)
    );

    // Done only once the volume holds it.
    let mut done = report(&img);
    done.done = true;
    assert_eq!(
        send(&mut n1, done.clone()).await,
        Err(Code::FailedPrecondition)
    );
    let mut created = volume_report(&target);
    created.created = true;
    created.formatted = true;
    created.size_bytes = 3 * GIB;
    n1.report_volume(created).await.unwrap();
    send(&mut n1, done.clone()).await.unwrap();
    let i = image_now(&e, &img).await.unwrap();
    assert_eq!(i.status.phase, ImagePhase::Ready);
    // No more reports, no more keys; the staging volume goes.
    assert_eq!(send(&mut n1, r).await, Err(Code::FailedPrecondition));
    until("staging deleted", || async {
        volume_now(&e, &p, "debian-staging")
            .await
            .is_some_and(|v| v.status.phase == VolumePhase::Deleting)
    })
    .await;
    assert_eq!(key(&mut n1, &target).await, Err(Code::FailedPrecondition));
    let mut gone = volume_report(&staging);
    gone.deleted = true;
    n1.report_volume(gone).await.unwrap();
    assert!(volume_now(&e, &p, "debian-staging").await.is_none());

    // Deleting the image deletes its volume first.
    let mut deleting = image_now(&e, &img).await.unwrap();
    deleting.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    deleting.status.phase = ImagePhase::Deleting;
    put(&e.store, keys::image(&p, &n("debian")).unwrap(), &deleting).await;
    until("image volume deleted", || async {
        volume_now(&e, &p, "debian-image")
            .await
            .is_some_and(|v| v.status.phase == VolumePhase::Deleting)
    })
    .await;
    assert!(image_now(&e, &img).await.is_some());
    let mut gone = volume_report(&target);
    gone.deleted = true;
    n1.report_volume(gone).await.unwrap();
    until("image gone", || async {
        image_now(&e, &img).await.is_none()
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn image_volumes_are_never_disks() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1").await;
    ready_pool(&e, &mut n1, "data", "n1", 10 * GIB).await;
    let s = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let img = image(&e, &s, "debian").await;
    until("given a node", || async {
        image_now(&e, &img).await.unwrap().status.phase == ImagePhase::Importing
    })
    .await;
    let mut r = report(&img);
    r.download_bytes = GIB;
    send(&mut n1, r).await.unwrap();
    until("staging made", || async {
        volume_now(&e, &s, "debian-staging").await.is_some()
    })
    .await;

    // An instance that lists it is told why it cannot have it.
    let o = object(
        "vm",
        &s,
        json!({"vcpus": 1, "memory_mib": 64, "disks": [{"volume": "debian-staging"}]}),
        json!({}),
    );
    put(&e.store, keys::instance(&s, &n("vm")).unwrap(), &o).await;
    until("refused", || async {
        let i: torngat_api::compute::Instance = read(&e, keys::instance(&s, &n("vm")).unwrap())
            .await
            .unwrap();
        i.status.message.as_deref() == Some("volume debian-staging belongs to an image")
    })
    .await;
    let v = volume_now(&e, &s, "debian-staging").await.unwrap();
    assert_eq!(v.status.attached_to, None);

    // A failure deletes what the import made.
    let mut both = report(&img);
    both.done = true;
    both.failed = true;
    both.message = "x".into();
    assert_eq!(send(&mut n1, both).await, Err(Code::InvalidArgument));
    let mut failed = report(&img);
    failed.failed = true;
    assert_eq!(
        send(&mut n1, failed.clone()).await,
        Err(Code::InvalidArgument)
    );
    failed.message = "the checksum does not match".into();
    send(&mut n1, failed).await.unwrap();
    let i = image_now(&e, &img).await.unwrap();
    assert_eq!(i.status.phase, ImagePhase::Failed);
    assert_eq!(
        i.status.message.as_deref(),
        Some("the checksum does not match")
    );
    until("staging deleted", || async {
        volume_now(&e, &s, "debian-staging")
            .await
            .is_none_or(|v| v.status.phase == VolumePhase::Deleting)
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn volumes_of_gone_images_are_deleted() {
    let e = env(Vec::new(), false).await;
    let p = Scope::Platform;
    let o = object(
        "old-image",
        &p,
        json!({"volume_type": "fast", "size_gib": 1}),
        json!({"owner": {"image": Uuid::now_v7()}}),
    );
    put(&e.store, keys::volume(&p, &n("old-image")).unwrap(), &o).await;
    until("deleted", || async {
        volume_now(&e, &p, "old-image").await.is_none()
    })
    .await;
    // Waiting images say why.
    let img = image(&e, &p, "debian").await;
    until("told", || async {
        image_now(&e, &img).await.unwrap().status.message.as_deref()
            == Some("waiting for a live node with room in its volume type")
    })
    .await;
}

/// The operation of an image's create ends in the write that clears its link, once the image is ready,
/// or failed, with an error then; that of its delete ends in the write that removes the image, and not
/// while a volume of it is there. Also where its record is lost; and one that does not decode holds back
/// neither the clean-up of its image nor another image.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_image_s_operations_end_with_what_they_wait_for() {
    let e = common::env_with(Vec::new(), false, false).await;
    let project = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let stored = async |at: &Key| -> Option<Operation> { read(&e, at.clone()).await };
    let pass = async || {
        let passed = torngat_controller::images_once(e.ctl.sched()).await;
        passed.unwrap();
    };
    for scope in [Scope::Platform, project] {
        for phase in [ImagePhase::Ready, ImagePhase::Failed] {
            for record in ["open", "lost", "damaged"] {
                let what = format!("{scope:?} {phase:?} {record}");
                // Another one, whose create ends whatever becomes of the first.
                let mut other = image(&e, &scope, "zz-other").await;
                let mut img = image(&e, &scope, "debian").await;
                let (id, other_id) = (Uuid::now_v7(), Uuid::now_v7());
                let of = |img: &Image, id, verb| {
                    let name = &img.metadata.name;
                    let start = time::OffsetDateTime::UNIX_EPOCH;
                    match &scope {
                        Scope::Platform => {
                            let target = format!("platform/images/{name}");
                            Operation::of_platform(id, verb, target, start)
                        }
                        _ => {
                            let target = format!("orgs/acme/projects/web/images/{name}");
                            let uid = Uuid::now_v7();
                            Operation::in_project(&scope, uid, id, verb, target, start)
                        }
                    }
                };
                let at = keys::operation(&scope, id).unwrap();
                let other_at = keys::operation(&scope, other_id).unwrap();
                let open = of(&img, id, OperationVerb::Create);
                match record {
                    "open" => put(&e.store, at.clone(), &open).await,
                    "damaged" => put(&e.store, at.clone(), &json!({"id": 7})).await,
                    _ => {}
                }
                let its = of(&other, other_id, OperationVerb::Create);
                put(&e.store, other_at.clone(), &its).await;
                let ikey = keys::image(&scope, &img.metadata.name).unwrap();
                for (i, id) in [(&mut img, id), (&mut other, other_id)] {
                    i.status.phase = phase;
                    i.status.pending_operation = Some(id);
                    if phase == ImagePhase::Failed {
                        i.status.message = Some("the checksum does not match".into());
                    }
                    put(
                        &e.store,
                        keys::image(&scope, &i.metadata.name).unwrap(),
                        &*i,
                    )
                    .await;
                }
                // The import's download, which goes once it is over.
                let staging = object(
                    "debian-staging",
                    &scope,
                    json!({"volume_type": "fast", "size_gib": 1}),
                    json!({"owner": {"image": img.metadata.uid}}),
                );
                let skey = keys::volume(&scope, &n("debian-staging")).unwrap();
                put(&e.store, skey.clone(), &staging).await;

                pass().await;
                let error = (phase == ImagePhase::Failed).then(|| {
                    (
                        "INTERNAL".to_owned(),
                        "the checksum does not match".to_owned(),
                    )
                });
                let ended = |op: Operation| {
                    assert!(op.done, "{what}: {op:?}");
                    assert_eq!(op.error.map(|e| (e.code, e.message)), error, "{what}");
                };
                ended(stored(&other_at).await.unwrap());
                let now = image_now(&e, &other).await.unwrap();
                assert_eq!(now.status.pending_operation, None, "{what}");
                let now = image_now(&e, &img).await.unwrap();
                assert_eq!(now.status.phase, phase, "{what}");
                if record == "damaged" {
                    assert_eq!(now.status.pending_operation, Some(id), "{what}");
                } else {
                    assert_eq!(now.status.pending_operation, None, "{what}");
                    ended(stored(&at).await.unwrap());
                }
                assert!(read::<Volume>(&e, skey).await.is_none(), "{what}");

                // Its delete.
                let volume = object(
                    "debian-image",
                    &scope,
                    json!({"volume_type": "fast", "size_gib": 1}),
                    json!({"phase": "ready", "owner": {"image": img.metadata.uid},
                           "pool": {"name": "data", "uid": Uuid::now_v7()}}),
                );
                let vkey = keys::volume(&scope, &n("debian-image")).unwrap();
                put(&e.store, vkey.clone(), &volume).await;
                let mut deleting = now;
                let id = Uuid::now_v7();
                deleting.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
                deleting.status.phase = ImagePhase::Deleting;
                deleting.status.pending_operation = Some(id);
                let at = keys::operation(&scope, id).unwrap();
                let open = of(&img, id, OperationVerb::Delete);
                match record {
                    "open" => put(&e.store, at.clone(), &open).await,
                    "damaged" => put(&e.store, at.clone(), &json!({"id": 7})).await,
                    _ => {}
                }
                put(&e.store, ikey.clone(), &deleting).await;
                let before = e.store.get(&at).await.unwrap();
                for _ in 0..2 {
                    pass().await;
                    let left: Volume = read(&e, vkey.clone()).await.unwrap();
                    assert_eq!(left.status.phase, VolumePhase::Deleting, "{what}");
                    assert!(image_now(&e, &img).await.is_some(), "{what}");
                    assert_eq!(e.store.get(&at).await.unwrap(), before, "{what}");
                }
                // As the removal of the volume leaves it, once its node freed the blocks.
                e.store.delete(vkey, Precondition::None).await.unwrap();
                let writes = e.store.op_counts().1;
                pass().await;
                assert_eq!(e.store.op_counts().1 - writes, 1, "{what}");
                assert!(image_now(&e, &img).await.is_none(), "{what}");
                let op = stored(&at).await.unwrap();
                assert!(op.done && op.error.is_none(), "{what}: {op:?}");
                assert_eq!(op.target, open.target, "{what}");
            }
        }
    }
    e.store.shutdown().await.unwrap();
}

/// Sets the placement fields of node `name`'s spec (#167), as an administrator's update does.
async fn set_placement(e: &Env, name: &str, placement: serde_json::Value) {
    let key = keys::node(&n(name)).unwrap();
    let mut v: serde_json::Value = read(e, key.clone()).await.unwrap();
    let spec = v["spec"].as_object_mut().unwrap();
    spec.remove("placement");
    spec.remove("role_placement");
    spec.extend(placement.as_object().unwrap().clone());
    put(&e.store, key, &v).await;
}

/// #167 PR 5: a node made `ineligible` gets no new image import (case 30: the image waits with its
/// message); opened again, it does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ineligible_node_gets_no_image_import() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1").await;
    ready_pool(&e, &mut n1, "data", "n1", 10 * GIB).await;
    set_placement(&e, "n1", json!({"placement": "ineligible"})).await;
    let p = Scope::Platform;
    let img = image(&e, &p, "debian").await;
    until("told", || async {
        image_now(&e, &img).await.unwrap().status.message.as_deref()
            == Some("waiting for a live node with room in its volume type")
    })
    .await;
    let i = image_now(&e, &img).await.unwrap();
    assert_eq!((i.status.phase, i.status.node), (ImagePhase::Pending, None));
    set_placement(&e, "n1", json!({})).await;
    until("given a node", || async {
        let i = image_now(&e, &img).await.unwrap();
        i.status.phase == ImagePhase::Importing && i.status.node == Some(n("n1"))
    })
    .await;
}

/// #167 PR 5: a pool whose node has no record, or a record that cannot be read (here a placement
/// word this release does not know, as a later release could write), gets no image import: the
/// image waits. The record put back, the node live again, the import goes there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_whose_node_has_no_record_gets_no_import() {
    closed_by_its_record(None).await;
}

/// See [`a_pool_whose_node_has_no_record_gets_no_import`].
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pool_whose_node_record_cannot_be_read_gets_no_import() {
    closed_by_its_record(Some(json!({"placement": "draining"}))).await;
}

/// The record of `n1` taken away (`None`), or given `placement` fields no reader can decode.
async fn closed_by_its_record(placement: Option<serde_json::Value>) {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1").await;
    ready_pool(&e, &mut n1, "data", "n1", 10 * GIB).await;
    let key = keys::node(&n("n1")).unwrap();
    let kept = e.store.get(&key).await.unwrap().unwrap().value;
    match placement {
        None => {
            e.store
                .delete(key.clone(), Precondition::None)
                .await
                .unwrap();
        }
        Some(p) => set_placement(&e, "n1", p).await,
    }
    let p = Scope::Platform;
    let img = image(&e, &p, "debian").await;
    until("told", || async {
        image_now(&e, &img).await.unwrap().status.message.as_deref()
            == Some("waiting for a live node with room in its volume type")
    })
    .await;
    let i = image_now(&e, &img).await.unwrap();
    assert_eq!((i.status.phase, i.status.node), (ImagePhase::Pending, None));
    e.store.put(key, kept, Precondition::None).await.unwrap();
    n1.heartbeat(torngat_proto::v1::HeartbeatRequest::default())
        .await
        .unwrap();
    until("given a node", || async {
        let i = image_now(&e, &img).await.unwrap();
        i.status.phase == ImagePhase::Importing && i.status.node == Some(n("n1"))
    })
    .await;
}

/// #167 PR 5 (case 25): `compute` made `ineligible` does not close image imports: only the node's
/// own placement does. (That it closes new instances: the scheduler's
/// `an_ineligible_compute_role_gets_no_new_instance`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_ineligible_compute_role_still_gets_imports() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1").await;
    ready_pool(&e, &mut n1, "data", "n1", 10 * GIB).await;
    let closed = json!({"role_placement": {"compute": "ineligible"}});
    set_placement(&e, "n1", closed).await;
    let p = Scope::Platform;
    let img = image(&e, &p, "debian").await;
    until("given a node", || async {
        let i = image_now(&e, &img).await.unwrap();
        i.status.phase == ImagePhase::Importing && i.status.node == Some(n("n1"))
    })
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn imports_are_bounded() {
    let e = env(Vec::new(), false).await;
    let mut n1 = node(&e, "n1").await;
    ready_pool(&e, &mut n1, "data", "n1", 10 * GIB).await;
    let settings = torngat_api::settings::ImageSettings {
        max_image_gib: 1,
        platform_private_sources: true,
    };
    put(&e.store, keys::image_settings().unwrap(), &settings).await;
    let p = Scope::Platform;
    let img = image(&e, &p, "debian").await;
    until("given a node", || async {
        image_now(&e, &img).await.unwrap().status.phase == ImagePhase::Importing
    })
    .await;
    // The node is told the settings.
    let mut stream = common::sync(&mut n1).await.unwrap();
    let set = stream.message().await.unwrap().unwrap();
    let told: torngat_api::settings::ImageSettings =
        serde_json::from_slice(&set.image_settings_json).unwrap();
    assert_eq!(told, settings);

    // Larger than the operator allows.
    let mut r = report(&img);
    r.download_bytes = GIB + 1;
    assert_eq!(send(&mut n1, r.clone()).await, Err(Code::InvalidArgument));
    // Each report moves the deadline.
    let before = image_now(&e, &img)
        .await
        .unwrap()
        .status
        .progress_time
        .unwrap();
    tokio::time::sleep(Duration::from_millis(20)).await;
    send(&mut n1, report(&img)).await.unwrap();
    let after = image_now(&e, &img)
        .await
        .unwrap()
        .status
        .progress_time
        .unwrap();
    assert!(after > before);

    // No progress for too long: failed.
    let mut stale = image_now(&e, &img).await.unwrap();
    stale.status.progress_time =
        Some(time::OffsetDateTime::now_utc() - time::Duration::minutes(16));
    put(&e.store, keys::image(&p, &n("debian")).unwrap(), &stale).await;
    until("failed", || async {
        image_now(&e, &img).await.unwrap().status.phase == ImagePhase::Failed
    })
    .await;
    let i = image_now(&e, &img).await.unwrap();
    assert_eq!(
        i.status.message.as_deref(),
        Some("the import stopped: no progress for 15 minutes")
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_agent_imports_images() {
    use torngat_agent::import::FakeImageTool;
    use torngat_agent::storage::{FakeCrypt, FileDriver};
    let e = env(Vec::new(), false).await;
    let root = tempfile::TempDir::new().unwrap();
    std::fs::create_dir(root.path().join("data")).unwrap();
    let crypt = FakeCrypt::default();
    let tool = FakeImageTool::default();
    let runtime = torngat_agent::FakeRuntime::default();
    let disk: Vec<u8> = (0..3u32 << 20).map(|i| (i % 251) as u8).collect();
    let url = "https://cloud.example/disk.raw";
    tool.files.lock().unwrap().insert(url.into(), disk.clone());
    // An agent that keeps its roles, as `torngatd` runs it: it reports `compute` `active`, so
    // that the instance below is placed on its node (#167 PR 6).
    let cfg = common::keeping(&e, node_cfg(&e, "n1", "active").await, "n1");
    tokio::spawn(torngat_agent::run_kept(
        torngat_agent::Kept::with_host_root(common::host_root(&cfg)),
        cfg,
        runtime.clone(),
        FileDriver::new(root.path(), 8 * GIB, false),
        crypt.clone(),
        tool,
        torngat_agent::net::Off,
    ));
    let o = object(
        "data",
        &Scope::Platform,
        json!({"node": "n1", "driver": "lvm", "source": "data"}),
        json!({"node_uid": common::node_uid("n1")}),
    );
    put(&e.store, keys::storage_pool(&n("data")).unwrap(), &o).await;
    until("pool ready", || async {
        read::<StoragePool>(&e, keys::storage_pool(&n("data")).unwrap())
            .await
            .unwrap()
            .status
            .ready
    })
    .await;
    let t = object(
        "fast",
        &Scope::Platform,
        json!({"pools": ["data"]}),
        json!(null),
    );
    put(&e.store, keys::volume_type(&n("fast")).unwrap(), &t).await;

    let with = |name: &str, sha: String| {
        object(
            name,
            &Scope::Platform,
            json!({"source": {"url": url, "checksum": {"sha256": sha}}, "volume_type": "fast"}),
            json!({}),
        )
    };
    let good: Image = serde_json::from_value(with("good", torngat_pki::hex_sha256(&disk))).unwrap();
    // One uploaded instead: in parts, put together, then read by the node from the controller.
    let mut up: Image = serde_json::from_value(with("up", torngat_pki::hex_sha256(&disk))).unwrap();
    up.spec.source.url = None;
    // The image first: uploads of images that are not there are removed.
    let key = keys::image(&Scope::Platform, &n("up")).unwrap();
    put(&e.store, key.clone(), &up).await;
    until("waits for its upload", || async {
        image_now(&e, &up).await.unwrap().status.message.as_deref()
            == Some("waiting for its upload")
    })
    .await;
    let half = disk.len() / 2;
    let uid = up.metadata.uid;
    e.uploads.put_part(uid, 2, &disk[half..]).await.unwrap();
    e.uploads.put_part(uid, 1, &disk[..half]).await.unwrap();
    let sum = up.spec.source.checksum.clone();
    let len = e.uploads.finish(uid, &sum, 1 << 30).await.unwrap();
    let mut up = image_now(&e, &up).await.unwrap();
    up.status.uploaded = true;
    up.status.download_bytes = Some(len);
    put(&e.store, key, &up).await;
    let bad: Image = serde_json::from_value(with("bad", "0".repeat(64))).unwrap();
    for i in [&good, &bad] {
        put(
            &e.store,
            keys::image(&Scope::Platform, &i.metadata.name).unwrap(),
            i,
        )
        .await;
    }

    until("imported", || async {
        image_now(&e, &good).await.unwrap().status.phase == ImagePhase::Ready
    })
    .await;
    let i = image_now(&e, &good).await.unwrap();
    assert_eq!(
        (i.status.format, i.status.size_bytes, i.status.message),
        (Some(ImageFormat::Raw), disk.len() as u64, None)
    );
    let target = volume_now(&e, &Scope::Platform, "good-image")
        .await
        .unwrap();
    assert!(target.status.formatted);
    until("uploaded one imported", || async {
        image_now(&e, &up).await.unwrap().status.phase == ImagePhase::Ready
    })
    .await;
    // Its upload is removed once imported.
    until("upload removed", || async {
        e.uploads.open(up.metadata.uid, 0).await.is_err()
    })
    .await;
    until("bad failed", || async {
        image_now(&e, &bad).await.unwrap().status.phase == ImagePhase::Failed
    })
    .await;
    let i = image_now(&e, &bad).await.unwrap();
    assert_eq!(
        i.status.message.as_deref(),
        Some("the checksum does not match")
    );

    // The staging volumes go; the image's volume holds the disk, and is closed again.
    until("staging deleted", || async {
        volume_now(&e, &Scope::Platform, "good-staging")
            .await
            .is_none()
            && volume_now(&e, &Scope::Platform, "bad-staging")
                .await
                .is_none()
    })
    .await;
    until("closed", || async { crypt.state().open.is_empty() }).await;
    let held: Vec<Vec<u8>> = crypt
        .state()
        .formatted
        .keys()
        .filter_map(|p| {
            use std::io::Read;
            let mut head = vec![0; disk.len()];
            std::fs::File::open(p).ok()?.read_exact(&mut head).ok()?;
            Some(head)
        })
        .collect();
    assert!(
        held.iter().any(|f| f.starts_with(&disk)),
        "no volume holds the disk"
    );

    // Instances whose boot disk is made from an image: a ready one, and one that failed.
    let project = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    let vm = |name: &str, image: &str| {
        object(
            name,
            &project,
            json!({"vcpus": 1, "memory_mib": 64, "boot_disk": {"volume_type": "fast",
                   "size_gib": 1, "image": {"name": image, "platform": true}}}),
            json!({}),
        )
    };
    for (name, image) in [("web", "good"), ("other", "bad")] {
        put(
            &e.store,
            keys::instance(&project, &n(name)).unwrap(),
            &vm(name, image),
        )
        .await;
    }
    let inst = |name: &'static str| {
        let key = keys::instance(&project, &n(name)).unwrap();
        let e = &e;
        async move {
            read::<torngat_api::compute::Instance>(e, key)
                .await
                .unwrap()
        }
    };
    until("started", || async {
        inst("web").await.status.phase == torngat_api::compute::InstancePhase::Running
    })
    .await;
    let boot = volume_now(&e, &project, "web-boot").await.unwrap();
    assert!(boot.status.filled);
    assert_eq!(boot.status.fill.unwrap().size_bytes, disk.len() as u64);
    let web = inst("web").await;
    let disks = runtime.disks(web.metadata.uid).unwrap();
    assert_eq!(disks.len(), 1);
    let mut head = vec![0; disk.len()];
    {
        use std::io::Read;
        use torngat_agent::storage::Crypt;
        std::fs::File::open(crypt.device_of(disks[0].volume))
            .unwrap()
            .read_exact(&mut head)
            .unwrap();
    }
    assert_eq!(head, disk, "the boot disk does not hold the image");
    // The image's volume was written by its import, and only read to fill the boot disk.
    let opened = |uid: Uuid| -> Vec<_> {
        let name = torngat_agent::storage::mapping(uid);
        let history = crypt.state().history.clone();
        let of = history.into_iter().filter(|(at, _)| *at == name);
        of.filter_map(|(_, used)| used).collect()
    };
    let of_image = opened(target.metadata.uid);
    let (import, fill) = (good.metadata.uid, VolumeUse::Read(good.metadata.uid));
    assert_eq!(of_image.first(), Some(&(VolumeUse::Import(import), false)));
    assert_eq!(of_image.last(), Some(&(fill, true)));
    let user = VolumeUse::Instance(web.metadata.uid);
    assert_eq!(opened(boot.metadata.uid), [(user, false)]);
    until("told", || async {
        inst("other").await.status.message.as_deref() == Some("image bad failed")
    })
    .await;
    assert!(volume_now(&e, &project, "other-boot").await.is_none());
}

/// An uploaded platform image `name`, pending: as the API makes it, before any part is sent.
async fn upload_image(e: &Env, name: &str) -> Image {
    let o = object(
        name,
        &Scope::Platform,
        json!({"source": {"checksum": {"sha256": "0".repeat(64)}}, "volume_type": "fast"}),
        json!({}),
    );
    put(
        &e.store,
        keys::image(&Scope::Platform, &n(name)).unwrap(),
        &o,
    )
    .await;
    serde_json::from_value(o).unwrap()
}

/// Whether `uid`'s upload holds no parts any more, for a wait on the clean-up. The clean-up removes
/// the upload's directory while `parts` may be listing it: a part listed then gone before it is
/// looked at is `NotFound`, or the upload is said to be `Removing`, and the wait asks again (`parts`
/// takes a directory gone for no parts). Any other error fails the test.
async fn no_parts_left(e: &Env, uid: uuid::Uuid) -> bool {
    match e.uploads.parts(uid).await {
        Ok(parts) => parts.is_empty(),
        Err(torngat_uploads::UploadError::Io(err))
            if err.kind() == std::io::ErrorKind::NotFound =>
        {
            false
        }
        Err(torngat_uploads::UploadError::Removing) => false,
        Err(err) => panic!("the parts cannot be listed: {err}"),
    }
}

/// #443 (I1): the parts of a pending image that is deleted (gone from the store at once: it has
/// no node) go at the next clean-up, not an hour later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_pending_image_s_parts_go_without_the_hour() {
    let e = env(Vec::new(), false).await;
    let up = upload_image(&e, "up").await;
    let uid = up.metadata.uid;
    e.uploads.put_part(uid, 1, &b"one"[..]).await.unwrap();
    e.uploads.put_part(uid, 2, &b"two"[..]).await.unwrap();
    // Kept while the image takes the upload.
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(e.uploads.parts(uid).await.unwrap().len(), 2);
    e.store
        .delete(
            keys::image(&Scope::Platform, &n("up")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    until("its parts removed", || no_parts_left(&e, uid)).await;
}

/// #443 (I3), edge case 3: a part that lands after its image was deleted (a request in flight)
/// makes the image's directory again; it goes at the next clean-up.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_part_that_lands_after_the_delete_leaves_nothing() {
    let e = env(Vec::new(), false).await;
    let up = upload_image(&e, "up").await;
    let uid = up.metadata.uid;
    e.store
        .delete(
            keys::image(&Scope::Platform, &n("up")).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    // The clean-up runs every 100 ms and may remove the upload's directory while the part is
    // being written (it lists the directory the write made, then reads the image gone): the write
    // then fails with `NotFound` (#139), or is refused as `Removing` when it ends just then. Either
    // way nothing may be left; any other error fails.
    match e.uploads.put_part(uid, 1, &b"late"[..]).await {
        Ok(_) => {}
        Err(torngat_uploads::UploadError::Io(err))
            if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(torngat_uploads::UploadError::Removing) => {}
        Err(err) => panic!("the late part: {err}"),
    }
    until("the late part removed", || no_parts_left(&e, uid)).await;
}
/// A pool of `node`, claimed and ready, and an image `debian` ready in the volume `debian-image`
/// on it; written by hand.
async fn ready_image(e: &Env, node: &str) -> (Image, Volume, StoragePool) {
    let pool = object(
        "data",
        &Scope::Platform,
        json!({"node": node, "driver": "lvm", "source": "data"}),
        json!({"node_uid": common::node_uid(node), "claimed": true, "ready": true}),
    );
    put(&e.store, keys::storage_pool(&n("data")).unwrap(), &pool).await;
    let pool: StoragePool = serde_json::from_value(pool).unwrap();
    let p = Scope::Platform;
    let mut img = image(e, &p, "debian").await;
    img.status.phase = ImagePhase::Ready;
    put(&e.store, keys::image(&p, &n("debian")).unwrap(), &img).await;
    let v = object(
        "debian-image",
        &p,
        json!({"volume_type": "fast", "size_gib": 1}),
        json!({"phase": "ready", "owner": {"image": img.metadata.uid},
               "pool": {"name": "data", "uid": pool.metadata.uid}}),
    );
    put(&e.store, keys::volume(&p, &n("debian-image")).unwrap(), &v).await;
    (img, serde_json::from_value(v).unwrap(), pool)
}

/// The boot disk `web-boot` on `pool`, being filled from the volume `from` of `img`.
fn filling(img: &Image, from: &Volume, pool: &StoragePool) -> Volume {
    let project = Scope::Project {
        org: n("acme"),
        project: n("web"),
    };
    serde_json::from_value(object(
        "web-boot",
        &project,
        json!({"volume_type": "fast", "size_gib": 1}),
        json!({"phase": "ready", "pool": {"name": pool.metadata.name, "uid": pool.metadata.uid},
               "owner": {"instance": Uuid::now_v7(), "delete_with_it": true},
               "fill": {"image": img.metadata.uid, "volume": from.metadata.uid, "size_bytes": 1}}),
    ))
    .unwrap()
}

/// The key of a ready image's volume goes to its node only while a volume on that node is being
/// filled from it: not with no such volume, one already filled, one being deleted, one filled from
/// another volume or on another node, nor once the image is not ready or is being deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_image_volume_s_key_is_given_only_for_a_fill() {
    let e = common::env_with(Vec::new(), false, false).await;
    let mut n1 = node(&e, "n1").await;
    let mut n2 = node(&e, "n2").await;
    let (img, from, pool) = ready_image(&e, "n1").await;
    let mut elsewhere = pool.clone();
    elsewhere.metadata.name = n("other");
    elsewhere.metadata.uid = Uuid::now_v7();
    elsewhere.spec.node = n("n2");
    elsewhere.status.node_uid = Some(common::node_uid("n2"));
    let at = keys::storage_pool(&n("other")).unwrap();
    put(&e.store, at, &elsewhere).await;
    let no = Err(Code::FailedPrecondition);
    assert_eq!(key(&mut n1, &from).await, no, "nothing filled from it");

    let good = filling(&img, &from, &pool);
    let vkey = keys::volume(&good.metadata.scope, &good.metadata.name).unwrap();
    let ikey = keys::image(&Scope::Platform, &n("debian")).unwrap();
    let time = Some(time::OffsetDateTime::now_utc());
    let source = async || {
        let v = volume_now(&e, &from.metadata.scope, from.metadata.name.as_str());
        v.await.unwrap()
    };
    // A pass, with what the node says then of a grant that ends: it holds nothing.
    let pass = async |c: &mut Client| {
        torngat_controller::images_once(e.ctl.sched())
            .await
            .unwrap();
        let v = source().await;
        if let Some(g) = v.status.grants.iter().find(|g| g.ending) {
            let released = VolumeReport {
                epoch: g.epoch,
                used_for: Some(common::said(g.used_for)),
                released: true,
                created: true,
                ..volume_report(&v)
            };
            c.report_volume(released).await.unwrap();
        }
    };
    for what in [
        "filled",
        "being deleted",
        "from another volume",
        "on another node",
        "the image failed",
        "the image being deleted",
    ] {
        put(&e.store, vkey.clone(), &good).await;
        put(&e.store, ikey.clone(), &img).await;
        // A failed image's volume is deleted by the pass.
        let at = keys::volume(&from.metadata.scope, &from.metadata.name).unwrap();
        put(&e.store, at, &from).await;
        // The control before each: being filled from it.
        pass(&mut n1).await;
        let from = source().await;
        let got = key(&mut n1, &from).await;
        assert_eq!(got.map(|k| k.len()), Ok(32), "before: {what}");
        assert_eq!(key(&mut n2, &from).await, Err(Code::PermissionDenied));
        let (mut v, mut i) = (good.clone(), img.clone());
        match what {
            "filled" => v.status.filled = true,
            "being deleted" => v.metadata.delete_time = time,
            "from another volume" => v.status.fill.as_mut().unwrap().volume = Uuid::now_v7(),
            "on another node" => {
                let pool = v.status.pool.as_mut().unwrap();
                (pool.name, pool.uid) = (n("other"), elsewhere.metadata.uid);
            }
            "the image failed" => i.status.phase = ImagePhase::Failed,
            _ => i.metadata.delete_time = time,
        }
        put(&e.store, vkey.clone(), &v).await;
        put(&e.store, ikey.clone(), &i).await;
        pass(&mut n1).await;
        assert_eq!(key(&mut n1, &from).await, no, "{what}");
    }
    e.store.shutdown().await.unwrap();
}

/// An image being deleted stays, with its volume, while a boot disk is being filled from it; once
/// that is filled, its volume is deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_image_is_not_deleted_while_a_copy_from_it_runs() {
    let e = common::env_with(Vec::new(), false, false).await;
    let (mut img, from, pool) = ready_image(&e, "n1").await;
    let mut disk = filling(&img, &from, &pool);
    let vkey = keys::volume(&disk.metadata.scope, &disk.metadata.name).unwrap();
    put(&e.store, vkey.clone(), &disk).await;
    img.metadata.delete_time = Some(time::OffsetDateTime::now_utc());
    img.status.phase = ImagePhase::Deleting;
    let ikey = keys::image(&Scope::Platform, &n("debian")).unwrap();
    put(&e.store, ikey, &img).await;
    // One pass, then: whether the image is still there, and its volume's phase.
    let pass = async || {
        torngat_controller::images_once(e.ctl.sched())
            .await
            .unwrap();
        let v = volume_now(&e, &Scope::Platform, "debian-image").await;
        let image = image_now(&e, &img).await;
        (image.is_some(), v.map(|v| v.status.phase))
    };
    assert_eq!(pass().await, (true, Some(VolumePhase::Ready)));
    // Also when its volume is not there: the image alone is kept for the copy.
    let at = keys::volume(&Scope::Platform, &n("debian-image")).unwrap();
    e.store
        .delete(at.clone(), Precondition::None)
        .await
        .unwrap();
    assert_eq!(pass().await, (true, None));
    put(&e.store, at, &from).await;

    disk.status.filled = true;
    put(&e.store, vkey, &disk).await;
    assert_eq!(pass().await, (true, Some(VolumePhase::Deleting)));
    e.store.shutdown().await.unwrap();
}

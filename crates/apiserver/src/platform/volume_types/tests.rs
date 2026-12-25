//! A volume type's delete against the creates that name it (#623).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering};

use serde_json::{Value, json};
use torngat_api::image::{ImageSpec, ImageStatus};
use torngat_store::Key;
use uuid::Uuid;

use super::*;
use crate::auth::proof::let_in;
use crate::creates::RequestId;
use crate::creates::tests::Env;
use crate::storage::create_requested;
use crate::tenancy::race_tests::{Meanwhile, change_state};
use crate::tenancy::resolve;

/// Every create that names a volume type, and what a delete that finds it says uses the type.
const KINDS: [(&str, &str); 5] = [
    (
        "instance",
        "the boot disk of orgs/acme/projects/web/instances/new",
    ),
    ("volume", "volumes"),
    ("volume by id", "volumes"),
    ("image", "images"),
    (PLATFORM_IMAGE, "images"),
];
const PLATFORM_IMAGE: &str = "platform image";
const DELETING: &str = "volume type fast is being deleted: if that does not end, its operator \
                        sends the delete again";

fn fast() -> Name {
    Name::new("fast").unwrap()
}

fn key() -> Key {
    TYPES.key(&Scope::Platform, &fast()).unwrap()
}

/// The answer to a create or a delete, as text.
fn said<T>(r: Result<T, ApiError>) -> String {
    match r {
        Ok(_) => "done".into(),
        Err(e) => format!("{e:?}"),
    }
}

fn used(by: &str) -> String {
    format!("FailedPrecondition(\"fast is used by {by}\")")
}

fn deleting() -> String {
    format!("FailedPrecondition({DELETING:?})")
}

/// How long a create may take to its second read of the keys: a write and two reads, and more than
/// the store's bounds of them (10 s and 5 s), so that its own answer is seen first.
const REACHED_WITHIN: std::time::Duration = std::time::Duration::from_secs(60);

const GONE: &str = "NotFound(\"platform/volumeTypes/fast\")";

impl Env {
    /// The state of the operators' side: the creates of a project have the customers'.
    fn operators(&self) -> crate::AppState {
        crate::testing::given_to(crate::routes::Side::Platform, self.st.clone())
    }

    /// The type `fast` as stored.
    async fn fast(&self) -> Option<Value> {
        let v = self.store.get(&key()).await.unwrap()?;
        Some(serde_json::from_slice(&v.value).unwrap())
    }

    /// Whether `fast` is there and marked.
    async fn marked(&self) -> bool {
        self.fast().await.unwrap()["metadata"]["delete_time"].is_string()
    }

    async fn put_fast(&self, change: impl FnOnce(&mut Value), fast: Value) {
        let mut fast = fast;
        change(&mut fast);
        self.put("platform/volumetypes/fast", &fast).await;
    }

    async fn put(&self, key: &str, value: &Value) {
        let (keyspace, segs) = key.split_once('/').unwrap();
        let key = Key::new(keyspace, segs.split('/')).unwrap();
        let value = value.to_string().into_bytes();
        self.store
            .put(key, value, Precondition::None)
            .await
            .unwrap();
    }

    async fn remove(&self, key: &str) {
        let (keyspace, segs) = key.split_once('/').unwrap();
        let key = Key::new(keyspace, segs.split('/')).unwrap();
        self.store.delete(key, Precondition::None).await.unwrap();
    }

    /// Puts the instance `vm`, whose boot disk is of `fast` and not made, straight in the store.
    async fn put_instance(&self, delete_time: Option<&str>) {
        let mut vm = json!({
            "metadata": {"name": "vm", "scope": self.web, "uid": Uuid::now_v7(), "generation": 1},
            "spec": {"vcpus": 1, "memory_mib": 512,
                     "boot_disk": {"volume_type": "fast", "size_gib": 1}},
            "status": {},
        });
        if let Some(at) = delete_time {
            vm["metadata"]["delete_time"] = json!(at);
        }
        self.put(VM, &vm).await;
    }

    /// Puts the volume `vm-boot` of `fast`, of no instance any more, as one kept.
    async fn put_volume(&self) {
        let volume = json!({
            "metadata": {"name": "vm-boot", "scope": self.web, "uid": Uuid::now_v7(),
                         "generation": 1},
            "spec": {"volume_type": "fast", "size_gib": 1}, "status": {},
        });
        self.put(VM_BOOT, &volume).await;
    }

    /// A request on the platform, with a list of the administrator keys of its own: one that shared
    /// the create's would wait for the read that [`Env::make_with`] holds, which waits for it.
    async fn on_platform(&self) -> Authorized {
        let mut st = self.operators();
        st.admin_keys = crate::admin_keys::KeyCache::new().unwrap();
        let_in(&st, &Scope::Platform).await.unwrap()
    }

    async fn delete(&self, at: impl AsyncFnMut(Step)) -> String {
        let by = self.on_platform().await;
        said(delete_type_then(&self.operators(), &by, &fast(), None, at).await)
    }

    /// A delete that stops for ever once it marked the type.
    async fn cut_short(&self) {
        let (marked, reached) = tokio::sync::oneshot::channel();
        let mut marked = Some(marked);
        let deleting = self.delete(async |step| {
            if step == Step::Marked {
                marked.take().unwrap().send(()).unwrap();
                std::future::pending::<()>().await;
            }
        });
        tokio::select! {
            done = deleting => panic!("{done}"),
            r = reached => r.unwrap(),
        }
        assert!(self.marked().await);
    }

    async fn platform_image(&self, between: impl AsyncFn()) -> String {
        let source = json!({"checksum": {"sha256": "0".repeat(64)}});
        let spec = json!({"source": source, "volume_type": "fast"});
        let input: Input<ImageSpec> = serde_json::from_value(json!({"spec": spec})).unwrap();
        let object = (Name::new("new").unwrap(), Uuid::now_v7());
        let (images, by) = (&crate::images::IMAGES, self.on_platform().await);
        let st = self.operators();
        let made = images.create_then::<_, ImageStatus>(&st, &by, object, input, between);
        said(made.await)
    }

    async fn make(&self, kind: &str) -> String {
        if kind == PLATFORM_IMAGE {
            return self.platform_image(async || {}).await;
        }
        let within = resolve(&self.st, &self.web).await.unwrap();
        said(self.create(kind, within).await)
    }

    /// Creates `kind`, with `change` made after it read the type and before it is written.
    async fn make_with(&self, kind: &str, change: impl AsyncFn()) -> String {
        if kind == PLATFORM_IMAGE {
            let writes = AtomicUsize::new(0);
            let once = async || {
                if writes.fetch_add(1, Ordering::SeqCst) == 0 {
                    change().await;
                }
            };
            return self.platform_image(once).await;
        }
        // Its project's state is not as it read it: its first write fails for that alone, and it is
        // decided again, from the list of the keys on, and does not read the type before the next.
        // There the change is made. The list kept from the check before is dropped, as when it is too
        // old: the read that waits is then always the one that every other check would wait for.
        let within = resolve(&self.st, &self.web).await.unwrap();
        change_state(&self.st, &self.web, within.uid, Meanwhile::PutBack).await;
        self.st.admin_keys.forget().await;
        let keys = crate::admin_keys::admin_keys_key().unwrap();
        let (reached, release) = self.store.pause_next_get(keys);
        let mut create = std::pin::pin!(self.create(kind, within));
        // A create that ends before (the store did not answer in time) never gets there (#139).
        tokio::select! {
            made = &mut create => panic!("{kind}: ended before it was decided again: {}", said(made)),
            r = tokio::time::timeout(REACHED_WITHIN, reached) => {
                r.expect("the second read of the keys").unwrap();
            }
        }
        change().await;
        release.send(()).unwrap();
        said(create.await)
    }
}

const VM: &str = "compute/orgs/acme/projects/web/instances/vm";
const VM_BOOT: &str = "storage/orgs/acme/projects/web/volumes/vm-boot";

/// What becomes of the type between a create's read of it and its write.
#[derive(Debug, Clone, Copy)]
enum Change {
    /// Deleted: the scan of the delete does not find what is not written yet.
    Deleted,
    /// Its delete began.
    Marked,
    /// Deleted, and another one made under the name.
    MadeAgain,
    /// An operator changed it.
    Edited,
}

/// A create that read the type before its delete is refused, and leaves nothing: the check of the
/// delete could not see it. When only the type's record changed, or another type has the name, the
/// create reads it again and is made, on the type there is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_that_read_the_type_before_its_delete_is_not_made_without_it() {
    let missing = r#"InvalidArgument("there is no volume type fast")"#;
    for (change, want) in [
        (Change::Deleted, missing.to_owned()),
        (Change::Marked, deleting()),
        (Change::MadeAgain, "done".to_owned()),
        (Change::Edited, "done".to_owned()),
    ] {
        for (kind, _) in KINDS {
            let e = Env::new().await;
            let before = e.fast().await.unwrap();
            let changed = async || match change {
                Change::Deleted => assert_eq!(e.delete(async |_| {}).await, "done"),
                Change::Marked => e.cut_short().await,
                Change::MadeAgain => {
                    assert_eq!(e.delete(async |_| {}).await, "done");
                    let uid = |t: &mut Value| t["metadata"]["uid"] = json!(Uuid::now_v7());
                    e.put_fast(uid, before.clone()).await;
                }
                Change::Edited => {
                    let edit = |t: &mut Value| t["spec"]["description"] = json!("faster");
                    e.put_fast(edit, before.clone()).await;
                }
            };
            let made = e.make_with(kind, changed).await;
            assert_eq!(made, want, "{kind}, {change:?}");
            let nothing = e.stored().await.is_empty();
            assert_eq!(nothing, want != "done", "{kind}, {change:?}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// A create made after a delete looked for what names the type, and before it marked it, is found
/// by the look that follows the mark: the delete is refused, and the type is as before, not marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_made_before_the_mark_refuses_the_delete() {
    for (kind, by) in KINDS {
        let e = Env::new().await;
        let before = e.fast().await.unwrap();
        let at = async |step| {
            if step == Step::Mark {
                assert_eq!(e.make(kind).await, "done", "{kind}");
            }
        };
        assert_eq!(e.delete(at).await, used(by), "{kind}");
        let now = e.fast().await.unwrap();
        assert_eq!(now["metadata"]["uid"], before["metadata"]["uid"], "{kind}");
        assert_eq!(now["spec"], before["spec"], "{kind}");
        assert!(!e.marked().await, "{kind}");
        // Refused before the mark now: the record is not written.
        let revision = async || e.store.get(&key()).await.unwrap().unwrap().revision;
        let at = revision().await;
        assert_eq!(e.delete(async |_| {}).await, used(by), "{kind}");
        assert_eq!(revision().await, at, "{kind}");
        e.store.shutdown().await.unwrap();
    }
}

/// A delete cut short after its mark: the type is shown as being deleted and every create that names
/// it is refused, saying so; the delete sent again, also with the etag from before, ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_cut_short_after_its_mark_is_ended_by_the_next() {
    let e = Env::new().await;
    let shown = async || {
        let t: VolumeType = TYPES
            .get(&e.operators(), &Scope::Platform, &fast())
            .await
            .unwrap()
            .0;
        t.metadata
    };
    let etag = shown().await.etag;
    e.cut_short().await;
    assert!(shown().await.delete_time.is_some());
    for (kind, _) in KINDS {
        assert_eq!(e.make(kind).await, deleting(), "{kind}");
    }
    assert_eq!(e.stored().await, Vec::<String>::new());
    let by = e.on_platform().await;
    let done = delete_type_then(&e.operators(), &by, &fast(), etag, async |_| {}).await;
    assert_eq!(said(done), "done");
    assert_eq!(e.fast().await, None);
    e.store.shutdown().await.unwrap();
}

/// The same when something names the type, or when what names it cannot be read: the next delete is
/// refused and takes the mark off, so creates go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refused_delete_takes_an_old_mark_off() {
    for unreadable in [false, true] {
        let e = Env::new().await;
        if unreadable {
            e.put(VM, &json!({"not": "an instance"})).await;
            e.put_fast(
                |t| t["metadata"]["delete_time"] = json!("2026-12-22T10:00:00Z"),
                e.fast().await.unwrap(),
            )
            .await;
        } else {
            e.cut_short().await;
            e.put_instance(None).await;
        }
        assert!(e.marked().await);
        let refused = e.delete(async |_| {}).await;
        let by = used("the boot disk of orgs/acme/projects/web/instances/vm");
        assert_eq!(refused == by, !unreadable, "{refused}");
        assert_ne!(refused, "done");
        assert!(!e.marked().await);
        assert_eq!(e.make("volume").await, "done");
        e.store.shutdown().await.unwrap();
    }
}

/// Two deletes at once. The second goes on from the first's mark: when it deletes the type, the
/// first finds it gone; when it is refused and takes the mark off, the first does not delete on its
/// own older look, but looks again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_deletes_of_one_type_at_once_end_right() {
    let e = Env::new().await;
    let first = e.delete(async |step| {
        if step == Step::Marked {
            assert_eq!(e.delete(async |_| {}).await, "done");
        }
    });
    assert_eq!(first.await, GONE);
    assert_eq!(e.fast().await, None);
    e.store.shutdown().await.unwrap();

    let e = Env::new().await;
    let mut steps = Vec::new();
    let first = e.delete(async |step| {
        steps.push(step);
        // The first has read the instances; one is there for the second only.
        if steps == [Step::Mark, Step::Marked, Step::Volumes] {
            e.put_instance(None).await;
            let by = used("the boot disk of orgs/acme/projects/web/instances/vm");
            assert_eq!(e.delete(async |_| {}).await, by);
            assert!(!e.marked().await);
            e.remove(VM).await;
            assert_eq!(e.make("volume").await, "done");
            e.remove("storage/orgs/acme/projects/web/volumes/new").await;
        }
    });
    assert_eq!(first.await, "done");
    let once = [Step::Mark, Step::Marked, Step::Volumes];
    assert_eq!(steps, [once, once].concat());
    assert_eq!(e.fast().await, None);
    e.store.shutdown().await.unwrap();

    // With no order given: one of them deletes it.
    for _ in 0..10 {
        let e = Env::new().await;
        let (a, b) = tokio::join!(e.delete(async |_| {}), e.delete(async |_| {}));
        let mut both = [a, b];
        both.sort();
        assert_eq!(both, [GONE, "done"]);
        assert_eq!(e.fast().await, None);
        e.store.shutdown().await.unwrap();
    }
}

/// The volumes are read after the instances and the images: the volume of an instance gone since,
/// kept, is found.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_volume_kept_by_an_instance_gone_during_the_look_is_found() {
    let e = Env::new().await;
    let at = async |step| {
        if step == Step::Volumes {
            e.put_volume().await;
        }
    };
    assert_eq!(e.delete(at).await, used("volumes"));
    assert!(!e.marked().await);
    e.store.shutdown().await.unwrap();
}

/// An instance being deleted gets no volume any more: it does not hold its type, but its volume, if
/// it was made, does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_instance_being_deleted_holds_its_type_only_by_its_volume() {
    let e = Env::new().await;
    e.put_instance(Some("2026-12-22T10:00:00Z")).await;
    e.put_volume().await;
    assert_eq!(e.delete(async |_| {}).await, used("volumes"));
    e.remove(VM_BOOT).await;
    assert_eq!(e.delete(async |_| {}).await, "done");
    e.store.shutdown().await.unwrap();
}

/// A type whose record changes at every try does not hold a create for ever.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_gives_up_on_a_type_that_keeps_changing() {
    let e = Env::new().await;
    let tries = AtomicUsize::new(0);
    let made = e.platform_image(async || {
        tries.fetch_add(1, Ordering::SeqCst);
        e.put_fast(|_| {}, e.fast().await.unwrap()).await;
    });
    let want = r#"Aborted("the volume type kept changing: retry")"#;
    assert_eq!(made.await, want);
    assert_eq!(tries.into_inner(), CAS_RETRIES);
    assert_eq!(e.stored().await, Vec::<String>::new());
    e.store.shutdown().await.unwrap();
}

impl Env {
    /// Creates the instance or the volume `new`, of `size_gib` of `fast`, with the request `id`: what
    /// it answers, by the operation's id or the volume's uid.
    async fn request(&self, instance: bool, id: Uuid, size_gib: u64) -> Result<Uuid, String> {
        let within = resolve(&self.st, &self.web).await.unwrap();
        let (st, new) = (self.st.clone(), Name::new("new").unwrap());
        let volume = json!({"volume_type": "fast", "size_gib": size_gib});
        let made = if instance {
            let spec = json!({"vcpus": 1, "memory_mib": 512, "boot_disk": volume});
            let input = serde_json::from_value(json!({"spec": spec})).unwrap();
            let made = crate::handlers::create(st, within, new, input, Some(id));
            made.await.map(|op| op.id)
        } else {
            let input = serde_json::from_value(json!({"spec": volume})).unwrap();
            let request = RequestId::new("volumerequests", &within, id);
            let made = create_requested(st, within, new, input, request);
            made.await.map(|v| v.metadata.uid)
        };
        made.map_err(|e| format!("{e:?}"))
    }
}

/// A create sent again with its request id answers what the first one made, also when its type is
/// being deleted or gone since; an id that nothing used is refused for the type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_id_is_replayed_whatever_became_of_the_type() {
    let missing = r#"InvalidArgument("there is no volume type fast")"#;
    for instance in [true, false] {
        for (gone, refused) in [(false, deleting()), (true, missing.to_owned())] {
            let what = format!("instance: {instance}, gone: {gone}");
            let e = Env::new().await;
            let id = Uuid::now_v7();
            let first = e.request(instance, id, 1).await;
            assert!(first.is_ok(), "{what}: {first:?}");
            if gone {
                e.remove("platform/volumetypes/fast").await;
            } else {
                let mark = |t: &mut Value| {
                    t["metadata"]["delete_time"] = json!("2026-12-22T10:00:00Z");
                };
                e.put_fast(mark, e.fast().await.unwrap()).await;
            }
            let stored = e.stored().await;
            assert_eq!(e.request(instance, id, 1).await, first, "{what}");
            let other = "request_id was already used for a different request";
            let other = Err(format!("InvalidArgument({other:?})"));
            assert_eq!(e.request(instance, id, 2).await, other, "{what}");
            let unused = e.request(instance, Uuid::now_v7(), 1).await;
            assert_eq!(unused, Err(refused), "{what}");
            assert_eq!(e.stored().await, stored, "{what}");
            e.store.shutdown().await.unwrap();
        }
    }
}

/// A type deleted and made again under its name between two tries of a delete is not the one asked
/// for: it stays, not marked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_does_not_go_on_to_a_type_made_again_under_its_name() {
    let e = Env::new().await;
    let mut new = e.fast().await.unwrap();
    new["metadata"]["uid"] = json!(Uuid::now_v7());
    let at = async |step| {
        assert_eq!(step, Step::Mark);
        e.put("platform/volumetypes/fast", &new).await;
    };
    assert_eq!(e.delete(at).await, GONE);
    assert_eq!(e.fast().await.unwrap(), new);
    e.store.shutdown().await.unwrap();
}

/// A delete with an etag from before a change of the type is refused, and writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delete_of_a_type_changed_since_its_etag_is_refused() {
    let e = Env::new().await;
    let read = async || e.store.get(&key()).await.unwrap().unwrap();
    let old = crate::revision::etag(e.st.cluster, read().await.revision);
    let edit = |t: &mut Value| t["spec"]["description"] = json!("faster");
    e.put_fast(edit, e.fast().await.unwrap()).await;
    let before = read().await.revision;
    let by = e.on_platform().await;
    let refused = delete_type_then(&e.operators(), &by, &fast(), Some(old), async |_| {}).await;
    assert!(matches!(refused, Err(ApiError::Aborted(_))), "{refused:?}");
    assert_eq!(read().await.revision, before);
    assert!(!e.marked().await);
    e.store.shutdown().await.unwrap();
}

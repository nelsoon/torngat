//! The ledger against a count of the same records made another way, in the orders that the watch and
//! a build can take, and through a store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_store::Precondition;
use torngat_store::testnet::{SplitMix64, TestNet};
use uuid::Uuid;

use super::*;
use crate::tests::{key, open, scan_words};

const WEB: &str = "orgs/acme/projects/web";

fn n(name: &str) -> Name {
    Name::new(name).unwrap()
}

fn org(name: &str) -> Of {
    Of {
        org: n(name),
        project: None,
    }
}

fn project(name: &str) -> Of {
    Of {
        project: Some(n(name)),
        ..org("acme")
    }
}

/// A record of `spec` and `status`, whose name and scope are its key's.
fn record(uid: Uuid, spec: Value, status: Value) -> Vec<u8> {
    let metadata = json!({"name": "x", "scope": torngat_api::Scope::Platform, "uid": uid, "generation": 1,
        "create_time": "2026-01-01T00:00:00Z"});
    serde_json::to_vec(&json!({"metadata": metadata, "spec": spec, "status": status})).unwrap()
}

/// An instance of 2 vCPUs and 512 MiB, with a boot disk of `boot` GiB unless that is 0.
fn instance(uid: Uuid, boot: u64, power: &str, node: Option<&str>) -> Vec<u8> {
    let mut spec = json!({"vcpus": 2, "memory_mib": 512, "power_state": power});
    if boot > 0 {
        spec["boot_disk"] = json!({"volume_type": "fast", "size_gib": boot});
    }
    let status = node.map_or(json!({}), |node| json!({"node": node}));
    record(uid, spec, status)
}

fn volume(gib: u64, owner: Value) -> Vec<u8> {
    let spec = json!({"volume_type": "fast", "size_gib": gib});
    record(Uuid::now_v7(), spec, json!({"owner": owner}))
}

fn boot_of(instance: Uuid) -> Value {
    json!({"instance": instance, "delete_with_it": true})
}

fn image() -> Vec<u8> {
    let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
    let spec = json!({"source": source, "volume_type": "fast"});
    record(Uuid::now_v7(), spec, json!({}))
}

fn network() -> Vec<u8> {
    let spec = json!({"private": {"cidr": "10.0.0.0/24"}});
    record(Uuid::now_v7(), spec, json!({}))
}

/// What `rows` hold, read as plain JSON, for the project of `of` or all: the same rule, written without
/// the ledger's code. Every key is one of `acme`.
fn full_count(rows: &BTreeMap<Key, (u64, Vec<u8>)>, of: &Of) -> QuotaUse {
    let mut used = QuotaUse::default();
    // By project and instance: the size asked and the size made.
    let mut boots: BTreeMap<(String, String), [u64; 2]> = BTreeMap::new();
    for (key, (_, value)) in rows {
        let segs: Vec<&str> = key.as_str().split('/').collect();
        if let ["tenancy", "orgs", "acme", "projects", _] = segs.as_slice() {
            used.projects += u64::from(of.project.is_none());
            continue;
        }
        let [_, "orgs", "acme", "projects", project, kind, _] = segs.as_slice() else {
            continue;
        };
        if of.project.as_ref().is_some_and(|p| p.as_str() != *project) {
            continue;
        }
        let v: Value = serde_json::from_slice(value).unwrap_or_default();
        used.unreadable += u64::from(v.is_null());
        let size = |v: &Value| v["size_gib"].as_u64().unwrap_or(0);
        let mut boot = |uid: &Value, which: usize, gib| {
            let of = (project.to_string(), uid.to_string());
            boots.entry(of).or_default()[which] = gib;
        };
        match *kind {
            "instances" => {
                used.instances += 1;
                if v["spec"]["power_state"] == "running" || v["status"]["node"].is_string() {
                    used.vcpus += v["spec"]["vcpus"].as_u64().unwrap_or(0);
                    used.memory_mib += v["spec"]["memory_mib"].as_u64().unwrap_or(0);
                }
                boot(&v["metadata"]["uid"], 0, size(&v["spec"]["boot_disk"]));
            }
            "volumes" => match &v["status"]["owner"] {
                Value::Null => {
                    used.volumes += 1;
                    used.storage_gib += size(&v["spec"]);
                }
                owner if owner["instance"].is_string() => {
                    boot(&owner["instance"], 1, size(&v["spec"]));
                }
                _ => used.storage_gib += size(&v["spec"]),
            },
            "images" => used.images += 1,
            "networks" => used.networks += 1,
            _ => {}
        }
    }
    used.storage_gib += boots.values().map(|[a, b]| a.max(b)).sum::<u64>();
    used
}

/// An organization of `rows`, each taken in at a revision of its own.
fn of_rows(rows: &[(&str, Vec<u8>)]) -> Organization {
    let mut organization = Organization::default();
    for (at, (k, value)) in rows.iter().enumerate() {
        take(&mut organization, &key(k), at as u64 + 1, Some(value));
    }
    organization
}

fn take(to: &mut Organization, key: &Key, revision: u64, value: Option<&[u8]>) {
    let Some((kind, _, project)) = count::place(key) else {
        return;
    };
    to.take(Change {
        counts: value.map(|v| count::counts(kind, key, v)),
        key: key.clone(),
        project,
        revision,
    });
}

/// What counts, name by name, and what does not: a folder, a state key, the platform's own objects and
/// what is not a record of the five kinds.
#[test]
fn what_each_record_counts() {
    let uid = Uuid::now_v7();
    let zero = QuotaUse::default();
    let running = QuotaUse {
        instances: 1,
        vcpus: 2,
        memory_mib: 512,
        ..zero
    };
    let stopped = QuotaUse {
        instances: 1,
        ..zero
    };
    let storage = |storage_gib| QuotaUse {
        storage_gib,
        ..zero
    };
    let at = |kind: &str| match kind {
        "instances" => format!("compute/{WEB}/instances/a"),
        "volumes" => format!("storage/{WEB}/volumes/a"),
        "images" => format!("images/{WEB}/images/a"),
        "networks" => format!("network/{WEB}/networks/a"),
        other => other.to_owned(),
    };
    for (kind, value, want) in [
        (
            "instances",
            instance(uid, 0, "running", Some("n1")),
            running,
        ),
        ("instances", instance(uid, 0, "running", None), running),
        (
            "instances",
            instance(uid, 0, "stopped", Some("n1")),
            running,
        ),
        ("instances", instance(uid, 0, "stopped", None), stopped),
        (
            "instances",
            instance(uid, 9, "stopped", None),
            QuotaUse {
                storage_gib: 9,
                ..stopped
            },
        ),
        (
            "volumes",
            volume(7, Value::Null),
            QuotaUse {
                volumes: 1,
                ..storage(7)
            },
        ),
        ("volumes", volume(7, boot_of(uid)), storage(7)),
        ("volumes", volume(7, json!({"image": uid})), storage(7)),
        ("images", image(), QuotaUse { images: 1, ..zero }),
        (
            "networks",
            network(),
            QuotaUse {
                networks: 1,
                ..zero
            },
        ),
        (
            "tenancy/orgs/acme/projects/web",
            b"not read".to_vec(),
            QuotaUse {
                projects: 1,
                ..zero
            },
        ),
        ("tenancy/orgs/acme/folders/web", b"{}".to_vec(), zero),
        ("tenancy/orgs/acme/tree", b"{}".to_vec(), zero),
        ("tenancy/orgs/acme/projects/web/more", b"{}".to_vec(), zero),
        ("tenancy/state/orgs/acme/projects/web", b"{}".to_vec(), zero),
        ("tenancy/organizations/acme", b"{}".to_vec(), zero),
        ("images/images/a", image(), zero),
        (
            "compute/orgs/acme/projects/web/other/a",
            b"{}".to_vec(),
            zero,
        ),
    ] {
        let k = at(kind);
        let organization = of_rows(&[(&k, value)]);
        assert_eq!(organization.used(None), want, "{k}");
        let project = if want.projects > 0 { zero } else { want };
        assert_eq!(organization.used(Some(&n("web"))), project, "{k}");
        assert_eq!(organization.used(Some(&n("other"))), zero, "{k}");
    }
}

/// A record that cannot be read counts as one of its kind and says so; once it can be read it counts
/// what it holds.
#[test]
fn a_record_that_cannot_be_read_counts_one() {
    for (space, kind, readable) in [
        (
            "compute",
            "instances",
            instance(Uuid::now_v7(), 5, "running", None),
        ),
        ("storage", "volumes", volume(5, Value::Null)),
        ("images", "images", image()),
        ("network", "networks", network()),
    ] {
        let k = key(&format!("{space}/{WEB}/{kind}/a"));
        let mut organization = Organization::default();
        take(&mut organization, &k, 1, Some(b"damaged"));
        let used = organization.used(None);
        let ones = [used.instances, used.volumes, used.images, used.networks];
        assert_eq!(ones.iter().sum::<u64>(), 1, "{kind}");
        assert_eq!(used.unreadable, 1, "{kind}");
        assert_eq!((used.vcpus, used.memory_mib, used.storage_gib), (0, 0, 0));
        take(&mut organization, &k, 2, Some(&readable));
        let again = organization.used(None);
        assert_eq!(again.unreadable, 0, "{kind}");
        let ones = [again.instances, again.volumes, again.images, again.networks];
        assert_eq!(ones.iter().sum::<u64>(), 1, "{kind}");
        take(&mut organization, &k, 3, None);
        assert_eq!(organization, Organization::default(), "{kind}");
    }
}

/// A boot disk is counted once and at the larger size, through its life.
#[test]
fn a_boot_disk_counts_once_at_the_larger_size() {
    let uid = Uuid::now_v7();
    let (i, v) = (
        key(&format!("compute/{WEB}/instances/a")),
        key(&format!("storage/{WEB}/volumes/a-boot")),
    );
    let mut organization = Organization::default();
    let mut revision = 0;
    let mut step = |key: &Key, value: Option<Vec<u8>>, storage_gib, volumes, what: &str| {
        revision += 1;
        take(&mut organization, key, revision, value.as_deref());
        let used = organization.used(None);
        assert_eq!(
            (used.storage_gib, used.volumes),
            (storage_gib, volumes),
            "{what}"
        );
    };
    let asks = |gib| Some(instance(uid, gib, "running", Some("n1")));
    step(&i, asks(10), 10, 0, "before its volume");
    step(&v, Some(volume(10, boot_of(uid))), 10, 0, "with it");
    step(&i, asks(20), 20, 0, "the instance's grow");
    step(
        &v,
        Some(volume(20, boot_of(uid))),
        20,
        0,
        "and the volume's",
    );
    step(&i, None, 20, 0, "the instance is gone, its volume going");
    step(&v, Some(volume(20, Value::Null)), 20, 1, "or kept");
    step(&v, None, 0, 0, "and deleted");
    assert_eq!(organization, Organization::default(), "nothing is left");
}

/// One random change of a record: what it is now, or `None` for a delete.
fn random(rng: &mut SplitMix64, rows: &BTreeMap<Key, (u64, Vec<u8>)>) -> (Key, Option<Vec<u8>>) {
    let at = if rng.below(2) == 0 { "web" } else { "shop" };
    let name = rng.below(4);
    // The instances' uids are few, so that a boot volume meets its instance.
    let uid = |name: u64| Uuid::from_u128(u128::from(name) + if at == "web" { 1 } else { 100 });
    let path = format!("orgs/acme/projects/{at}");
    let gib = rng.below(50) + 1;
    let (key, value) = match rng.below(12) {
        0..=3 => {
            let power = ["running", "stopped"][rng.below(2) as usize];
            let node = [None, Some("n1")][rng.below(2) as usize];
            let boot = gib * rng.below(2);
            let value = instance(uid(name), boot, power, node);
            (key(&format!("compute/{path}/instances/i{name}")), value)
        }
        4..=6 => {
            let value = volume(gib, boot_of(uid(name)));
            (key(&format!("storage/{path}/volumes/i{name}-boot")), value)
        }
        7..=8 => {
            let owner = [Value::Null, json!({"image": uid(name)})][rng.below(2) as usize].clone();
            (
                key(&format!("storage/{path}/volumes/v{name}")),
                volume(gib, owner),
            )
        }
        9 => (key(&format!("images/{path}/images/g{name}")), image()),
        10 => (key(&format!("network/{path}/networks/w{name}")), network()),
        _ => (
            key(&format!("tenancy/orgs/acme/projects/p{name}")),
            b"{}".to_vec(),
        ),
    };
    if rows.contains_key(&key) && rng.below(3) == 0 {
        return (key, None);
    }
    let damaged = rng.below(12) == 0 && !key.as_str().starts_with("tenancy");
    (key, Some(if damaged { b"damaged".to_vec() } else { value }))
}

/// Whatever is made, changed and deleted, in whichever order a build's pages and the changes kept beside
/// them come in: an organization equals a full count, after the build and after each change that follows,
/// project by project, and once all is gone nothing is left. Each keyspace is read at a moment of its own.
#[test]
fn an_organization_equals_a_full_count_after_every_step() {
    for seed in 0..300 {
        let mut rng = SplitMix64::new(seed);
        let mut rows: BTreeMap<Key, (u64, Vec<u8>)> = BTreeMap::new();
        let mut revision = 0;
        let (before, during) = (rng.below(30), rng.below(30));
        let read_at: Vec<u64> = KEYSPACES.map(|_| before + rng.below(during + 1)).to_vec();
        let mut organization = Organization::default();
        let mut kept = Vec::new();
        for step in 0..before + during + 40 {
            for (space, _) in KEYSPACES
                .iter()
                .zip(&read_at)
                .filter(|(_, at)| **at == step)
            {
                let mine = rows.iter().filter(|(k, _)| k.as_str().starts_with(space));
                for (key, (revision, value)) in mine {
                    take(&mut organization, key, *revision, Some(value));
                }
            }
            if step == before + during + 1 {
                for (key, revision, value) in kept.drain(..) {
                    let value: Option<Vec<u8>> = value;
                    take(&mut organization, &key, revision, value.as_deref());
                }
            }
            let (key, value) = random(&mut rng, &rows);
            revision += 1;
            match &value {
                Some(value) => drop(rows.insert(key.clone(), (revision, value.clone()))),
                None => drop(rows.remove(&key)),
            }
            if step > before + during {
                take(&mut organization, &key, revision, value.as_deref());
                for of in [org("acme"), project("web"), project("shop")] {
                    let used = organization.used(of.project.as_ref());
                    assert_eq!(
                        used,
                        full_count(&rows, &of),
                        "seed {seed}, step {step}, {of:?}"
                    );
                }
            } else if step >= before {
                kept.push((key, revision, value));
            }
        }
        for key in rows.into_keys() {
            revision += 1;
            take(&mut organization, &key, revision, None);
        }
        assert_eq!(organization, Organization::default(), "seed {seed}");
    }
}

/// A build's thread held before a page: of which organization, and how it goes on.
#[derive(Clone)]
struct Held {
    of: Name,
    pages: Arc<AtomicUsize>,
    go: Arc<(Mutex<bool>, std::sync::Condvar)>,
}

impl Held {
    fn new(of: &str) -> Self {
        Self {
            of: n(of),
            pages: Arc::default(),
            go: Arc::default(),
        }
    }

    fn ledger(&self, limits: Limits) -> Arc<Ledger> {
        let held = self.clone();
        let before_page = move |org: &Name| {
            if *org == held.of {
                held.pages.fetch_add(1, SeqCst);
                let (go, told) = &*held.go;
                let wait = Duration::from_secs(30);
                let goes = go.lock().unwrap();
                drop(told.wait_timeout_while(goes, wait, |go| !*go).unwrap());
            }
        };
        Arc::new(Ledger::with(Limits {
            before_page: Arc::new(before_page),
            ..limits
        }))
    }

    async fn reached(&self) {
        while self.pages.load(SeqCst) == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    fn go(&self) {
        *self.go.0.lock().unwrap() = true;
        self.go.1.notify_all();
    }
}

async fn put(store: &Store, k: &str, value: Vec<u8>) -> u64 {
    let put = store.put(key(k), value, Precondition::None);
    put.await.unwrap()
}

/// Through a store, with pages of three: each answer equals a full count of what is stored then, for the
/// organization and for each project, and a second organization's records are not in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_answer_equals_a_full_count_of_the_store() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let limits = Limits {
        page: 3,
        ..Limits::default()
    };
    let ledger = Ledger::with(limits);
    let other = network();
    put(&store, "network/orgs/acme-2/projects/web/networks/a", other).await;
    let mut rng = SplitMix64::new(145);
    let mut rows = BTreeMap::new();
    for step in 0..120 {
        let (key, value) = random(&mut rng, &rows);
        match value {
            Some(value) => {
                let put = store.put(key.clone(), value.clone(), Precondition::None);
                rows.insert(key, (put.await.unwrap(), value));
            }
            None => {
                let gone = store.delete(key.clone(), Precondition::None);
                gone.await.unwrap();
                rows.remove(&key);
            }
        }
        if step < 40 {
            continue;
        }
        for of in [org("acme"), project("web"), project("shop")] {
            let recount = step % 20 == 0;
            let used = ledger.used(&store, of.clone(), recount).await.unwrap();
            assert_eq!(used, full_count(&rows, &of), "step {step}, {of:?}");
        }
    }
    let other = ledger.used(&store, org("acme-2"), false).await.unwrap();
    assert_eq!((other.networks, other.instances), (1, 0));
    let nobody = ledger.used(&store, org("nobody"), false).await.unwrap();
    assert_eq!(nobody, QuotaUse::default());
    store.shutdown().await.unwrap();
}

/// While one organization is slow to read, another is counted, and what changes in the slow one meanwhile
/// is in its count once it is there: a record made, one deleted that a page will not have, one made and
/// deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_build_holds_up_no_other_and_misses_nothing() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let at = |name: &str| format!("network/{WEB}/networks/{name}");
    put(&store, &at("old"), network()).await;
    put(&store, &at("stays"), network()).await;
    put(
        &store,
        "network/orgs/quick/projects/web/networks/a",
        network(),
    )
    .await;
    let held = Held::new("acme");
    let ledger = held.ledger(Limits::default());
    let slow = tokio::spawn({
        let (ledger, store) = (ledger.clone(), store.clone());
        async move { ledger.used(&store, org("acme"), false).await }
    });
    held.reached().await;
    let quick = ledger.used(&store, org("quick"), false).await.unwrap();
    assert_eq!(quick.networks, 1);
    put(&store, &at("new"), network()).await;
    let delete = async |name: &str| {
        let gone = store.delete(key(&at(name)), Precondition::None);
        gone.await.unwrap();
    };
    delete("old").await;
    put(&store, &at("brief"), network()).await;
    delete("brief").await;
    assert!(!slow.is_finished());
    held.go();
    assert_eq!(slow.await.unwrap().unwrap().networks, 2);
    store.shutdown().await.unwrap();
}

/// A question that waits longer than it may is told so; the build goes on, and the next one is answered by
/// it: nothing is read again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_goes_on_without_who_asked() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    put(&store, &format!("network/{WEB}/networks/a"), network()).await;
    let held = Held::new("acme");
    let ledger = held.ledger(Limits {
        answer_within: Duration::from_millis(300),
        ..Limits::default()
    });
    let late = ledger.used(&store, org("acme"), false).await;
    assert!(matches!(late, Err(StoreError::Unavailable)), "{late:?}");
    held.go();
    let used = loop {
        if let Ok(used) = ledger.used(&store, org("acme"), false).await {
            break used;
        }
    };
    assert_eq!(used.networks, 1);
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len(), "read once");
    store.shutdown().await.unwrap();
}

/// More changes than are kept while an organization is read: what was kept is dropped, and who waits has
/// it read again, to the right end.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn more_changes_than_are_kept_begin_the_build_again() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let held = Held::new("acme");
    let ledger = held.ledger(Limits {
        kept: 3,
        ..Limits::default()
    });
    let asks = tokio::spawn({
        let (ledger, store) = (ledger.clone(), store.clone());
        async move { ledger.used(&store, org("acme"), false).await }
    });
    held.reached().await;
    for i in 0..5 {
        put(&store, &format!("network/{WEB}/networks/w{i}"), network()).await;
    }
    // The second build began beside the first, which is still held.
    while held.pages.load(SeqCst) < 2 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    held.go();
    assert_eq!(asks.await.unwrap().unwrap().networks, 5);
    store.shutdown().await.unwrap();
}

/// A task as it runs, with `acme` built and `other` being built.
async fn a_task(store: &Store) -> (Task, watch::Receiver<Build>) {
    let (asks, _) = mpsc::channel(1);
    let mut task = Task {
        store: store.clone(),
        asks: asks.downgrade(),
        organizations: HashMap::new(),
        builds: 0,
        limits: Limits::default(),
    };
    let built = of_rows(&[(&format!("network/{WEB}/networks/a"), network())]);
    task.organizations.insert(n("acme"), State::Built(built));
    let places = Arc::new(Semaphore::new(1));
    task.build(n("other"), places.acquire_owned().await.unwrap());
    let Found::Building(ends) = task.found(&org("other")) else {
        panic!("it is being built");
    };
    (task, ends)
}

/// A watch that lagged, or a snapshot, drops what was built and ends the builds, whose end then changes
/// nothing: also not the build that began after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_that_was_cut_drops_everything() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (mut task, ends) = a_task(&store).await;
    assert!(task.changed(Err(StoreError::WatchLagged)).is_continue());
    assert!(task.organizations.is_empty());
    assert_eq!(*ends.borrow(), Build::Ended);
    task.built(n("other"), 1, Ok(Organization::default()));
    assert!(task.organizations.is_empty(), "the end of a build given up");
    let places = Arc::new(Semaphore::new(1));
    task.build(n("other"), places.acquire_owned().await.unwrap());
    task.built(n("other"), 1, Ok(Organization::default()));
    assert!(matches!(task.found(&org("other")), Found::Building(_)));
    task.built(n("other"), 2, Ok(Organization::default()));
    assert!(matches!(task.found(&org("other")), Found::Use(_)));
    assert!(task.changed(Err(StoreError::Closed)).is_break());
    store.shutdown().await.unwrap();
}

/// A build that fails is told to who waits and leaves nothing behind: the next question begins another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_that_fails_leaves_nothing() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (mut task, ends) = a_task(&store).await;
    task.built(n("other"), 1, Err(StoreError::Unavailable));
    assert_eq!(*ends.borrow(), Build::Failed);
    assert!(matches!(task.found(&org("other")), Found::NotBuilt));
    assert!(matches!(task.found(&org("acme")), Found::Use(_)));
    store.shutdown().await.unwrap();
}

/// The copy is read only once it holds all up to the confirmation of the lead: one that is behind it is
/// refused at its first page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copy_behind_the_confirmation_is_not_read() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let k = format!("network/{WEB}/networks/a");
    let revision = put(&store, &k, network()).await;
    let index = store.confirm_leader_index().await.unwrap();
    assert!(index >= revision, "the confirmation covers the write");
    let read = |index| read_copy(&store, &n("acme"), index, &Limits::default());
    assert_eq!(read(index).unwrap().used(None).networks, 1);
    let behind = read(index + 1);
    assert!(matches!(behind, Err(StoreError::Unavailable)), "{behind:?}");
    store.shutdown().await.unwrap();
}

/// Across changes of lead, what was built stays right without being read again; the replica that does not
/// lead answers and builds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_built_stays_right_across_a_change_of_lead() {
    let net = TestNet::default();
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let mut stores = Vec::new();
    for (id, dir) in (1..).zip(&dirs) {
        let config = torngat_store::default_config();
        let store = Store::open(dir.path(), id, config, net.factory(id));
        let store = store.await.unwrap();
        net.register(id, store.raft().clone());
        stores.push(store);
    }
    let members = [1, 2].map(|id| (id, torngat_store::Node::default()));
    stores[0].initialize(members.into()).await.unwrap();
    let wait = Duration::from_secs(20);
    let led = stores[0].raft().wait(Some(wait));
    let led = led.metrics(|m| m.current_leader.is_some(), "a leader");
    let first = led.await.unwrap().current_leader.unwrap();
    let (a, b) = (&stores[first as usize - 1], &stores[2 - first as usize]);
    let leads = async |store: &Store| {
        let until = tokio::time::Instant::now() + wait;
        while store.confirm_leader().await.is_err() {
            assert!(tokio::time::Instant::now() < until, "no lead");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    leads(a).await;
    let held = Held::new("acme");
    held.go();
    let ledger = held.ledger(Limits::default());
    let at = |name: &str| format!("network/{WEB}/networks/{name}");
    put(a, &at("a"), network()).await;
    let used = ledger.used(a, org("acme"), false).await.unwrap();
    assert_eq!(used.networks, 1);
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len());

    a.transfer_leader(b.id(), wait).await.unwrap();
    leads(b).await;
    let refused = ledger.used(a, org("acme"), false).await;
    let not_leader = matches!(refused, Err(StoreError::NotLeader { .. }));
    assert!(not_leader, "{refused:?}");
    let refused = ledger.used(a, org("other"), false).await;
    assert!(refused.is_err(), "{refused:?}");
    put(b, &at("b"), network()).await;
    put(b, &at("c"), network()).await;
    let gone = b.delete(key(&at("a")), Precondition::None);
    gone.await.unwrap();

    b.transfer_leader(a.id(), wait).await.unwrap();
    leads(a).await;
    let used = ledger.used(a, org("acme"), false).await.unwrap();
    assert_eq!(used.networks, 2);
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len(), "read once");
    for store in &stores {
        store.shutdown().await.unwrap();
    }
}

/// Nothing but the watch's reader and a build's reader changes an entry: outside this module the ledger is
/// only asked, and in it a change is taken in at three places: from the watch, from what was kept of it
/// during a build, and from the copy that a build reads.
#[test]
fn only_the_watch_and_a_build_change_an_entry() {
    let (_, lib) = scan_words("src/lib.rs", &["ledger"]);
    let asked: Vec<&str> = lib
        .iter()
        .filter_map(|l| l.split("names ledger: ").nth(1))
        .collect();
    assert_eq!(
        asked.iter().map(|l| l.trim()).collect::<Vec<_>>(),
        [
            "mod ledger;",
            "pub use ledger::QuotaUse;",
            "ledger: Arc<ledger::Ledger>,",
            "ledger: Arc::default(),",
            "Scope::Organization { org } => ledger::Of { org, project: None },",
            "Scope::Project { org, project } => ledger::Of {",
            "Ok(h.ledger.used(&h.store, of, recount).await?)",
        ]
    );
    let (_, takes) = scan_words("src/ledger.rs", &["organization.take", "entries"]);
    assert_eq!(takes.len(), 7, "{takes:#?}");
}

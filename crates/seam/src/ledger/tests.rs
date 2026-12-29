//! The ledger against a count of the same records made another way, in the orders that the watch and
//! a build can take, and through a store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod limits;

use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_store::Precondition;
use torngat_store::testnet::{SplitMix64, TestNet};
use uuid::Uuid;

use super::QuotaAsk::{AtOnce, Recount, Wait};
use super::*;
use crate::tests::project_end::{keep_the_log, logged_by};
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

/// `instance` with these of the marks `parked`, `start_asked` and `delete_time`, and `keep` of its boot
/// disk, if it has one.
fn marked(instance: &[u8], marks: &[&str]) -> Vec<u8> {
    let mut v: Value = serde_json::from_slice(instance).unwrap();
    for mark in marks {
        match *mark {
            "delete_time" => v["metadata"][mark] = json!("2026-01-02T00:00:00Z"),
            "keep" if v["spec"]["boot_disk"].is_null() => {}
            "keep" => v["spec"]["boot_disk"][mark] = json!(true),
            mark => v["status"][mark] = json!(true),
        }
    }
    serde_json::to_vec(&v).unwrap()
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
                let (spec, status) = (&v["spec"], &v["status"]);
                let off = spec["power_state"] == "stopped"
                    && (status["parked"] == true || status["node"].is_null());
                let starts =
                    status["start_asked"] == true && v["metadata"]["delete_time"].is_null();
                if !v.is_null() && (!off || starts) {
                    used.vcpus += v["spec"]["vcpus"].as_u64().unwrap_or(0);
                    used.memory_mib += v["spec"]["memory_mib"].as_u64().unwrap_or(0);
                }
                // A boot disk to be kept is a volume by what its instance says, never by its own record.
                used.volumes += u64::from(spec["boot_disk"]["keep"] == true);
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
    let defaults = (key.as_str() == quotas::DEFAULTS).then_some((Kind::Limits, None));
    let of = defaults.or_else(|| count::place(key).map(|(kind, _, project)| (kind, project)));
    let Some((kind, project)) = of else {
        return;
    };
    let change = Change {
        counts: value.map(|v| count::counts(kind, key, v)),
        key: key.clone(),
        project,
        revision,
    };
    to.take(change).expect("it fits the sums");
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
    let (on, off) = (Some("n1"), None);
    for (power, node, marks, want) in [
        ("stopped", on, &["parked"][..], stopped),
        ("stopped", on, &["parked", "start_asked"], running),
        ("stopped", off, &["start_asked"], running),
        ("stopped", on, &["start_asked"], running),
        // A delete leaves the mark of a start, which is not granted any more.
        (
            "stopped",
            on,
            &["parked", "start_asked", "delete_time"],
            stopped,
        ),
        ("stopped", off, &["start_asked", "delete_time"], stopped),
        // Its node holds it until it is gone.
        ("stopped", on, &["start_asked", "delete_time"], running),
        ("running", on, &["delete_time"], running),
    ] {
        let value = marked(&instance(uid, 0, power, node), marks);
        let organization = of_rows(&[(&at("instances"), value)]);
        let what = format!("{power} {node:?} {marks:?}");
        assert_eq!(organization.used(None), want, "{what}");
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

/// A boot disk to be kept is one of the volumes from its instance's record on, once, also with its own
/// record there; so the delete that leaves it to the customer changes nothing of that.
#[test]
fn a_boot_disk_to_be_kept_is_a_volume_from_its_instance_on() {
    let uid = Uuid::now_v7();
    let (i, v) = (
        key(&format!("compute/{WEB}/instances/a")),
        key(&format!("storage/{WEB}/volumes/a-boot")),
    );
    let plain = instance(uid, 10, "running", Some("n1"));
    let keeps = marked(&plain, &["keep"]);
    let mut organization = Organization::default();
    for (at, (key, value, holds, what)) in (1..).zip([
        (&i, Some(plain.clone()), (10, 0), "not to be kept"),
        (&i, Some(keeps.clone()), (10, 1), "to be kept"),
        (&v, Some(volume(10, boot_of(uid))), (10, 1), "it is made"),
        (&i, Some(plain), (10, 0), "not to be kept any more"),
        (&i, Some(keeps), (10, 1), "to be kept again"),
        // The one write that ends the instance: first the one, then the other.
        (&i, None, (10, 0), "the instance is gone"),
        (&v, Some(volume(10, Value::Null)), (10, 1), "it is left"),
        (&v, None, (0, 0), "it is deleted"),
    ]) {
        take(&mut organization, key, at, value.as_deref());
        let used = organization.used(None);
        assert_eq!((used.storage_gib, used.volumes), holds, "{what}");
    }
    assert_eq!(organization, Organization::default());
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
            let mut marks = vec!["parked", "start_asked", "delete_time", "keep"];
            marks.retain(|_| rng.below(2) == 0);
            let value = marked(&instance(uid(name), boot, power, node), &marks);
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
            for ((space, first), _) in KEYSPACES
                .iter()
                .zip(&read_at)
                .filter(|(_, at)| **at == step)
            {
                let under = format!("{space}/{first}/");
                let mine = (rows.iter()).filter(|(k, _)| k.as_str().starts_with(&under));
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

    /// Holds the next build, and counts its pages from none.
    fn hold(&self) {
        *self.go.0.lock().unwrap() = false;
        self.pages.store(0, SeqCst);
    }
}

impl Ledger {
    /// What `of` holds, of its quota.
    async fn used(&self, store: &Store, of: Of, how: QuotaAsk) -> Result<QuotaUse, StoreError> {
        self.quota(store, of, how).await.map(|quota| quota.used)
    }
}

/// `ledger` asked about `of` by a task of its own.
fn asking(
    ledger: &Arc<Ledger>,
    store: &Store,
    of: Of,
    how: QuotaAsk,
) -> tokio::task::JoinHandle<Result<QuotaUse, StoreError>> {
    let (ledger, store) = (ledger.clone(), store.clone());
    tokio::spawn(async move { ledger.used(&store, of, how).await })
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
            let ask = if step % 20 == 0 { Recount } else { Wait };
            let used = ledger.used(&store, of.clone(), ask).await.unwrap();
            assert_eq!(used, full_count(&rows, &of), "step {step}, {of:?}");
        }
    }
    let other = ledger.used(&store, org("acme-2"), Wait).await.unwrap();
    assert_eq!((other.networks, other.instances), (1, 0));
    let nobody = ledger.used(&store, org("nobody"), Wait).await.unwrap();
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
    let slow = asking(&ledger, &store, org("acme"), Wait);
    held.reached().await;
    let quick = ledger.used(&store, org("quick"), Wait).await.unwrap();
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
    let late = ledger.used(&store, org("acme"), Wait).await;
    assert!(matches!(late, Err(StoreError::Unavailable)), "{late:?}");
    held.go();
    let used = loop {
        if let Ok(used) = ledger.used(&store, org("acme"), Wait).await {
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
    let asks = asking(&ledger, &store, org("acme"), Wait);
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

/// A build that was given up reads no further page and gives its place back: with one place, the build
/// that takes its turn begins only then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_that_was_given_up_stops_and_frees_its_place() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let held = Held::new("acme");
    let ledger = held.ledger(Limits {
        builds: 1,
        kept: 3,
        ..Limits::default()
    });
    let asks = asking(&ledger, &store, org("acme"), Wait);
    held.reached().await;
    for i in 0..5 {
        put(&store, &format!("network/{WEB}/networks/w{i}"), network()).await;
    }
    // Once this is answered, the ledger has seen the five.
    let now = ledger.used(&store, org("acme"), AtOnce).await;
    assert!(matches!(now, Err(StoreError::Unavailable)), "{now:?}");
    assert_eq!(held.pages.load(SeqCst), 1, "the next waits for the place");
    held.go();
    assert_eq!(asks.await.unwrap().unwrap().networks, 5);
    let pages = held.pages.load(SeqCst);
    assert_eq!(pages, 1 + KEYSPACES.len(), "the first read no other page");
    store.shutdown().await.unwrap();
}

/// Who asks for an organization that is being built waits for that build and takes no place of its own:
/// of the two there are, the other stays free, and the records are read once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn who_asks_second_waits_for_the_same_build() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let held = Held::new("acme");
    let ledger = held.ledger(Limits {
        builds: 2,
        ..Limits::default()
    });
    let first = asking(&ledger, &store, org("acme"), Wait);
    held.reached().await;
    for _ in 0..3 {
        let now = ledger.used(&store, org("acme"), AtOnce).await;
        assert!(matches!(now, Err(StoreError::Unavailable)), "{now:?}");
    }
    let second = asking(&ledger, &store, org("acme"), Wait);
    let other = ledger.used(&store, org("other"), Wait).await;
    assert_eq!(other.unwrap(), QuotaUse::default());
    assert!(!first.is_finished() && !second.is_finished());
    held.go();
    for asked in [first, second] {
        assert_eq!(asked.await.unwrap().unwrap(), QuotaUse::default());
    }
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len(), "read once");
    store.shutdown().await.unwrap();
}

/// Stores a record of its own for `org`.
async fn organization(store: &Store, org: &str) {
    let own = key(&format!("tenancy/organizations/{org}"));
    let made = store.put(own, b"{}".to_vec(), Precondition::Absent).await;
    made.unwrap();
}

/// A question of the customers' API about a name that is no organization begins no count and leaves nothing
/// in memory; made, the organization is counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_name_that_is_no_organization_is_not_counted_for_the_customers() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let held = Held::new("beta");
    let ledger = held.ledger(Limits::default());
    for name in ["beta", "gamma", "delta", "beta"] {
        let now = ledger.customers_quota(&store, org(name)).await;
        assert!(matches!(now, Err(StoreError::Unavailable)), "{now:?}");
    }
    // The task that has the counts was not even begun.
    assert!(ledger.task.lock().unwrap().is_none());
    organization(&store, "beta").await;
    while held.pages.load(SeqCst) == 0 {
        let now = ledger.customers_quota(&store, org("beta")).await;
        assert!(matches!(now, Err(StoreError::Unavailable)), "{now:?}");
    }
    held.go();
    let used = ledger.used(&store, org("beta"), Wait).await;
    assert_eq!(used.unwrap(), QuotaUse::default());
    let quota = ledger.customers_quota(&store, org("beta")).await;
    assert_eq!(quota.unwrap().used, QuotaUse::default());
    store.shutdown().await.unwrap();
}

/// The customers' questions wait for no count, and one more than their number at once is refused at once.
/// While they are at their number, another organization's write has its place and the operator an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_customers_questions_are_few_and_wait_for_no_count() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    for org in ["acme", "other"] {
        organization(&store, org).await;
    }
    let held = Held::new("acme");
    let ledger = held.ledger(Limits::default());
    for _ in 0..2 * CUSTOMERS {
        let now = ledger.customers_quota(&store, org("acme")).await;
        assert!(matches!(now, Err(StoreError::Unavailable)), "{now:?}");
    }
    held.reached().await;
    let other = async || loop {
        if let Ok(quota) = ledger.customers_quota(&store, org("other")).await {
            return quota.used;
        }
    };
    assert_eq!(other().await, QuotaUse::default());

    let many = u32::try_from(CUSTOMERS).unwrap();
    let all = ledger.customers.try_acquire_many(many).unwrap();
    let more = ledger.customers_quota(&store, org("other")).await;
    assert!(matches!(more, Err(StoreError::Unavailable)), "{more:?}");
    let used = ledger.used(&store, org("other"), Wait).await;
    assert_eq!(used.unwrap(), QuotaUse::default());
    let at = key("network/orgs/other/projects/web/networks/a");
    let adds = Adds::of([(&at, network().as_slice(), None)]);
    let place = ledger.admit(&store, adds.unwrap().unwrap()).await;
    assert!(place.is_ok(), "{place:?}");
    drop(all);
    assert_eq!(other().await, QuotaUse::default());
    held.go();
    store.shutdown().await.unwrap();
}

/// While an organization is counted again, others who ask are answered from what was counted, with what
/// changes meanwhile; who asked for the recount waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_recount_holds_up_nobody_else() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let at = |name: &str| format!("network/{WEB}/networks/{name}");
    put(&store, &at("a"), network()).await;
    let held = Held::new("acme");
    let ledger = held.ledger(Limits::default());
    held.go();
    let used = ledger.used(&store, org("acme"), Wait).await.unwrap();
    assert_eq!(used.networks, 1);
    held.hold();
    let recount = asking(&ledger, &store, org("acme"), Recount);
    held.reached().await;
    put(&store, &at("b"), network()).await;
    for how in [Wait, AtOnce] {
        let used = ledger.used(&store, org("acme"), how).await.unwrap();
        assert_eq!(used.networks, 2, "{how:?}");
    }
    assert!(!recount.is_finished());
    held.go();
    assert_eq!(recount.await.unwrap().unwrap().networks, 2);
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len(), "read again");
    store.shutdown().await.unwrap();
}

/// A task as it runs, with `acme` built and `other` being built.
fn a_task(store: &Store) -> (Task, watch::Receiver<Goes>) {
    let (asks, _) = mpsc::channel(1);
    let mut task = Task {
        store: store.clone(),
        asks: asks.downgrade(),
        organizations: HashMap::new(),
        builds: 0,
        places: Arc::new(Semaphore::new(1)),
        write_places: Places::new(mpsc::unbounded_channel().0),
        limits: Limits::default(),
    };
    let built = of_rows(&[(&format!("network/{WEB}/networks/a"), network())]);
    let known = task.organizations.entry(n("acme")).or_default();
    known.built = Some(built);
    let Found::Building(goes) = task.found(org("other"), false) else {
        panic!("it is being built");
    };
    (task, goes)
}

fn networks(task: &mut Task, of: &str) -> u64 {
    match task.found(org(of), false) {
        Found::Quota(quota) => quota.used.networks,
        Found::Building(_) => panic!("{of} is not counted"),
    }
}

/// The new sums take the place of the old ones, and the log names the organization only when the two
/// differ; a recount that fails leaves the old ones.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_recount_says_when_the_sums_were_wrong() {
    keep_the_log();
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (mut task, _) = a_task(&store);
    let rows = |of: &str, names: &[&str]| {
        let at = |name| format!("network/orgs/{of}/projects/web/networks/{name}");
        let keys: Vec<String> = names.iter().map(at).collect();
        let rows: Vec<_> = keys.iter().map(|k| (k.as_str(), network())).collect();
        of_rows(&rows)
    };
    let says = |of: &str| logged_by("ledger", of).len();
    for (of, again) in [("sums-right", vec!["a"]), ("sums-wrong", vec!["a", "b"])] {
        let known = task.organizations.entry(n(of)).or_default();
        known.built = Some(rows(of, &["a"]));
        let Found::Building(goes) = task.found(org(of), true) else {
            panic!("it is counted again");
        };
        assert_eq!(networks(&mut task, of), 1);
        task.built(n(of), task.builds, Ok(rows(of, &again)));
        assert_eq!(*goes.borrow(), Goes::Counted);
        assert_eq!(networks(&mut task, of), again.len() as u64);
        assert_eq!(says(of), again.len() - 1, "{of}");
    }
    let _ = task.found(org("acme"), true);
    task.built(n("acme"), task.builds, Err(StoreError::Unavailable));
    assert_eq!(networks(&mut task, "acme"), 1);
    store.shutdown().await.unwrap();
}

/// A change that takes away more than was summed drops the organization, with a line in the log, and it is
/// counted again. In a build it fails the build.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_that_does_not_fit_the_sums_drops_them() {
    keep_the_log();
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (mut task, _) = a_task(&store);
    let k = "network/orgs/misfit/projects/web/networks/a";
    let broken = || {
        let mut organization = of_rows(&[(k, network())]);
        organization.projects.clear();
        organization
    };
    let gone = || Event {
        key: key(k),
        revision: 9,
        value: None,
    };
    let known = task.organizations.entry(n("misfit")).or_default();
    known.built = Some(broken());
    task.record(gone());
    assert_eq!(logged_by("ledger", "misfit").len(), 1);
    let Found::Building(goes) = task.found(org("misfit"), false) else {
        panic!("it is counted again");
    };
    let build = task.build_of(&n("misfit"), task.builds).unwrap();
    build.kept = Some(Vec::new());
    task.record(gone());
    task.built(n("misfit"), task.builds, Ok(broken()));
    assert_eq!(*goes.borrow(), Goes::Failed);
    assert!(!task.organizations.contains_key(&n("misfit")));
    store.shutdown().await.unwrap();
}

/// The log names the key of a record that cannot be read, once, and nothing of what it holds.
#[test]
fn the_log_names_a_damaged_record_and_not_its_content() {
    keep_the_log();
    let k = key(&format!("compute/{WEB}/instances/damaged-one"));
    let mut organization = Organization::default();
    for (revision, value) in [(1, r#"{"spec": "Marker-7c1f"}"#), (2, "Marker-7c1f")] {
        take(&mut organization, &k, revision, Some(value.as_bytes()));
    }
    let said = logged_by("ledger", "damaged-one");
    assert_eq!(said.len(), 1, "{said:?}");
    assert!(said[0].contains("a record cannot be read"), "{said:?}");
    assert!(said[0].contains(k.as_str()), "{said:?}");
    assert_eq!(logged_by("", "Marker-7c1f"), [] as [String; 0]);
}

/// A watch that lagged, or a snapshot, drops what was built and ends the builds, whose end then changes
/// nothing: also not the build that began after.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_watch_that_was_cut_drops_everything() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (mut task, goes) = a_task(&store);
    assert!(task.changed(Err(StoreError::WatchLagged)).is_continue());
    assert!(task.organizations.is_empty());
    assert!(goes.has_changed().is_err(), "given up");
    task.built(n("other"), 1, Ok(Organization::default()));
    assert!(task.organizations.is_empty(), "the end of a build given up");
    let found = task.found(org("other"), false);
    assert!(matches!(found, Found::Building(_)));
    task.built(n("other"), 1, Ok(Organization::default()));
    let found = task.found(org("other"), false);
    assert!(matches!(found, Found::Building(_)));
    task.built(n("other"), 2, Ok(Organization::default()));
    let found = task.found(org("other"), false);
    assert!(matches!(found, Found::Quota(_)));
    assert!(task.changed(Err(StoreError::Closed)).is_break());
    store.shutdown().await.unwrap();
}

/// A build that fails is told to who waits and leaves nothing behind: the next question begins another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_build_that_fails_leaves_nothing() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let (mut task, goes) = a_task(&store);
    task.built(n("other"), 1, Err(StoreError::Unavailable));
    assert_eq!(*goes.borrow(), Goes::Failed);
    assert!(!task.organizations.contains_key(&n("other")));
    let found = task.found(org("other"), false);
    assert!(matches!(found, Found::Building(_)));
    assert_eq!(task.builds, 2);
    assert_eq!(networks(&mut task, "acme"), 1);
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
    let (_goes, going) = watch::channel(Goes::On);
    let read = |index| read_copy(&store, &n("acme"), index, &going, &Limits::default());
    assert_eq!(read(index).unwrap().used(None).networks, 1);
    let behind = read(index + 1);
    assert!(matches!(behind, Err(StoreError::Unavailable)), "{behind:?}");
    store.shutdown().await.unwrap();
}

/// An organization that is deleted leaves the memory, and one made again under its name is counted from
/// its own records.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_organization_deleted_and_made_again_is_counted_anew() {
    let dir = TempDir::new().unwrap();
    let store = open(dir.path()).await;
    let own = "tenancy/organizations/acme";
    let at = |name: &str| format!("network/{WEB}/networks/{name}");
    put(&store, own, b"{}".to_vec()).await;
    for name in ["a", "b"] {
        put(&store, &at(name), network()).await;
    }
    let held = Held::new("acme");
    held.go();
    let ledger = held.ledger(Limits::default());
    let used = async |how| ledger.used(&store, org("acme"), how).await;
    assert_eq!(used(Wait).await.unwrap().networks, 2);
    for k in [&at("a"), &at("b"), own] {
        let gone = store.delete(key(k), Precondition::None);
        gone.await.unwrap();
    }
    let now = used(AtOnce).await;
    assert!(matches!(now, Err(StoreError::Unavailable)), "{now:?}");
    put(&store, own, b"{}".to_vec()).await;
    put(&store, &at("a"), network()).await;
    assert_eq!(used(Wait).await.unwrap().networks, 1);
    assert_eq!(held.pages.load(SeqCst), 2 * KEYSPACES.len());
    store.shutdown().await.unwrap();
}

/// How long a test waits for the replicas.
const REPLICAS: Duration = Duration::from_secs(20);

/// A replica in each of `dirs`, the one that leads first. A snapshot leaves nothing of the log.
async fn replicas(net: &TestNet, dirs: &[TempDir]) -> Vec<Store> {
    let mut stores = Vec::new();
    for (id, dir) in (1..).zip(dirs) {
        let config = openraft::Config {
            max_in_snapshot_log_to_keep: 0,
            ..torngat_store::default_config()
        };
        let store = Store::open(dir.path(), id, config, net.factory(id));
        let store = store.await.unwrap();
        net.register(id, store.raft().clone());
        stores.push(store);
    }
    let members = stores
        .iter()
        .map(|s| (s.id(), torngat_store::Node::default()));
    stores[0].initialize(members.collect()).await.unwrap();
    let first = leader(&stores).await;
    stores.swap(0, first);
    stores
}

/// Which of `stores` leads, once one does.
async fn leader(stores: &[Store]) -> usize {
    let until = Instant::now() + REPLICAS;
    loop {
        for (i, store) in stores.iter().enumerate() {
            if store.confirm_leader().await.is_ok() {
                return i;
            }
        }
        assert!(Instant::now() < until, "nobody leads");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// The lead goes from `from` to `to`.
async fn hand_over(from: &Store, to: &Store) {
    from.transfer_leader(to.id(), REPLICAS).await.unwrap();
    leader(std::slice::from_ref(to)).await;
}

/// The lead lost while an organization is read: who waits is not answered, and with the lead back it is
/// counted with what the other leader wrote meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_lead_lost_during_a_build_gives_no_wrong_count() {
    let net = TestNet::default();
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let stores = replicas(&net, &dirs).await;
    let (a, b) = (&stores[0], &stores[1]);
    let at = |name: &str| format!("network/{WEB}/networks/{name}");
    put(a, &at("a"), network()).await;
    let held = Held::new("acme");
    let ledger = held.ledger(Limits::default());
    let asked = asking(&ledger, a, org("acme"), Wait);
    held.reached().await;
    hand_over(a, b).await;
    for name in ["b", "c"] {
        put(b, &at(name), network()).await;
    }
    held.go();
    let refused = asked.await.unwrap();
    assert!(refused.is_err(), "{refused:?}");
    hand_over(b, a).await;
    let used = ledger.used(a, org("acme"), Wait).await.unwrap();
    assert_eq!(used.networks, 3);
    for store in &stores {
        store.shutdown().await.unwrap();
    }
}

/// A replica that counted, was cut off and is caught up by a snapshot reads its organizations again once
/// it leads, and answers right.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_snapshot_drops_what_was_counted_before_it() {
    let net = TestNet::default();
    let dirs = [(); 3].map(|()| TempDir::new().unwrap());
    let stores = replicas(&net, &dirs).await;
    let (a, others) = (&stores[0], &stores[1..]);
    let at = |name: &str| format!("network/{WEB}/networks/{name}");
    put(a, &at("a"), network()).await;
    let held = Held::new("acme");
    held.go();
    let ledger = held.ledger(Limits::default());
    let used = ledger.used(a, org("acme"), Wait).await.unwrap();
    assert_eq!(used.networks, 1);
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len());

    net.isolate(a.id());
    let b = &others[leader(others).await];
    let gone = b.delete(key(&at("a")), Precondition::None);
    gone.await.unwrap();
    let mut last = 0;
    for i in 0..30 {
        last = put(b, &at(&format!("w{i}")), network()).await;
    }
    for store in others {
        let wait = store.raft().wait(Some(REPLICAS));
        let applied = wait.applied_index_at_least(Some(last), "applied");
        applied.await.unwrap();
        store.raft().trigger().snapshot().await.unwrap();
        let made = wait.metrics(|m| m.snapshot.map(|l| l.index) >= Some(last), "snapshot");
        made.await.unwrap();
        store.raft().trigger().purge_log(last).await.unwrap();
        let purged = wait.metrics(|m| m.purged.map(|l| l.index) >= Some(last), "purged");
        purged.await.unwrap();
    }
    net.heal();
    let applied = a.raft().wait(Some(REPLICAS));
    let applied = applied.applied_index_at_least(Some(last), "caught up");
    applied.await.unwrap();
    let leads = &stores[leader(&stores).await];
    if leads.id() != a.id() {
        hand_over(leads, a).await;
    }
    let used = ledger.used(a, org("acme"), Wait).await.unwrap();
    assert_eq!(used.networks, 30);
    let pages = held.pages.load(SeqCst);
    assert_eq!(pages, 2 * KEYSPACES.len(), "read again after the snapshot");
    for store in &stores {
        store.shutdown().await.unwrap();
    }
}

/// Across changes of lead, what was built stays right without being read again; the replica that does not
/// lead answers and builds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_built_stays_right_across_a_change_of_lead() {
    let net = TestNet::default();
    let dirs = [TempDir::new().unwrap(), TempDir::new().unwrap()];
    let stores = replicas(&net, &dirs).await;
    let (a, b) = (&stores[0], &stores[1]);
    let held = Held::new("acme");
    held.go();
    let ledger = held.ledger(Limits::default());
    let at = |name: &str| format!("network/{WEB}/networks/{name}");
    put(a, &at("a"), network()).await;
    let used = ledger.used(a, org("acme"), Wait).await.unwrap();
    assert_eq!(used.networks, 1);
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len());

    hand_over(a, b).await;
    let refused = ledger.used(a, org("acme"), Wait).await;
    let not_leader = matches!(refused, Err(StoreError::NotLeader { .. }));
    assert!(not_leader, "{refused:?}");
    let refused = ledger.used(a, org("other"), Wait).await;
    assert!(refused.is_err(), "{refused:?}");
    put(b, &at("b"), network()).await;
    put(b, &at("c"), network()).await;
    let gone = b.delete(key(&at("a")), Precondition::None);
    gone.await.unwrap();

    hand_over(b, a).await;
    let used = ledger.used(a, org("acme"), Wait).await.unwrap();
    assert_eq!(used.networks, 2);
    assert_eq!(held.pages.load(SeqCst), KEYSPACES.len(), "read once");
    for store in &stores {
        store.shutdown().await.unwrap();
    }
}

/// Nothing but the watch's reader and a build's reader changes an entry: outside this module the ledger is
/// only asked, and in it a change is taken in at four places: from the watch, from what was kept of it
/// during a build, and from the copy that a build reads, the limits' defaults and the rest. A place of a
/// write changes none.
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
            "use crate::ledger::Adds;",
            "pub use ledger::{Quota, QuotaAsk, QuotaUse};",
            "ledger: Arc<ledger::Ledger>,",
            "ledger: Arc::default(),",
            // In tests alone (`with_held_counts`).
            "h.ledger = Arc::new(ledger::Ledger::held(before_page));",
            "Scope::Organization { org } => ledger::Of { org, project: None },",
            "Scope::Project { org, project } => ledger::Of {",
            "h.ledger.customers_quota(&h.store, of).await?",
            "_ => h.ledger.quota(&h.store, of, ask).await?,",
            "let refused = match h.ledger.admit(&h.store, adds).await {",
        ]
    );
    let words = ["organization.take", "built.take", "entries"];
    let (_, takes) = scan_words("src/ledger.rs", &words);
    assert_eq!(takes.len(), 8, "{takes:#?}");
    let words = [
        "entries.insert",
        "entries.remove",
        "built.take",
        ".entries.entry",
    ];
    let (_, takes) = scan_words("src/ledger/places.rs", &words);
    assert_eq!(takes, [] as [String; 0]);
}

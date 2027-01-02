//! The node index against the full read it replaces (the oracle), over generated store
//! histories, and its races: changes during its first read and during a rebuild, lost changes
//! (a lagged watch) and a state replaced wholesale (a snapshot installed under the watch), a
//! stream that starts before it is ready, which nodes a change wakes, and its end.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::atomic::Ordering::SeqCst;
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_store::testnet::TestNet;
use torngat_store::{Precondition, default_config};

use super::*;

/// #144 7d: the index of a voting member that does not lead.
mod follower;
mod suspension;

/// Histories run, each from its own seed (as the store simulation's default).
const SEEDS: u64 = 8;
/// Steps of each history.
const STEPS: usize = 120;

/// SplitMix64: a seed fixes the whole history. Four streams from it: the history's, the node
/// ids' (#181, [`maybe_node_uid`]) alone, and the provider networks' allocation records' (#144
/// S2-4n, [`write_record`]) alone, and the suspensions' (#552, [`write_suspension`]) alone, so that the history makes the same choices as it did before
/// node ids, records and suspensions.
struct Rng {
    state: u64,
    ids: u64,
    records: u64,
    suspensions: u64,
}

/// What the seed is mixed with for the node ids' stream (any constant other than 0).
const NODE_IDS: u64 = 0x6E6F_6465_5F69_6473;
/// What the seed is mixed with for the records' stream (any other constant).
const RECORDS: u64 = 0x7265_636F_7264_7321;
/// What the seed is mixed with for the suspensions' stream (any other constant).
const SUSPENSIONS: u64 = 0x6672_6565_7A65_7321;

impl Rng {
    fn new(seed: u64) -> Self {
        Self {
            state: seed,
            ids: seed ^ NODE_IDS,
            records: seed ^ RECORDS,
            suspensions: seed ^ SUSPENSIONS,
        }
    }

    fn step(state: &mut u64) -> u64 {
        *state = state.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = *state;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn next(&mut self) -> u64 {
        Self::step(&mut self.state)
    }

    /// [`Rng::below`] from the node ids' stream.
    fn id_below(&mut self, n: usize) -> usize {
        (Self::step(&mut self.ids) % n as u64) as usize
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }

    /// [`Rng::below`] from the records' stream.
    fn record_below(&mut self, n: usize) -> usize {
        (Self::step(&mut self.records) % n as u64) as usize
    }

    /// [`Rng::below`] from the suspensions' stream.
    fn suspension_below(&mut self, n: usize) -> usize {
        (Self::step(&mut self.suspensions) % n as u64) as usize
    }

    /// True with probability `percent` in 100.
    fn chance(&mut self, percent: u64) -> bool {
        self.next() % 100 < percent
    }

    fn pick<'a, T>(&mut self, of: &'a [T]) -> &'a T {
        &of[self.below(of.len())]
    }
}

/// The replica of `stores` (other than `not`) that leads, once it has committed a write of its
/// own term, within 30 s. A leader just elected may lose the election's aftermath to another one
/// and answer its first write `NotLeader { leader: None }` on a loaded machine (#139):
/// `believes_leader` alone is not "ready to be acted on". As `settle` in the store's tests.
pub(crate) async fn settled_leader(stores: &[Store], not: Option<u64>) -> Store {
    let key = torngat_store::Key::new("test", ["settled"]).unwrap();
    tokio::time::timeout(Duration::from_secs(30), async {
        loop {
            if let Some(s) = stores
                .iter()
                .find(|s| s.believes_leader() && Some(s.id()) != not)
                && s.put(key.clone(), b"1".to_vec(), Precondition::None)
                    .await
                    .is_ok()
            {
                return s.clone();
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    })
    .await
    .expect("a leader that commits a write")
}

pub(crate) async fn store() -> (TempDir, Store) {
    let (dir, store) = bare_store().await;
    // As `torngatd init` makes it.
    assert!(crate::sync_history::ensure_history(&store).await.unwrap());
    (dir, store)
}

/// Three voters on a slow election clock, so that only the test moves the lead.
pub(crate) async fn three() -> (Vec<TempDir>, Vec<Store>) {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let config = openraft::Config {
        heartbeat_interval: 300,
        election_timeout_min: 3000,
        election_timeout_max: 6000,
        ..default_config()
    };
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as u64 + 1;
        let s = Store::open(d.path(), id, config.clone(), net.factory(id))
            .await
            .unwrap();
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0]
        .initialize(
            (1..=3)
                .map(|id| (id, torngat_store::Node::default()))
                .collect(),
        )
        .await
        .unwrap();
    (dirs, stores)
}

/// A store with no history (made before histories existed).
pub(crate) async fn bare_store() -> (TempDir, Store) {
    let dir = TempDir::new().unwrap();
    let net = TestNet::default();
    let store = Store::open(dir.path(), 1, default_config(), net.factory(1))
        .await
        .unwrap();
    net.register(1, store.raft().clone());
    store
        .initialize(BTreeMap::from([(1, torngat_store::Node::default())]))
        .await
        .unwrap();
    store
        .raft()
        .wait(Some(Duration::from_secs(10)))
        .current_leader(1, "leader")
        .await
        .unwrap();
    (dir, store)
}

pub(crate) fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

/// Nodes the histories name; `n4` has no record, `n5` nothing at all.
const NODES: [&str; 5] = ["n1", "n2", "n3", "n4", "n5"];

pub(crate) fn projects() -> Vec<Scope> {
    vec![
        Scope::Project {
            org: n("acme"),
            project: n("web"),
        },
        Scope::Project {
            org: n("acme"),
            project: n("db"),
        },
    ]
}

/// The key of the operator's suspension of `scope` (#552), an organization or a project.
pub(crate) fn suspension_key(scope: &Scope) -> Key {
    Key::new("holds", scope.segments()).unwrap()
}

/// Suspends `scope`, with a record as the API writes it; the revision.
pub(crate) async fn suspension(store: &Store, scope: &Scope) -> u64 {
    suspension_at(store, scope, "stopped").await
}

/// Suspends `scope` at `level`; the revision.
pub(crate) async fn suspension_at(store: &Store, scope: &Scope, level: &str) -> u64 {
    let record = json!({
        "v": 1, "uid": Uuid::now_v7(), "node_uid": Uuid::now_v7(), "level": level,
        "deletes": "refused", "reason": "a test", "by": "admin:test",
        "time": "2026-12-22T10:00:00Z", "changes": [],
    });
    let record = serde_json::to_vec(&record).unwrap();
    assert!(torngat_seam::holds::Hold::decode(&record).is_ok());
    suspension_with(store, scope, record).await
}

/// Suspends `scope` with the record `value`, whatever it is; the revision.
pub(crate) async fn suspension_with(store: &Store, scope: &Scope, value: Vec<u8>) -> u64 {
    store
        .put(suspension_key(scope), value, Precondition::None)
        .await
        .unwrap()
}

/// Lifts the suspension of `scope`; the revision.
pub(crate) async fn resume(store: &Store, scope: &Scope) -> u64 {
    store
        .delete(suspension_key(scope), Precondition::None)
        .await
        .unwrap()
}

/// Instance `name` placed on `node` as a suspension of `scope` lands: one change of the store.
pub(crate) async fn place_and_suspension(store: &Store, name: &str, node: &str, scope: &Scope) {
    use torngat_store::{Operation, Transaction};
    let put = |key, value| Operation::Put { key, value };
    let writes = vec![
        put(ikey(name), instance(name, Some(node), &[])),
        put(suspension_key(scope), b"any".to_vec()),
    ];
    let both = Transaction::new(vec![], writes);
    store.transact(both).await.unwrap();
}

/// Captures what `f` logs at info and above, as text.
pub(crate) fn logged(f: impl FnOnce()) -> String {
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_ansi(false)
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .finish();
    // With one subscriber in the process, `tracing` asks only the thread that first reaches a log line
    // whether the line is wanted, and keeps the answer for all. With two it asks both (#139).
    let _second = tracing::Dispatch::new(tracing::subscriber::NoSubscriber::default());
    tracing::subscriber::with_default(subscriber, f);
    String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
}

/// A few fixed uids, so that objects share them (pools especially).
fn uid(i: usize) -> Uuid {
    Uuid::from_u128(0x1000 + i as u128)
}

fn meta(r: &mut Rng, name: &str, scope: &Scope) -> Value {
    let mut m = json!({"name": name, "scope": scope, "uid": uid(r.below(6)), "generation": 1});
    if r.chance(15) {
        m["delete_time"] = json!("2026-01-01T00:00:00Z");
    }
    m
}

/// `m`, the metadata of an instance, a volume or an image, mostly with a uid that no other object says:
/// one in six has a uid that others say too (#571), as one draw of [`meta`] in six did.
fn mostly_its_own_uid(mut m: Value) -> Value {
    if m["uid"] != json!(uid(0)) {
        let of = format!("{}{}{}", m["scope"], m["name"], m["uid"]);
        let of = of
            .bytes()
            .fold(0u64, |h, b| h.wrapping_mul(0x100_0000_01B3) ^ u64::from(b));
        m["uid"] = json!(Uuid::from_u128((1 << 64) + u128::from(of)));
    }
    m
}

/// The id a node record under `node`'s key mostly holds (#181): one of the few uids, which
/// provider networks' allocations often name (egress addresses).
fn node_uid_of(node: &str) -> Uuid {
    uid(NODES.iter().position(|x| *x == node).unwrap_or(0))
}

/// The node id beside the node name `node` (#181): mostly that node's ([`node_uid_of`]), now and
/// then another node's (an object of an earlier node of the name) or none (an object of an
/// earlier release). It draws from the node ids' stream of `r` ([`Rng`]).
fn maybe_node_uid(r: &mut Rng, node: &Value) -> Value {
    let Some(node) = node.as_str() else {
        return Value::Null;
    };
    let i = NODES.iter().position(|x| *x == node).unwrap_or(0);
    match r.id_below(20) {
        0 => Value::Null,
        1 => json!(uid((i + 1) % NODES.len())),
        _ => json!(uid(i)),
    }
}

fn maybe_node(r: &mut Rng) -> Value {
    if r.chance(20) {
        Value::Null
    } else {
        json!(r.pick(&NODES))
    }
}

/// Every key a history writes, with how to make a value for it.
#[derive(Debug, Clone, Copy)]
enum Gen {
    Instance,
    Pool,
    Volume,
    VolumeType,
    Settings,
    Image,
    Network,
    Provider,
    Host,
    Node,
    Identity,
}

fn universe() -> Vec<(Key, Gen, String, Scope)> {
    let mut u = Vec::new();
    for s in projects() {
        for i in 0..4 {
            let name = format!("i{i}");
            u.push((
                keys::instance(&s, &n(&name)).unwrap(),
                Gen::Instance,
                name,
                s.clone(),
            ));
            let name = format!("v{i}");
            u.push((
                keys::volume(&s, &n(&name)).unwrap(),
                Gen::Volume,
                name,
                s.clone(),
            ));
        }
        for i in 0..2 {
            let name = format!("m{i}");
            u.push((
                keys::image(&s, &n(&name)).unwrap(),
                Gen::Image,
                name,
                s.clone(),
            ));
            let name = format!("net{i}");
            u.push((
                keys::network(&s, &n(&name)).unwrap(),
                Gen::Network,
                name,
                s.clone(),
            ));
        }
    }
    let p = Scope::Platform;
    for i in 0..2 {
        let name = format!("v{i}");
        u.push((
            keys::volume(&p, &n(&name)).unwrap(),
            Gen::Volume,
            name,
            p.clone(),
        ));
    }
    for i in 0..4 {
        let name = format!("p{i}");
        u.push((
            keys::storage_pool(&n(&name)).unwrap(),
            Gen::Pool,
            name,
            p.clone(),
        ));
    }
    for i in 0..3 {
        let name = format!("t{i}");
        u.push((
            keys::volume_type(&n(&name)).unwrap(),
            Gen::VolumeType,
            name,
            p.clone(),
        ));
        let name = format!("pr{i}");
        u.push((
            keys::provider_network(&n(&name)).unwrap(),
            Gen::Provider,
            name,
            p.clone(),
        ));
        let name = format!("h{i}");
        u.push((
            keys::host_network(&n(&name)).unwrap(),
            Gen::Host,
            name,
            p.clone(),
        ));
    }
    for name in ["n1", "n2", "n3"] {
        u.push((
            keys::node(&n(name)).unwrap(),
            Gen::Node,
            name.into(),
            p.clone(),
        ));
        u.push((
            keys::node_identity(&n(name)).unwrap(),
            Gen::Identity,
            name.into(),
            p.clone(),
        ));
    }
    u.push((
        keys::image_settings().unwrap(),
        Gen::Settings,
        String::new(),
        p,
    ));
    u
}

/// A value that decodes as `what`.
fn valid(r: &mut Rng, what: Gen, name: &str, scope: &Scope) -> Value {
    let ip = |i: usize| format!("10.0.0.{}", 2 + i);
    match what {
        Gen::Instance => {
            let interfaces: Vec<Value> = (0..r.below(3))
                .map(|_| json!({"network": format!("net{}", r.below(3))}))
                .collect();
            let metadata = mostly_its_own_uid(meta(r, name, scope));
            let memory_mib = 64 * (1 + r.below(4));
            let node = maybe_node(r);
            let mut o = json!({
                "metadata": metadata,
                "spec": {"vcpus": 1, "memory_mib": memory_mib, "interfaces": interfaces},
                "status": {"node": node, "node_uid": maybe_node_uid(r, &node), "phase": "running"},
            });
            if r.chance(30) {
                o["spec"]["user_data"] = json!("#cloud-config");
                o["spec"]["ssh_keys"] = json!(["ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGg x"]);
            }
            o
        }
        Gen::Pool => {
            // Few uids, so that volumes often name one of them.
            let pool_uid = uid(r.below(3));
            let node = json!(r.pick(&NODES));
            json!({
                "metadata": {"name": name, "scope": scope, "uid": pool_uid, "generation": 1},
                "spec": {"node": node, "driver": "lvm", "source": "vg"},
                "status": {"claimed": r.chance(70), "ready": r.chance(50), "capacity_bytes": r.below(9),
                           "node_uid": maybe_node_uid(r, &node)},
            })
        }
        Gen::Volume => {
            let phase = *r.pick(&[
                "pending", "placing", "placed", "ready", "deleting", "failed",
            ]);
            let mut o = json!({
                "metadata": mostly_its_own_uid(meta(r, name, scope)),
                "spec": {"volume_type": format!("t{}", r.below(3)), "size_gib": 1 + r.below(3)},
                "status": {"phase": phase},
            });
            if r.chance(80) {
                o["status"]["pool"] =
                    json!({"name": format!("p{}", r.below(4)), "uid": uid(r.below(3))});
            }
            o
        }
        Gen::VolumeType => json!({
            "metadata": meta(r, name, scope),
            "spec": {"pools": [format!("p{}", r.below(4))], "description": "d",
                     "limits": {"iops": {"value": 100 * (1 + r.below(3))}}},
        }),
        Gen::Settings => {
            json!({"max_image_gib": 1 + r.below(100), "platform_private_sources": r.chance(50)})
        }
        Gen::Image => {
            let phase = *r.pick(&["pending", "importing", "ready", "failed", "deleting"]);
            let metadata = mostly_its_own_uid(meta(r, name, scope));
            let node = maybe_node(r);
            json!({
                "metadata": metadata,
                "spec": {"source": {"url": "https://example.com/i.raw", "checksum": {"sha256": "ab".repeat(32)}},
                         "volume_type": "t0"},
                "status": {"phase": phase, "node": node, "node_uid": maybe_node_uid(r, &node)},
            })
        }
        Gen::Network => {
            let spec = if r.chance(50) {
                json!({"private": {"cidr": "10.1.0.0/24"}})
            } else {
                json!({"provider": {"network": format!("pr{}", r.below(3))}})
            };
            // Now and then not the name of its key, which both sides go by (#571).
            let named = if r.chance(10) {
                format!("net{}", r.below(3))
            } else {
                name.to_owned()
            };
            json!({
                "metadata": meta(r, &named, scope),
                "spec": spec,
                "status": {"allocations": {ip(r.below(4)): uid(r.below(6))}},
            })
        }
        Gen::Provider => json!({
            "metadata": meta(r, name, scope),
            "spec": {"physnet": "phys", "egress": r.chance(50),
                     "pool": {"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                              "first": "203.0.113.10", "last": "203.0.113.20"}},
            "status": {"allocations": (0..r.below(5))
                .map(|i| (format!("203.0.113.{}", 10 + i), json!(uid(r.below(4)))))
                .collect::<serde_json::Map<String, Value>>()},
        }),
        Gen::Host => {
            let metadata = meta(r, name, scope);
            let node = json!(r.pick(&NODES));
            json!({
                "metadata": metadata,
                "spec": {"node": node, "uplink": "eth1", "roles": ["provider"], "physnet": "phys"},
                "status": {"node_uid": maybe_node_uid(r, &node)},
            })
        }
        Gen::Node => {
            let named = if r.chance(10) { *r.pick(&NODES) } else { name };
            // Mostly the id of the node of its key; often another, as a node removed and joined
            // again under the name (#181): a new one, or another node's. From the node ids'
            // stream ([`Rng`]), so the history's own draws stay as they were; the draw it made
            // before node ids is kept for the same reason.
            let _ = r.below(3);
            let i = NODES.iter().position(|x| *x == name).unwrap_or(0);
            let node_uid = match r.id_below(10) {
                0 => uid(NODES.len()),
                1 => uid((i + 1) % NODES.len()),
                _ => uid(i),
            };
            json!({
                "metadata": {"name": named, "scope": scope, "generation": 1, "uid": node_uid},
                "spec": {"roles": ["compute"]},
                "status": {"phase": "active"},
            })
        }
        Gen::Identity => json!({
            "spki_sha256": "00".repeat(32), "key_storage": "file",
            "issue_time": "2026-01-01T00:00:00Z", "not_after": "2027-01-01T00:00:00Z",
            "node_uid": maybe_node_uid(r, &json!(name)),
        }),
    }
}

/// Checks that a value meant to decode does, so that histories are not all broken objects.
fn decodes(what: Gen, v: &[u8]) -> bool {
    fn ok<T: serde::de::DeserializeOwned>(v: &[u8]) -> bool {
        serde_json::from_slice::<T>(v).is_ok()
    }
    match what {
        Gen::Instance => ok::<Instance>(v),
        Gen::Pool => ok::<StoragePool>(v),
        Gen::Volume => ok::<Volume>(v),
        Gen::VolumeType => ok::<VolumeType>(v),
        Gen::Settings => ok::<ImageSettings>(v),
        Gen::Image => ok::<Image>(v),
        Gen::Network => ok::<Network>(v),
        Gen::Provider => ok::<ProviderNetwork>(v),
        Gen::Host => ok::<HostNetwork>(v),
        Gen::Node => ok::<Node>(v),
        Gen::Identity => ok::<torngat_pki::NodeIdentity>(v),
    }
}

/// A value for `what`: mostly one that decodes, now and then one that does not (with or without
/// a node an instance's full read can still find).
fn value(r: &mut Rng, what: Gen, name: &str, scope: &Scope) -> Vec<u8> {
    if r.chance(3) {
        let broken: &[Value] = &[
            json!({"status": {"node": r.pick(&NODES)}}),
            json!({"status": {"node": null}}),
            json!({"status": {"node": 7}}),
            json!({"status": {"node": "Not A Name"}}),
            json!({"status": {}}),
            json!([1, 2]),
        ];
        return serde_json::to_vec(r.pick(broken)).unwrap();
    }
    if r.chance(1) {
        return b"{not json".to_vec();
    }
    let v = serde_json::to_vec(&valid(r, what, name, scope)).unwrap();
    assert!(
        decodes(what, &v),
        "the generator made a {what:?} that does not decode: {}",
        String::from_utf8_lossy(&v)
    );
    v
}

/// Now and then a write of a provider network's allocation record (#144 S2-4n), from the records'
/// stream only: an address given, moved or taken (mostly of the provider network of its name,
/// which an egress address needs; now and then of another uid, a network deleted since), the
/// record deleted, or one that cannot be read (a later version, or not one at all).
async fn write_record(r: &mut Rng, store: &Store) {
    if r.record_below(100) >= 40 {
        return;
    }
    let name = format!("pr{}", r.record_below(3));
    let key = keys::provider_allocations(&n(&name)).unwrap();
    let v = match r.record_below(100) {
        0..=4 => {
            store.delete(key, Precondition::None).await.unwrap();
            return;
        }
        // Rare: it holds every node's networks back until it is written again.
        5 => json!({"v": 2, "network_uid": uid(0), "allocations": {}}),
        6 => json!({"status": {}}),
        k => {
            let current = store
                .get(&keys::provider_network(&n(&name)).unwrap())
                .await
                .unwrap()
                .and_then(|p| serde_json::from_slice::<Value>(&p.value).ok())
                .map(|p| p["metadata"]["uid"].clone())
                .filter(Value::is_string);
            let network_uid = match current {
                Some(u) if k < 90 => u,
                _ => json!(uid(r.record_below(6))),
            };
            let allocations: serde_json::Map<String, Value> = (0..r.record_below(5))
                .map(|i| {
                    let owner = uid(r.record_below(5));
                    (format!("203.0.113.{}", 10 + i), json!(owner))
                })
                .collect();
            json!({"v": 1, "network_uid": network_uid, "allocations": allocations})
        }
    };
    store
        .put(key, serde_json::to_vec(&v).unwrap(), Precondition::None)
        .await
        .unwrap();
}

/// Now and then, a suspension of an organization or a project comes (a record that decodes or not) or
/// goes (#552).
async fn write_suspension(r: &mut Rng, store: &Store) {
    let scopes = [
        Scope::Organization { org: n("acme") },
        projects()[0].clone(),
        projects()[1].clone(),
    ];
    let scope = &scopes[r.suspension_below(3)];
    match r.suspension_below(12) {
        0 => suspension(store, scope).await,
        1 => suspension_with(store, scope, b"no record".to_vec()).await,
        2 | 3 => resume(store, scope).await,
        _ => return,
    };
}

/// One random write: a put (mostly) or a delete; and now and then a record's ([`write_record`])
/// and a suspension's ([`write_suspension`]).
async fn write(r: &mut Rng, store: &Store, universe: &[(Key, Gen, String, Scope)]) {
    write_record(r, store).await;
    write_suspension(r, store).await;
    let (key, what, name, scope) = r.pick(universe).clone();
    // Now and then only the addresses of a network change (what instance creations do), or those
    // a provider network's object holds (where they were kept before #144 S2-4n, no longer read):
    // nothing nodes get changes.
    if matches!(what, Gen::Network | Gen::Provider) && r.chance(40) {
        let current = store.get(&key).await.unwrap();
        if let Some(mut o) = current.and_then(|v| serde_json::from_slice::<Value>(&v.value).ok())
            && o.is_object()
        {
            let ip = if matches!(what, Gen::Provider) {
                "203.0.113"
            } else {
                "10.0.0"
            };
            let allocations: serde_json::Map<String, Value> = (0..r.below(4))
                .map(|i| (format!("{ip}.{}", 10 + i), json!(uid(r.below(4)))))
                .collect();
            o["status"] = json!({"allocations": allocations});
            let v = serde_json::to_vec(&o).unwrap();
            store.put(key, v, Precondition::None).await.unwrap();
            return;
        }
    }
    if r.chance(20) {
        store.delete(key, Precondition::None).await.unwrap();
    } else {
        let v = value(r, what, &name, &scope);
        store.put(key, v, Precondition::None).await.unwrap();
    }
}

/// How many compared sets had each feature: a history that compares only empty sets proves
/// nothing.
#[derive(Debug, Default)]
struct Seen {
    instances: usize,
    held: usize,
    pools: usize,
    volumes: usize,
    volume_types: usize,
    images: usize,
    storage_unavailable: usize,
    networks: usize,
    egress: usize,
    networks_unavailable: usize,
    /// Sets of a node that an object names with another node's id: on no node, its node's
    /// record there (#181).
    named_off: usize,
    /// Sets of a node whose record's id changed since the history began (a node removed and
    /// joined again under the name).
    uid_changed: usize,
    /// Sets compared while a provider network's allocation record could not be read (#144 S2-4n).
    unreadable_record: usize,
    /// Sets compared while a provider network's allocation record was of another uid than the
    /// provider network of its name (one deleted since), or of none.
    other_uid_record: usize,
    /// Sets of a node told of a suspension (#552).
    suspended: usize,
}

impl Seen {
    /// What the sets do not show of node ids (#181), from the store as it is at a check:
    /// [`Seen::named_off`] and [`Seen::uid_changed`].
    async fn add_ids(&mut self, store: &Store) {
        let uids = crate::node_refs::node_uids(store).await.unwrap();
        let mut named = Vec::new();
        for (prefix, at) in [
            (keys::all_instances(), "status"),
            (keys::all_images(), "status"),
            (keys::storage_pools(), "spec"),
            (keys::host_networks(), "spec"),
        ] {
            for (_, v) in crate::scheduler::list_all(store, &prefix.unwrap())
                .await
                .unwrap()
            {
                let Ok(o) = serde_json::from_slice::<Value>(&v.value) else {
                    continue;
                };
                let uid = o["status"]["node_uid"]
                    .as_str()
                    .and_then(|s| s.parse::<Uuid>().ok());
                if let (Some(node), Some(uid)) = (o[at]["node"].as_str(), uid) {
                    named.push((node.to_owned(), uid));
                }
            }
        }
        for (node, uid) in uids {
            let Ok(uid) = uid else { continue };
            let off = named.iter().any(|(x, u)| x == node.as_str() && *u != uid);
            self.named_off += usize::from(off);
            // Every record holds its node's own id when the history begins.
            self.uid_changed += usize::from(uid != node_uid_of(node.as_str()));
        }
    }

    /// What the sets do not show of the provider networks' allocation records, from the store as
    /// it is at a check: [`Seen::unreadable_record`] and [`Seen::other_uid_record`].
    async fn add_records(&mut self, store: &Store) {
        let (mut unreadable, mut other) = (false, false);
        let records = crate::scheduler::list_all(store, &keys::all_provider_allocations().unwrap())
            .await
            .unwrap();
        for (k, v) in records {
            let Ok(r) = torngat_seam::allocations::Allocations::decode(&v.value) else {
                unreadable = true;
                continue;
            };
            let name = k.as_str().rsplit('/').next().unwrap();
            let uid = store
                .get(&keys::provider_network(&n(name)).unwrap())
                .await
                .unwrap()
                .and_then(|p| serde_json::from_slice::<Value>(&p.value).ok())
                .and_then(|p| p["metadata"]["uid"].as_str()?.parse::<Uuid>().ok());
            other |= uid != Some(r.network_uid);
        }
        self.unreadable_record += NODES.len() * usize::from(unreadable);
        self.other_uid_record += NODES.len() * usize::from(other);
    }

    fn add(&mut self, s: &NodeSet) {
        match &s.instances {
            Ok(i) => self.instances += usize::from(!i.is_empty()),
            Err(Held) => self.held += 1,
        }
        match &s.storage {
            Some((st, images, _)) => {
                self.pools += usize::from(!st.pools.is_empty());
                self.volumes += usize::from(!st.volumes.is_empty());
                self.volume_types += usize::from(!st.volume_types.is_empty());
                self.images += usize::from(!images.is_empty());
            }
            None => self.storage_unavailable += 1,
        }
        match &s.networks {
            Some(n) => {
                let n: torngat_api::network::NodeNetworks = serde_json::from_slice(n).unwrap();
                self.networks += usize::from(!n.networks.is_empty());
                self.egress += usize::from(n.egress.is_some());
            }
            None => self.networks_unavailable += 1,
        }
        if let Some(h) = &s.holds {
            let h: torngat_api::node::NodeHolds = serde_json::from_slice(h).unwrap();
            self.suspended += usize::from(h != Default::default());
        }
    }
}

/// One stream per node, as the service has them: it takes its node's set again only when it is
/// woken, so a change that does not wake a node it touches leaves a set that differs.
struct Streams(Vec<(Name, NodeWatch, Option<NodeSet>)>);

impl Streams {
    fn open(index: &NodeIndex) -> Self {
        Self(
            NODES
                .iter()
                .map(|x| {
                    let mut w = index.watch(&n(x));
                    w.seen();
                    (n(x), w, index.set_for(&n(x)))
                })
                .collect(),
        )
    }
}

/// What every node's stream holds equals the full read, and so does the index.
async fn check(
    index: &NodeIndex,
    streams: &mut Streams,
    store: &Store,
    seed: u64,
    step: usize,
    what: &str,
    seen: &mut Seen,
) {
    assert!(
        index.sync().await,
        "seed {seed} step {step} ({what}): the index is unavailable"
    );
    for (node, wake, held) in &mut streams.0 {
        if woken(wake).await {
            *held = index.set_for(node);
        }
        let want = oracle::set_for(store, node).await.unwrap();
        assert_eq!(
            held.as_ref(),
            Some(&want),
            "seed {seed} step {step} ({what}): the stream of {node} holds another set than the full read (not woken?)"
        );
        assert_eq!(
            index.set_for(node).as_ref(),
            Some(&want),
            "seed {seed} step {step} ({what}): the set of {node} differs from the full read"
        );
        same_objects(
            &want,
            &index.wanted_objects(node).unwrap(),
            &format!("seed {seed} step {step} ({what}): {node}"),
        );
        // What is placed on the node, from which each change is derived, follows too.
        if let Some(d) = index.placed_differs(node) {
            panic!("seed {seed} step {step} ({what}): {node}: {d}");
        }
        seen.add(&want);
    }
    seen.add_ids(store).await;
    seen.add_records(store).await;
}

/// Writes made while the index waits at its next build's points, answering them: some before
/// its read (in the read and in the watch), some after it (in the watch only), including a key
/// made and removed there.
async fn race_the_build(
    r: &mut Rng,
    store: &Store,
    universe: &[(Key, Gen, String, Scope)],
    pause: &mut mpsc::UnboundedReceiver<(Point, oneshot::Sender<()>)>,
) {
    for expected in [Point::Subscribed, Point::Read] {
        let (point, go) = tokio::time::timeout(Duration::from_secs(30), pause.recv())
            .await
            .expect("the index rebuilds after a lag")
            .unwrap();
        assert_eq!(point, expected);
        for _ in 0..1 + r.below(4) {
            write(r, store, universe).await;
        }
        // Made and removed while the index is built: never in a set.
        let (key, what, name, scope) = r.pick(universe).clone();
        let v = value(r, what, &name, &scope);
        store.put(key.clone(), v, Precondition::None).await.unwrap();
        store.delete(key, Precondition::None).await.unwrap();
        go.send(()).unwrap();
    }
}

async fn history(seed: u64, seen: &mut Seen) {
    let (_dir, store) = store().await;
    let mut r = Rng::new(seed);
    let universe = universe();
    // Every node has its record from the start (#181: an object is on a node by the id the
    // node's record holds); the history then changes, breaks and deletes them as the rest. This
    // draws nothing from the random numbers.
    for node in NODES {
        store
            .put(
                keys::node(&n(node)).unwrap(),
                node_record(node, node_uid_of(node)),
                Precondition::None,
            )
            .await
            .unwrap();
    }
    let faults = Arc::new(Faults::default());
    let (pause_tx, mut pause) = mpsc::unbounded_channel();
    // The first build, raced too.
    *faults.pause.lock().unwrap() = Some(pause_tx.clone());
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    race_the_build(&mut r, &store, &universe, &mut pause).await;
    *faults.pause.lock().unwrap() = None;
    assert!(index.sync().await);
    let mut streams = Streams::open(&index);
    check(&index, &mut streams, &store, seed, 0, "first build", seen).await;
    for step in 1..=STEPS {
        let what = match r.below(100) {
            0..=79 => {
                write(&mut r, &store, &universe).await;
                "write"
            }
            80..=86 => {
                // Changes lost, then the watch says it lagged.
                faults.deaf.store(true, SeqCst);
                for _ in 0..1 + r.below(5) {
                    write(&mut r, &store, &universe).await;
                }
                faults.deaf.store(false, SeqCst);
                faults.lag();
                "lagged watch"
            }
            87..=93 => {
                // A snapshot installed under the watch: much of the state replaced at once, none
                // of it seen, then the watch is told to re-list.
                faults.deaf.store(true, SeqCst);
                for (key, what, name, scope) in universe.clone() {
                    if r.chance(50) {
                        store.delete(key, Precondition::None).await.unwrap();
                    } else if r.chance(50) {
                        let v = value(&mut r, what, &name, &scope);
                        store.put(key, v, Precondition::None).await.unwrap();
                    }
                }
                faults.deaf.store(false, SeqCst);
                faults.lag();
                "snapshot install"
            }
            _ => {
                // A rebuild raced by writes.
                *faults.pause.lock().unwrap() = Some(pause_tx.clone());
                faults.lag();
                race_the_build(&mut r, &store, &universe, &mut pause).await;
                *faults.pause.lock().unwrap() = None;
                "rebuild raced by writes"
            }
        };
        check(&index, &mut streams, &store, seed, step, what, seen).await;
    }
    store.shutdown().await.unwrap();
}

/// After every step of generated histories (creates, updates, deletes and moves between nodes of
/// every kind of object that reaches a node, objects that do not decode, lost changes and a
/// lagged watch, a state replaced wholesale as by a snapshot install, and writes during the first
/// read and during rebuilds), the index's set of every node equals the full read's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_index_equals_a_full_read_after_every_step() {
    // The environment may only raise the count.
    let seeds = std::env::var("TORNGAT_INDEX_SEEDS")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .map_or(SEEDS, |n| n.max(SEEDS));
    let mut seen = Seen::default();
    for seed in 0..seeds {
        history(seed, &mut seen).await;
    }
    // Every feature of a set was compared, in at least a few percent of the comparisons.
    let least = (seeds as usize * STEPS * NODES.len()) / 50;
    let Seen {
        instances,
        held,
        pools,
        volumes,
        volume_types,
        images,
        storage_unavailable,
        networks,
        egress,
        networks_unavailable,
        named_off,
        uid_changed,
        unreadable_record,
        other_uid_record,
        suspended,
    } = seen;
    eprintln!(
        "compared sets with: instances {instances}, held {held}, pools {pools}, volumes {volumes}, volume types {volume_types}, images {images}, storage unavailable {storage_unavailable}, networks {networks}, egress {egress}, networks unavailable {networks_unavailable}, named with another node id {named_off}, node id changed {uid_changed}, an unreadable allocation record {unreadable_record}, a record of another uid {other_uid_record}, a suspension {suspended}"
    );
    for (what, count) in [
        ("instances", instances),
        ("held instances", held),
        ("pools", pools),
        ("volumes", volumes),
        ("volume types", volume_types),
        ("images", images),
        ("unavailable storage", storage_unavailable),
        ("networks", networks),
        ("an egress address", egress),
        ("unavailable networks", networks_unavailable),
        ("an object named with another node id", named_off),
        ("a node id changed", uid_changed),
        ("an unreadable allocation record", unreadable_record),
        ("a record of another uid", other_uid_record),
        ("a suspension", suspended),
    ] {
        assert!(
            count >= least,
            "only {count} sets with {what} (at least {least})"
        );
    }
}

impl Faults {
    fn lag(&self) {
        self.lagged.store(true, SeqCst);
        self.wake.notify_one();
    }
}

/// The uid of [`instance`] `name`, as an id of the `Sync` protocol.
pub(crate) fn instance_uid(name: &str) -> String {
    Uuid::new_v5(&Uuid::NAMESPACE_OID, name.as_bytes())
        .hyphenated()
        .to_string()
}

/// An instance `name` (its uid from its name: one object each) on `node`.
pub(crate) fn instance(name: &str, node: Option<&str>, networks: &[&str]) -> Vec<u8> {
    let interfaces: Vec<Value> = networks.iter().map(|n| json!({"network": n})).collect();
    let uid = instance_uid(name);
    serde_json::to_vec(&json!({
        "metadata": {"name": name, "scope": projects()[0], "uid": uid, "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64, "interfaces": interfaces},
        "status": {"node": node, "node_uid": node.map(node_uid), "phase": "running"},
    }))
    .unwrap()
}

/// The instance record `value` as one of the project `scope`: its scope, and a uid of its own there. As
/// it is when it is no record.
pub(crate) fn in_project(scope: &Scope, value: Vec<u8>) -> Vec<u8> {
    let Ok(mut v) = serde_json::from_slice::<Value>(&value) else {
        return value;
    };
    let Some(uid) = v.pointer("/metadata/uid").and_then(Value::as_str) else {
        return value;
    };
    let of = [&scope.segments().join("/"), uid].join("/");
    v["metadata"]["uid"] = json!(instance_uid(&of));
    v["metadata"]["scope"] = json!(scope);
    serde_json::to_vec(&v).unwrap()
}

pub(crate) fn ikey(name: &str) -> Key {
    keys::instance(&projects()[0], &n(name)).unwrap()
}

/// The key of the operation `id` of [`instance`]'s project.
pub(crate) fn okey(id: Uuid) -> Key {
    keys::operation(&projects()[0], id).unwrap()
}

/// Whether the watch was woken (the index applies and wakes before it answers a sync).
async fn woken(w: &mut NodeWatch) -> bool {
    let r = tokio::time::timeout(Duration::from_millis(1), w.changed()).await;
    w.seen();
    r.is_ok()
}

/// A change wakes the streams of the nodes it touches (an instance moved: both nodes; deleted:
/// its node), and no other; one that may touch every node wakes them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_wakes_the_nodes_it_touches_and_no_other() {
    let (_dir, store) = store().await;
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let mut w: Vec<NodeWatch> = ["n1", "n2", "n3"]
        .iter()
        .map(|x| index.watch(&n(x)))
        .collect();
    for x in &mut w {
        x.seen();
    }
    let put = |k: Key, v: Vec<u8>| store.put(k, v, Precondition::None);
    let expect = async |w: &mut Vec<NodeWatch>, want: [bool; 3], what: &str| {
        assert!(index.sync().await);
        let mut got = [false; 3];
        for (i, x) in w.iter_mut().enumerate() {
            got[i] = woken(x).await;
        }
        assert_eq!(got, want, "{what}");
    };
    put(ikey("a"), instance("a", Some("n1"), &[]))
        .await
        .unwrap();
    expect(&mut w, [true, false, false], "made on n1").await;
    put(ikey("a"), instance("a", Some("n2"), &[]))
        .await
        .unwrap();
    expect(&mut w, [true, true, false], "moved from n1 to n2").await;
    put(ikey("a"), instance("a", Some("n2"), &["net0"]))
        .await
        .unwrap();
    expect(&mut w, [false, true, false], "changed on n2").await;
    // A network wakes the nodes with an instance on it.
    let net = json!({"metadata": {"name": "net0", "scope": projects()[0], "uid": uid(1), "generation": 1},
                     "spec": {"private": {"cidr": "10.1.0.0/24"}}});
    let nkey = keys::network(&projects()[0], &n("net0")).unwrap();
    put(nkey, serde_json::to_vec(&net).unwrap()).await.unwrap();
    expect(&mut w, [false, true, false], "a network of n2's instance").await;
    // Nothing that reaches a node.
    put(okey(Uuid::now_v7()), b"{}".to_vec()).await.unwrap();
    expect(&mut w, [false, false, false], "an operation").await;
    store.delete(ikey("a"), Precondition::None).await.unwrap();
    expect(&mut w, [false, true, false], "deleted from n2").await;
    // A host network of n3.
    let host = json!({"metadata": {"name": "h0", "scope": Scope::Platform, "uid": uid(2), "generation": 1},
                      "spec": {"node": "n3", "uplink": "eth1", "roles": ["provider"]}});
    put(
        keys::host_network(&n("h0")).unwrap(),
        serde_json::to_vec(&host).unwrap(),
    )
    .await
    .unwrap();
    expect(&mut w, [false, false, true], "a host network of n3").await;
    // The image settings reach every node.
    put(
        keys::image_settings().unwrap(),
        b"{\"max_image_gib\": 3}".to_vec(),
    )
    .await
    .unwrap();
    expect(&mut w, [true, true, true], "the image settings").await;
    // An identity wakes its node, which checks it again: made, and removed (revoked).
    let mut r = Rng::new(1);
    let identity = valid(&mut r, Gen::Identity, "n1", &Scope::Platform);
    let identity_key = keys::node_identity(&n("n1")).unwrap();
    put(identity_key.clone(), serde_json::to_vec(&identity).unwrap())
        .await
        .unwrap();
    expect(&mut w, [true, false, false], "n1's identity made").await;
    store
        .delete(identity_key, Precondition::None)
        .await
        .unwrap();
    expect(&mut w, [true, false, false], "n1's identity removed").await;
    store.shutdown().await.unwrap();
}

/// A stream that starts while the index is being built waits: no set (empty or partial) until it
/// is ready, then the set holds what was written meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_waits_for_the_index_to_be_built() {
    let (_dir, store) = store().await;
    // n1's record, of the id its instances carry (#181).
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            node_record("n1", node_uid("n1")),
            Precondition::None,
        )
        .await
        .unwrap();
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let faults = Arc::new(Faults::default());
    let (tx, mut pause) = mpsc::unbounded_channel();
    *faults.pause.lock().unwrap() = Some(tx);
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    let (point, go) = pause.recv().await.unwrap();
    assert_eq!(point, Point::Subscribed);
    // Not ready: nothing to send, and a stream's first sync waits.
    assert!(matches!(index.view(&caller("n1"), b"cert"), View::Wait));
    assert_eq!(index.set_for(&n("n1")), None);
    let sync = tokio::spawn({
        let index = index.clone();
        async move { index.sync().await }
    });
    store
        .put(
            ikey("b"),
            instance("b", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    go.send(()).unwrap();
    let (point, go) = pause.recv().await.unwrap();
    assert_eq!(point, Point::Read);
    store
        .put(
            ikey("c"),
            instance("c", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(
        !sync.is_finished(),
        "a sync is answered only once the index is ready"
    );
    go.send(()).unwrap();
    assert!(sync.await.unwrap());
    let set = index.set_for(&n("n1")).unwrap();
    assert_eq!(
        set.instances.unwrap().len(),
        3,
        "a, b (before the read) and c (after it)"
    );
    assert_eq!(
        index.set_for(&n("n1")),
        Some(oracle::set_for(&store, &n("n1")).await.unwrap())
    );
    store.shutdown().await.unwrap();
}

/// The index fails closed: once its store closes, or its task ends (aborted, as by a panic),
/// streams are woken and the index tells them it is unavailable, and syncs fail.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_index_fails_closed_when_its_task_ends() {
    for end in ["store closed", "task aborted"] {
        let (_dir, store) = store().await;
        store
            .put(
                ikey("a"),
                instance("a", Some("n1"), &[]),
                Precondition::None,
            )
            .await
            .unwrap();
        let index = NodeIndex::start(store.clone());
        assert!(index.sync().await);
        assert!(index.set_for(&n("n1")).is_some());
        let mut w = index.watch(&n("n1"));
        w.seen();
        match end {
            "store closed" => store.shutdown().await.unwrap(),
            _ => index._task.0.abort(),
        }
        let woke = tokio::time::timeout(Duration::from_secs(5), w.changed()).await;
        assert!(woke.is_ok(), "{end}: streams are woken");
        assert!(
            matches!(index.view(&caller("n1"), b"cert"), View::Unavailable),
            "{end}"
        );
        assert_eq!(index.set_for(&n("n1")), None, "{end}");
        assert!(!index.sync().await, "{end}");
        if end != "store closed" {
            store.shutdown().await.unwrap();
        }
    }
}

/// A heartbeat answered by the index sees every identity change written before it: a node whose
/// identity was just removed is refused, one just enrolled is admitted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_heartbeat_sees_the_identity_written_just_before() {
    let (_dir, store) = store().await;
    let index = NodeIndex::start(store.clone());
    let ca = torngat_pki::Ca::generate().unwrap();
    let issued = ca.issue_node(&n("n1")).unwrap();
    let identity = issued
        .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
        .unwrap();
    let ikey = keys::node_identity(&n("n1")).unwrap();
    let node = json!({"metadata": {"name": "n1", "scope": Scope::Platform, "uid": node_uid("n1"), "generation": 1},
                      "spec": {"roles": ["compute"]}, "status": {"phase": "active"}});
    let code = |r: Option<Result<Uuid, tonic::Status>>| r.expect("answered").map_err(|s| s.code());
    for _ in 0..50 {
        store
            .put(
                ikey.clone(),
                serde_json::to_vec(&identity).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        assert_eq!(
            code(index.heartbeat(&n("n1"), &issued.cert_der).await),
            Err(tonic::Code::FailedPrecondition),
            "enrolled, not registered"
        );
        store
            .put(
                keys::node(&n("n1")).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        assert_eq!(
            code(index.heartbeat(&n("n1"), &issued.cert_der).await),
            Ok(node_uid("n1"))
        );
        store
            .delete(ikey.clone(), Precondition::None)
            .await
            .unwrap();
        assert_eq!(
            code(index.heartbeat(&n("n1"), &issued.cert_der).await),
            Err(tonic::Code::PermissionDenied),
            "revoked"
        );
        store
            .delete(keys::node(&n("n1")).unwrap(), Precondition::None)
            .await
            .unwrap();
    }
    // Another key for the name is refused.
    store
        .put(
            ikey,
            serde_json::to_vec(&identity).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let other = ca.issue_node(&n("n1")).unwrap();
    assert_eq!(
        code(index.heartbeat(&n("n1"), &other.cert_der).await),
        Err(tonic::Code::PermissionDenied)
    );
    store.shutdown().await.unwrap();
}
/// A node record for `name` with `uid`.
pub(crate) fn node_record(name: &str, uid: Uuid) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "metadata": {"name": name, "scope": Scope::Platform, "uid": uid, "generation": 1},
        "spec": {"roles": ["compute"]}, "status": {"phase": "active"},
    }))
    .unwrap()
}

/// Writes the volume type `name` with `pools`, marked by a delete that is not over (#623).
pub(crate) async fn put_marked_type(store: &torngat_store::Store, name: &str, pools: &[&str]) {
    let t = json!({
        "metadata": {"name": name, "scope": Scope::Platform, "uid": Uuid::now_v7(),
                     "generation": 1, "delete_time": "2026-12-22T10:00:00Z"},
        "spec": {"pools": pools},
    });
    let key = keys::volume_type(&n(name)).unwrap();
    let put = store.put(key, t.to_string().into_bytes(), Precondition::None);
    put.await.unwrap();
}

fn address_map(allocations: &[(&str, Uuid)]) -> serde_json::Map<String, Value> {
    allocations
        .iter()
        .map(|(ip, u)| ((*ip).to_owned(), json!(u)))
        .collect()
}

/// The provider network `pr0` (uid 3) with `allocations` (address to uid) in its object's status:
/// where they were kept before #144 S2-4n, no longer read.
pub(crate) fn provider(egress: bool, dns: &[&str], allocations: &[(&str, Uuid)]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "metadata": {"name": "pr0", "scope": Scope::Platform, "uid": uid(3), "generation": 1},
        "spec": {"physnet": "phys", "egress": egress, "dns": dns,
                 "pool": {"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
                          "first": "203.0.113.10", "last": "203.0.113.20"}},
        "status": {"allocations": address_map(allocations)},
    }))
    .unwrap()
}

/// The allocation record of the provider network of `network_uid`, with `allocations`.
fn record_of(network_uid: Uuid, allocations: &[(&str, Uuid)]) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "v": 1, "network_uid": network_uid, "allocations": address_map(allocations),
    }))
    .unwrap()
}

/// [`record_of`] `pr0`.
pub(crate) fn record(allocations: &[(&str, Uuid)]) -> Vec<u8> {
    record_of(uid(3), allocations)
}

/// A change that leaves what nodes get as it was wakes no one: a network's or provider network's
/// addresses given to instances (in the provider network's record; in its object, where they are
/// no longer read), a network's labels, the same volume type or settings written again. A change of a provider
/// network's record that gives or takes a node's own egress address wakes that node only; a
/// change to what nodes get of the provider network wakes them all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn changes_nodes_do_not_get_wake_no_one() {
    let (_dir, store) = store().await;
    let put = |k: Key, v: Vec<u8>| store.put(k, v, Precondition::None);
    let nodes = ["n1", "n2", "n3"];
    for (i, x) in nodes.iter().enumerate() {
        put(keys::node(&n(x)).unwrap(), node_record(x, uid(10 + i)))
            .await
            .unwrap();
    }
    put(ikey("a"), instance("a", Some("n1"), &["net0"]))
        .await
        .unwrap();
    let net = |allocated: Uuid| {
        serde_json::to_vec(&json!({
            "metadata": {"name": "net0", "scope": projects()[0], "uid": uid(1), "generation": 1},
            "spec": {"private": {"cidr": "10.1.0.0/24"}},
            "status": {"allocations": {"10.1.0.2": allocated}},
        }))
        .unwrap()
    };
    let nkey = keys::network(&projects()[0], &n("net0")).unwrap();
    let pkey = keys::provider_network(&n("pr0")).unwrap();
    let rkey = keys::provider_allocations(&n("pr0")).unwrap();
    let tkey = keys::volume_type(&n("t0")).unwrap();
    let vtype = |pools: &[&str], iops: u64| {
        serde_json::to_vec(&json!({
            "metadata": {"name": "t0", "scope": Scope::Platform, "uid": uid(4), "generation": 1},
            "spec": {"pools": pools, "description": "d", "limits": {"iops": {"value": iops}}},
        }))
        .unwrap()
    };
    put(nkey.clone(), net(uid(0))).await.unwrap();
    put(pkey.clone(), provider(true, &[], &[])).await.unwrap();
    put(rkey.clone(), record(&[("203.0.113.10", uid(10))]))
        .await
        .unwrap();
    put(tkey.clone(), vtype(&["p0"], 100)).await.unwrap();
    put(
        keys::image_settings().unwrap(),
        b"{\"max_image_gib\": 3}".to_vec(),
    )
    .await
    .unwrap();
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let mut w: Vec<NodeWatch> = nodes.iter().map(|x| index.watch(&n(x))).collect();
    for x in &mut w {
        x.seen();
    }
    let expect = async |w: &mut Vec<NodeWatch>, want: [bool; 3], what: &str| {
        assert!(index.sync().await);
        let mut got = [false; 3];
        for (i, x) in w.iter_mut().enumerate() {
            got[i] = woken(x).await;
        }
        assert_eq!(got, want, "{what}");
        for x in nodes {
            assert_eq!(
                index.set_for(&n(x)),
                Some(oracle::set_for(&store, &n(x)).await.unwrap()),
                "{what}: {x}"
            );
        }
    };
    put(nkey.clone(), net(uid(5))).await.unwrap();
    expect(&mut w, [false; 3], "a network's addresses").await;
    let mut labelled: Value = serde_json::from_slice(&net(uid(5))).unwrap();
    labelled["metadata"]["labels"] = json!({"team": "a"});
    put(nkey.clone(), serde_json::to_vec(&labelled).unwrap())
        .await
        .unwrap();
    expect(&mut w, [false; 3], "a network's labels").await;
    put(
        rkey.clone(),
        record(&[("203.0.113.10", uid(10)), ("203.0.113.11", uid(5))]),
    )
    .await
    .unwrap();
    expect(
        &mut w,
        [false; 3],
        "an instance's address on a provider network",
    )
    .await;
    put(
        pkey.clone(),
        provider(true, &[], &[("203.0.113.13", uid(12))]),
    )
    .await
    .unwrap();
    expect(
        &mut w,
        [false; 3],
        "addresses in a provider network's object, no longer read",
    )
    .await;
    put(
        rkey.clone(),
        record(&[
            ("203.0.113.10", uid(10)),
            ("203.0.113.11", uid(5)),
            ("203.0.113.12", uid(11)),
        ]),
    )
    .await
    .unwrap();
    expect(&mut w, [false, true, false], "n2's egress address").await;
    put(
        rkey.clone(),
        record(&[("203.0.113.11", uid(5)), ("203.0.113.12", uid(11))]),
    )
    .await
    .unwrap();
    expect(&mut w, [true, false, false], "n1's egress address released").await;
    put(pkey.clone(), provider(true, &["192.0.2.53"], &[]))
        .await
        .unwrap();
    expect(&mut w, [true; 3], "what nodes get of the provider network").await;
    put(tkey.clone(), vtype(&["p0"], 100)).await.unwrap();
    expect(&mut w, [false; 3], "the same volume type again").await;
    // Its pools do not reach nodes either.
    put(tkey.clone(), vtype(&["p1"], 100)).await.unwrap();
    expect(&mut w, [false; 3], "a volume type's pools").await;
    put(tkey.clone(), vtype(&["p1"], 200)).await.unwrap();
    expect(&mut w, [true; 3], "a volume type's limits").await;
    put(
        keys::image_settings().unwrap(),
        b"{\"max_image_gib\": 3}".to_vec(),
    )
    .await
    .unwrap();
    expect(&mut w, [false; 3], "the same settings again").await;
    store.shutdown().await.unwrap();
}

/// #144 S2-4n: of a provider network's allocation record a node gets only its own NAT address on
/// the egress network. A change of the record wakes the nodes whose own entry it gives, moves or
/// takes, and no other: an instance's entry wakes none, a record of another network's uid (a
/// network deleted since) or its deletion takes every node's entry, and a record that cannot be
/// read wakes every node (it holds every node's networks back, as an object that does not
/// decode).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_is_woken_when_its_own_egress_address_changes_and_no_other_node() {
    let (_dir, store) = store().await;
    let put = |k: Key, v: Vec<u8>| store.put(k, v, Precondition::None);
    let nodes = ["n1", "n2", "n3"];
    for (i, x) in nodes.iter().enumerate() {
        put(keys::node(&n(x)).unwrap(), node_record(x, uid(10 + i)))
            .await
            .unwrap();
    }
    let pkey = keys::provider_network(&n("pr0")).unwrap();
    let rkey = keys::provider_allocations(&n("pr0")).unwrap();
    put(pkey, provider(true, &[], &[])).await.unwrap();
    let both = [("203.0.113.10", uid(10)), ("203.0.113.11", uid(11))];
    put(rkey.clone(), record(&both)).await.unwrap();
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let mut w: Vec<NodeWatch> = nodes.iter().map(|x| index.watch(&n(x))).collect();
    for x in &mut w {
        x.seen();
    }
    let expect = async |w: &mut Vec<NodeWatch>, want: [bool; 3], what: &str| {
        assert!(index.sync().await);
        let mut got = [false; 3];
        for (i, x) in w.iter_mut().enumerate() {
            got[i] = woken(x).await;
        }
        assert_eq!(got, want, "{what}");
        for x in nodes {
            assert_eq!(
                index.set_for(&n(x)),
                Some(oracle::set_for(&store, &n(x)).await.unwrap()),
                "{what}: {x}"
            );
        }
    };
    let egress = |x: &str| {
        let set = index.set_for(&n(x)).unwrap();
        let got: torngat_api::network::NodeNetworks =
            serde_json::from_slice(set.networks.as_ref().unwrap()).unwrap();
        got.egress.map(|e| e.ip.to_string())
    };
    assert_eq!(egress("n1").as_deref(), Some("203.0.113.10"));
    assert_eq!(egress("n3"), None);

    put(
        rkey.clone(),
        record(&[
            ("203.0.113.10", uid(10)),
            ("203.0.113.11", uid(11)),
            ("203.0.113.12", uid(5)),
        ]),
    )
    .await
    .unwrap();
    expect(&mut w, [false; 3], "an instance's address").await;
    put(
        rkey.clone(),
        record(&[("203.0.113.13", uid(10)), ("203.0.113.11", uid(11))]),
    )
    .await
    .unwrap();
    expect(&mut w, [true, false, false], "n1's address moved").await;
    assert_eq!(egress("n1").as_deref(), Some("203.0.113.13"));
    put(rkey.clone(), record_of(uid(4), &both)).await.unwrap();
    expect(
        &mut w,
        [true, true, false],
        "a record of a network deleted since",
    )
    .await;
    assert_eq!(egress("n1"), None);
    put(rkey.clone(), record(&both)).await.unwrap();
    expect(&mut w, [true, true, false], "the record of this network").await;
    put(
        rkey.clone(),
        serde_json::to_vec(&json!({"v": 2, "network_uid": uid(3), "allocations": {}})).unwrap(),
    )
    .await
    .unwrap();
    expect(&mut w, [true; 3], "a record of another version").await;
    assert!(index.set_for(&n("n3")).unwrap().networks.is_none());
    put(rkey.clone(), record(&both)).await.unwrap();
    expect(&mut w, [true; 3], "a record that reads again").await;
    store.delete(rkey, Precondition::None).await.unwrap();
    expect(&mut w, [true, true, false], "the record deleted").await;
    assert_eq!(egress("n2"), None);
    store.shutdown().await.unwrap();
}

/// The index answers for this controller only while it is confirmed as the leader: once its
/// confirmation fails (here a test hook stands in for a replica that lost its leadership), a
/// heartbeat is not answered from it (the caller reads the store), a stream's view is
/// unavailable, and streams are woken; once confirmed again it answers again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_index_answers_only_while_confirmed_as_leader() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let issued = ca.issue_node(&n("n1")).unwrap();
    let identity = issued
        .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
        .unwrap();
    store
        .put(
            keys::node_identity(&n("n1")).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            node_record("n1", node_uid("n1")),
            Precondition::None,
        )
        .await
        .unwrap();
    let faults = Arc::new(Faults::default());
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    assert!(index.sync().await);
    let n1 = n("n1");
    let beat = || index.heartbeat(&n1, &issued.cert_der);
    assert!(matches!(beat().await, Some(Ok(u)) if u == node_uid("n1")));
    assert!(matches!(
        index.view(&caller("n1"), &issued.cert_der),
        View::Ready(_)
    ));
    let mut w = index.watch(&n("n1"));
    w.seen();
    faults.not_leader.store(true, SeqCst);
    // The next confirmation (at most a second away) fails and wakes the streams.
    let woke = tokio::time::timeout(Duration::from_secs(5), w.changed()).await;
    assert!(woke.is_ok(), "streams are woken");
    assert!(matches!(
        index.view(&caller("n1"), &issued.cert_der),
        View::Unavailable
    ));
    assert!(beat().await.is_none(), "not answered from the index");
    assert!(!index.sync().await);
    // The service then reads the store, which answers as before.
    let (reads, _) = store.op_counts();
    crate::service::heartbeat_check(&index, &store, &n("n1"), &issued.cert_der)
        .await
        .unwrap();
    assert!(store.op_counts().0 > reads, "the store was read");
    store
        .delete(keys::node_identity(&n("n1")).unwrap(), Precondition::None)
        .await
        .unwrap();
    let r = crate::service::heartbeat_check(&index, &store, &n("n1"), &issued.cert_der).await;
    assert_eq!(r.unwrap_err().code(), tonic::Code::PermissionDenied);
    faults.not_leader.store(false, SeqCst);
    assert!(index.sync().await, "confirmed again");
    assert_eq!(
        beat().await.map(|r| r.map_err(|s| s.code())),
        Some(Err(tonic::Code::PermissionDenied)),
        "answered from the index again, revocation included"
    );
    store.shutdown().await.unwrap();
}

/// A heartbeat whose certificate has expired is refused from the index, without a store read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_expired_certificate_is_refused_from_the_index() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    let now = OffsetDateTime::now_utc();
    let past = torngat_pki::Validity {
        not_before: now - time::Duration::days(2),
        not_after: now - time::Duration::days(1),
    };
    let issued = ca.sign_node_csr_with(&csr, &n("n1"), past).unwrap();
    let identity = issued
        .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
        .unwrap();
    store
        .put(
            keys::node_identity(&n("n1")).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            node_record("n1", node_uid("n1")),
            Precondition::None,
        )
        .await
        .unwrap();
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let (reads, _) = store.op_counts();
    let r = index.heartbeat(&n("n1"), &issued.cert_der).await;
    assert_eq!(
        r.map(|r| r.map_err(|s| s.code())),
        Some(Err(tonic::Code::Unauthenticated))
    );
    assert_eq!(store.op_counts().0, reads, "no store read");
    store.shutdown().await.unwrap();
}

/// What a node holds after its comparison, and after each later change (the messages that come
/// within 100 ms of each other count as one).
#[derive(Debug)]
pub(crate) struct Holds {
    pub instances_json: Vec<Vec<u8>>,
    /// The roles it was last told (JSON of `NodeRoles`), if any.
    pub roles: Option<Vec<u8>>,
}

/// A `Sync` stream for `node` with `cert`, run on `index` as the service runs it, for a node that
/// holds nothing; what the node holds after its comparison and after each later change, or how
/// the stream ended.
pub(crate) fn stream(
    index: &NodeIndex,
    store: &Store,
    node: &str,
    cert: Vec<u8>,
    first_sync: Duration,
) -> mpsc::Receiver<Result<Holds, tonic::Status>> {
    stream_as(index, store, caller(node), cert, first_sync)
}

/// [`stream`] of the authenticated caller `me` (a node of another id than [`node_uid`]'s).
fn stream_as(
    index: &NodeIndex,
    store: &Store,
    me: crate::identity::Caller,
    cert: Vec<u8>,
    first_sync: Duration,
) -> mpsc::Receiver<Result<Holds, tonic::Status>> {
    let (tx, mut down) = mpsc::channel(crate::sync_service::SEND_QUEUE);
    let mut synced = torngat_agent::Synced::new();
    let pages: Vec<Result<torngat_proto::v1::SyncUp, tonic::Status>> =
        synced.open().into_iter().map(Ok).collect();
    tokio::spawn(crate::sync_service::run(
        crate::sync_service::SyncCtx {
            first_sync,
            ..crate::sync_service::SyncCtx::new(
                index.clone(),
                torngat_seam::Seam::serving(store.clone(), None),
            )
        },
        me,
        cert,
        tokio_stream::iter(pages),
        tx,
    ));
    let (out, rx) = mpsc::channel(4);
    tokio::spawn(async move {
        let mut compared = false;
        while let Some(m) = down.recv().await {
            let d = match m {
                Ok(d) => d,
                Err(s) => {
                    let _ = out.send(Err(s)).await;
                    return;
                }
            };
            synced
                .apply(d)
                .expect("the controller sends what the node takes");
            if !synced.state().compared() {
                continue;
            }
            let mut ended = None;
            if compared {
                loop {
                    match tokio::time::timeout(Duration::from_millis(100), down.recv()).await {
                        Ok(Some(Ok(d))) => {
                            synced
                                .apply(d)
                                .expect("the controller sends what the node takes");
                        }
                        Ok(Some(Err(s))) => {
                            ended = Some(s);
                            break;
                        }
                        _ => break,
                    }
                }
            }
            compared = true;
            let lists = synced.lists().unwrap_or_default();
            let seen = Holds {
                instances_json: lists.instances,
                roles: lists.roles,
            };
            if out.send(Ok(seen)).await.is_err() {
                return;
            }
            if let Some(s) = ended {
                let _ = out.send(Err(s)).await;
                return;
            }
        }
    });
    rx
}

/// A stream that cannot get its first set from the index in time (here it is still being built)
/// ends with `UNAVAILABLE`, having sent nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ends_when_the_index_is_not_ready_in_time() {
    let (_dir, store) = store().await;
    let faults = Arc::new(Faults::default());
    let (tx, mut pause) = mpsc::unbounded_channel();
    *faults.pause.lock().unwrap() = Some(tx);
    let index = NodeIndex::start_faulty(store.clone(), faults);
    let (point, _go) = pause.recv().await.unwrap();
    assert_eq!(point, Point::Subscribed);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        b"cert".to_vec(),
        Duration::from_millis(300),
    );
    let first = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("ends")
        .expect("with a status");
    assert_eq!(first.unwrap_err().code(), tonic::Code::Unavailable);
    store.shutdown().await.unwrap();
}

/// A stream ends once its certificate expires, also while the index is being rebuilt (when it is
/// not woken), and before the five-second re-check; the timer fires once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ends_when_its_certificate_expires_while_the_index_is_rebuilt() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let key = torngat_pki::ca::node_key().unwrap();
    let csr = torngat_pki::ca::node_csr(&key).unwrap();
    // Whole seconds, as X.509 holds them.
    let now = OffsetDateTime::now_utc();
    let now = now - time::Duration::nanoseconds(now.nanosecond().into());
    let v = torngat_pki::Validity::starting(now, time::Duration::seconds(2));
    let issued = ca.sign_node_csr_with(&csr, &n("n1"), v).unwrap();
    let identity = issued
        .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
        .unwrap();
    store
        .put(
            keys::node_identity(&n("n1")).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    let faults = Arc::new(Faults::default());
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    assert!(index.sync().await);
    let started = std::time::Instant::now();
    let mut rx = stream(
        &index,
        &store,
        "n1",
        issued.cert_der.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    // Rebuilding, held there: the stream waits and is not woken.
    let (tx, mut pause) = mpsc::unbounded_channel();
    *faults.pause.lock().unwrap() = Some(tx);
    faults.lag();
    let (point, _go) = pause.recv().await.unwrap();
    assert_eq!(point, Point::Subscribed);
    let end = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("ends")
        .expect("with a status");
    assert_eq!(end.unwrap_err().code(), tonic::Code::Unauthenticated);
    assert!(
        started.elapsed() < Duration::from_millis(4500),
        "ended by its expiry, not the re-check: {:?}",
        started.elapsed()
    );
    store.shutdown().await.unwrap();
}

/// #181, a guard (the index does it already; this test is added with PR B and passes before it):
/// a node's record replaced by one of another id under its name (the node removed and another
/// joined under that name), or removed, ends the name's open stream at once (within a second of
/// the write, not by the five-second re-check), and the index then holds no stream for the name.
/// Replaced: the index ends it with "compare again", or the stream, woken by the change, finds
/// its identity's id no longer the record's first ("node is not enrolled", PR A); either ends it.
/// The new node of the name, enrolled, opens a new stream, compared from what it lists; the old
/// node's certificate opens none. Removed (its identity kept): the index ends it with "compare
/// again".
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stream_ends_when_its_node_record_changes_uid() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let n1 = n("n1");
    let record = keys::node(&n1).unwrap();
    // How `rx` ended, within a second of `since` (the write that ends it).
    let ended = async |rx: &mut mpsc::Receiver<Result<Holds, tonic::Status>>,
                       since: std::time::Instant| {
        let end = tokio::time::timeout(Duration::from_secs(10), rx.recv())
            .await
            .expect("ends")
            .expect("with a status")
            .unwrap_err();
        assert!(
            since.elapsed() < Duration::from_secs(1),
            "ended at once, not by the re-check: {:?}",
            since.elapsed()
        );
        (end.code(), end.message().to_owned())
    };
    let compare_again = (tonic::Code::Aborted, "compare again".to_owned());
    let not_enrolled = (
        tonic::Code::PermissionDenied,
        "node is not enrolled".to_owned(),
    );

    // Another id under the name.
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    assert!(index.stream_of(&n1).is_some());
    let other = Uuid::now_v7();
    let since = std::time::Instant::now();
    store
        .put(record.clone(), node_record("n1", other), Precondition::None)
        .await
        .unwrap();
    let end = ended(&mut rx, since).await;
    assert!(end == compare_again || end == not_enrolled, "{end:?}");
    // Ended by its own check ("node is not enrolled"), the stream leaves its slot only once that
    // status is sent: within a second.
    let deadline = std::time::Instant::now() + Duration::from_secs(1);
    while index.stream_of(&n1).is_some() && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(index.stream_of(&n1), None, "the index forgot the name");

    // The new node of the name enrolls (an identity of its id) and opens a new stream, compared
    // from what it lists.
    let issued = ca.issue_node(&n1).unwrap();
    let identity = issued
        .identity(torngat_pki::KeyStorage::File, other)
        .unwrap();
    store
        .put(
            keys::node_identity(&n1).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(index.sync().await);
    let new = crate::identity::Caller {
        name: n1.clone(),
        uid: other,
    };
    let mut rx = stream_as(
        &index,
        &store,
        new,
        issued.cert_der.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().expect("compared");
    assert!(index.stream_of(&n1).is_some());
    // The old node's certificate opens none.
    let mut old = stream(&index, &store, "n1", cert, crate::service::STREAM_SYNC);
    let refused = old.recv().await.unwrap().unwrap_err();
    assert_eq!(refused.code(), tonic::Code::PermissionDenied, "{refused:?}");

    // Removed, its identity kept: the index ends the stream.
    let since = std::time::Instant::now();
    store.delete(record, Precondition::None).await.unwrap();
    assert_eq!(ended(&mut rx, since).await, compare_again);
    assert_eq!(index.stream_of(&n1), None, "the index forgot the name");
    store.shutdown().await.unwrap();
}

/// Confirmation timing with short windows, ticks every 100 ms.
pub(crate) fn quick(confirmed_for: Duration, grace: Duration) -> Timing {
    Timing {
        every: Duration::from_millis(100),
        confirmed_for,
        grace,
        ..Timing::default()
    }
}

/// Bounds a loaded machine does not reach (30 s for a confirmation and for a heartbeat's wait, a
/// minute for a confirmation to hold): for a test of what the index answers, not of when it gives
/// up and lets the store answer.
fn unreachable_bounds() -> Timing {
    Timing {
        quorum: Duration::from_secs(30),
        apply: Duration::from_secs(30),
        confirmed_for: Duration::from_secs(60),
        grace: Duration::from_secs(120),
        heartbeat: Duration::from_secs(30),
        ..Timing::default()
    }
}

/// Enrolls and registers `name` in `store`: its certificate.
pub(crate) async fn enrolled(store: &Store, ca: &torngat_pki::Ca, name: &str) -> Vec<u8> {
    let issued = ca.issue_node(&n(name)).unwrap();
    let identity = issued
        .identity(torngat_pki::KeyStorage::File, node_uid(name))
        .unwrap();
    store
        .put(
            keys::node_identity(&n(name)).unwrap(),
            serde_json::to_vec(&identity).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    store
        .put(
            keys::node(&n(name)).unwrap(),
            node_record(name, node_uid(name)),
            Precondition::None,
        )
        .await
        .unwrap();
    issued.cert_der
}

/// Node `name` as an authenticated caller: with the uid [`enrolled`] gives it (#181).
pub(crate) fn caller(name: &str) -> crate::identity::Caller {
    crate::identity::Caller {
        name: n(name),
        uid: node_uid(name),
    }
}

/// The uid [`enrolled`] gives the node `name`: one of its own per name, as every node has.
pub(crate) fn node_uid(name: &str) -> Uuid {
    Uuid::from_u128(name.bytes().fold(0x2000_u128, |a, b| {
        a.wrapping_mul(257).wrapping_add(u128::from(b))
    }))
}

/// Nothing comes on `rx` for `d` (the stream neither sends nor ends).
async fn quiet<T: std::fmt::Debug>(rx: &mut mpsc::Receiver<T>, d: Duration, what: &str) {
    let r = tokio::time::timeout(d, rx.recv()).await;
    assert!(r.is_err(), "{what}: {r:?}");
}

/// A confirmation that comes late (as from a stalled store or a quorum that does not answer)
/// does not end streams: once the last confirmation is older than its 3 s, they are sent
/// nothing, heartbeats read the store, and the index serves again as soon as one succeeds; a
/// change made meanwhile is then sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_confirmation_holds_streams_without_ending_them() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    // Short windows (the defaults are seconds), with a grace this test never reaches.
    let timing = quick(Duration::from_millis(300), Duration::from_secs(60));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ..Default::default()
    });
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    assert_eq!(rx.recv().await.unwrap().unwrap().instances_json.len(), 0);
    faults.late.store(true, SeqCst);
    // Three times the window: the last confirmation is past it however late the ticks run.
    tokio::time::sleep(timing.confirmed_for * 3).await;
    assert!(matches!(index.view(&caller("n1"), &cert), View::Wait));
    assert!(index.heartbeat(&n("n1"), &cert).await.is_none());
    // A change for n1 wakes its stream, which sends nothing and stays open.
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    quiet(&mut rx, Duration::from_secs(2), "waiting, not serving").await;
    faults.late.store(false, SeqCst);
    let set = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("served again")
        .unwrap()
        .unwrap();
    assert_eq!(set.instances_json.len(), 1, "the change made meanwhile");
    assert!(matches!(
        index.heartbeat(&n("n1"), &cert).await,
        Some(Ok(u)) if u == node_uid("n1")
    ));
    store.shutdown().await.unwrap();
}

/// Confirmations that stay late end the streams once the last one is older than the grace
/// period (10 s), not before; one that says definitely that this replica does not lead ends them
/// at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn streams_end_after_the_grace_period_or_at_a_definite_loss() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let timing = quick(Duration::from_millis(300), Duration::from_millis(1500));
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ..Default::default()
    });
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    faults.late.store(true, SeqCst);
    let started = std::time::Instant::now();
    let end = tokio::time::timeout(timing.grace + Duration::from_secs(10), rx.recv())
        .await
        .expect("ends after the grace period")
        .unwrap();
    assert_eq!(end.unwrap_err().code(), tonic::Code::Unavailable);
    // The last confirmation was at most a second (one tick) before `started`.
    assert!(
        started.elapsed() >= timing.grace - timing.every,
        "not before the grace period: {:?}",
        started.elapsed()
    );

    faults.late.store(false, SeqCst);
    assert!(index.sync().await, "confirmed again");
    let mut rx = stream(&index, &store, "n1", cert, crate::service::STREAM_SYNC);
    rx.recv().await.unwrap().unwrap();
    faults.not_leader.store(true, SeqCst);
    let started = std::time::Instant::now();
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("ends at a definite loss")
        .unwrap();
    assert_eq!(end.unwrap_err().code(), tonic::Code::Unavailable);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "at the next confirmation"
    );
    store.shutdown().await.unwrap();
}

/// A build raced by more changes than the store keeps for a watcher (4,096) is not redone: the
/// index's own queue holds them while it reads and builds, and the result equals the full read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_build_raced_by_more_changes_than_the_store_keeps_is_not_redone() {
    let (_dir, store) = store().await;
    let faults = Arc::new(Faults::default());
    let (tx, mut pause) = mpsc::unbounded_channel();
    *faults.pause.lock().unwrap() = Some(tx);
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    let (point, go) = pause.recv().await.unwrap();
    assert_eq!(point, Point::Subscribed);
    go.send(()).unwrap();
    let (point, go) = pause.recv().await.unwrap();
    assert_eq!(point, Point::Read);
    *faults.pause.lock().unwrap() = None;
    // 5,000 changes after the read, before the index takes any.
    let writers: Vec<_> = (0..10)
        .map(|w| {
            let store = store.clone();
            tokio::spawn(async move {
                for i in 0..500 {
                    let name = format!("w{w}-{}", i % 7);
                    let node = NODES[(w + i) % NODES.len()];
                    store
                        .put(
                            ikey(&name),
                            instance(&name, Some(node), &[]),
                            Precondition::None,
                        )
                        .await
                        .unwrap();
                }
            })
        })
        .collect();
    for w in writers {
        w.await.unwrap();
    }
    go.send(()).unwrap();
    assert!(index.sync().await);
    assert_eq!(index.builds(), 1, "built once");
    for node in NODES {
        assert_eq!(
            index.set_for(&n(node)),
            Some(oracle::set_for(&store, &n(node)).await.unwrap()),
            "{node}"
        );
    }
    store.shutdown().await.unwrap();
}

/// After its task panics, the index is unavailable (streams end) and is started again, then
/// equals the full read again, writes made meanwhile included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_index_is_started_again_after_its_task_panics() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let faults = Arc::new(Faults::default());
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    assert!(index.sync().await);
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();
    faults.crash.store(true, SeqCst);
    faults.wake.notify_one();
    let end = tokio::time::timeout(Duration::from_secs(5), rx.recv())
        .await
        .expect("the stream ends")
        .unwrap();
    assert_eq!(end.unwrap_err().code(), tonic::Code::Unavailable);
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let back = tokio::time::timeout(Duration::from_secs(10), async {
        while !index.sync().await {
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    })
    .await;
    assert!(back.is_ok(), "started again");
    assert_eq!(index.builds(), 2);
    assert_eq!(
        index.set_for(&n("n1")),
        Some(oracle::set_for(&store, &n("n1")).await.unwrap())
    );
    assert!(matches!(index.view(&caller("n1"), &cert), View::Ready(_)));
    store.shutdown().await.unwrap();
}

/// A leader cut off from its quorum for real (three replicas, the leader isolated; its
/// confirmations come late, never negative): its index stops serving within the confirmation's
/// 3 s (its streams are sent nothing), a heartbeat is not answered from it and the store refuses
/// it, and its streams end, at their store re-check or at the latest once the grace period has
/// passed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_leader_stops_serving() {
    let net = TestNet::default();
    let dirs: Vec<TempDir> = (0..3).map(|_| TempDir::new().unwrap()).collect();
    let mut stores = Vec::new();
    for (i, d) in dirs.iter().enumerate() {
        let id = i as u64 + 1;
        let s = Store::open(d.path(), id, default_config(), net.factory(id))
            .await
            .unwrap();
        net.register(id, s.raft().clone());
        stores.push(s);
    }
    stores[0]
        .initialize(
            (1..=3)
                .map(|id| (id, torngat_store::Node::default()))
                .collect(),
        )
        .await
        .unwrap();
    let leader = settled_leader(&stores, None).await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&leader, &ca, "n1").await;
    // The real quorum and apply bounds, shorter windows: 1 s to serve, 4 s of grace.
    let timing = Timing {
        every: Duration::from_millis(200),
        confirmed_for: Duration::from_secs(1),
        grace: Duration::from_secs(4),
        ..Timing::default()
    };
    let index = NodeIndex::start_faulty(
        leader.clone(),
        Arc::new(Faults {
            timing: Some(timing),
            ..Default::default()
        }),
    );
    assert!(index.sync().await);
    assert!(matches!(
        index.heartbeat(&n("n1"), &cert).await,
        Some(Ok(u)) if u == node_uid("n1")
    ));
    let mut rx = stream(
        &index,
        &leader,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    rx.recv().await.unwrap().unwrap();

    net.isolate(leader.id());
    let cut = std::time::Instant::now();
    // When the stream ends, timed apart from the checks below.
    let ended = tokio::spawn(async move {
        let end = tokio::time::timeout(Duration::from_secs(30), rx.recv()).await;
        (end, cut.elapsed())
    });
    // Past the window by more than a confirmation's whole bound (quorum and apply, 3 s).
    tokio::time::sleep(timing.confirmed_for + timing.quorum + timing.apply).await;
    assert!(
        !matches!(index.view(&caller("n1"), &cert), View::Ready(_)),
        "not serving"
    );
    // Refused by the store, which answers a read on a leader without a quorum `Unavailable`
    // (`UNAVAILABLE`, as for every other control RPC's read there); `INTERNAL` stays allowed for
    // a Raft fault meanwhile.
    let r = crate::service::heartbeat_check(&index, &leader, &n("n1"), &cert).await;
    let code = r.unwrap_err().code();
    assert!(
        matches!(code, tonic::Code::Internal | tonic::Code::Unavailable),
        "refused: {code:?}"
    );
    let (end, after) = ended.await.unwrap();
    let end = end.expect("the stream ends").unwrap();
    // At its store re-check (every 5 s), which the store refuses without a quorum, or at the
    // latest once the grace period has passed.
    let code = end.unwrap_err().code();
    assert!(
        matches!(code, tonic::Code::Internal | tonic::Code::Unavailable),
        "{code:?}"
    );
    // The grace, plus one confirmation's bound (it notices at the end of one), plus room for a
    // loaded machine: far below the 30 s the stream is given, so one that does not end at the
    // grace (or its re-check) fails.
    let bound = timing.grace + timing.quorum + timing.apply + Duration::from_secs(5);
    assert!(
        after <= bound,
        "ended {after:?} after the cut, bound {bound:?}"
    );
    net.heal();
    for s in &stores {
        s.shutdown().await.unwrap();
    }
}
/// Writes to other keys, without pause, until dropped: keeps changes queued in the store's
/// buffer and in the index's queue while a test checks its own writes.
struct Noise(tokio::task::JoinHandle<()>);

impl Noise {
    fn start(store: &Store) -> Self {
        let store = store.clone();
        Self(tokio::spawn(async move {
            // Until aborted.
            for i in (0..16u64).cycle() {
                let name = format!("noise{i}");
                let _ = store
                    .put(
                        ikey(&name),
                        instance(&name, Some("n5"), &[]),
                        Precondition::None,
                    )
                    .await;
                // A stopped store refuses the write without ever waiting, and a task that
                // never waits cannot be aborted: the runtime's drop would then wait for good.
                tokio::task::yield_now().await;
            }
        }))
    }
}

impl Drop for Noise {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Every write answered before a sync is in the index when the sync returns, with other changes
/// queued all the while, also when they still wait in the store's buffer (the index takes
/// nothing from its watch while it confirms, as if it had fallen behind).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_sync_holds_every_write_answered_before_it() {
    let (_dir, store) = store().await;
    // n1's record, of the id its instances carry (#181).
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            node_record("n1", node_uid("n1")),
            Precondition::None,
        )
        .await
        .unwrap();
    // Nothing is taken from the watch while the index confirms: what a sync must see is still
    // in the store's buffer then. The index's bounds are out of this test's reach: past them a
    // sync is refused, by design; with the production ones a loaded machine applied a committed
    // write later than CONFIRM_APPLY (#139).
    let index = NodeIndex::start_faulty(
        store.clone(),
        Arc::new(Faults {
            hold_pump: true.into(),
            timing: Some(unreachable_bounds()),
            ..Default::default()
        }),
    );
    assert!(index.sync().await);
    let _noise = Noise::start(&store);
    for i in 0..300 {
        let name = format!("a{i}");
        store
            .put(
                ikey(&name),
                instance(&name, Some("n1"), &[]),
                Precondition::None,
            )
            .await
            .unwrap();
        assert!(index.sync().await);
        let set = index.set_for(&n("n1")).unwrap();
        assert_eq!(set.instances.unwrap().len(), i + 1, "write {i}");
    }
    drop(_noise);
    store.shutdown().await.unwrap();
}

/// A node whose identity was removed (revoked) is refused by the very next heartbeat, answered
/// from the index, with other changes queued all the while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_revoked_node_is_refused_by_the_next_heartbeat() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let issued = ca.issue_node(&n("n1")).unwrap();
    let identity = serde_json::to_vec(
        &issued
            .identity(torngat_pki::KeyStorage::File, node_uid("n1"))
            .unwrap(),
    )
    .unwrap();
    let ikey_ = keys::node_identity(&n("n1")).unwrap();
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            node_record("n1", node_uid("n1")),
            Precondition::None,
        )
        .await
        .unwrap();
    // Nothing is taken from the watch while the index confirms: what a sync must see is still
    // in the store's buffer then. The index's bounds are out of this test's reach: past them it
    // does not answer and the store is read, by design (see
    // a_late_confirmation_holds_streams_without_ending_them); with the production ones (a
    // heartbeat waits 2 s) a stall of a loaded machine did that, and the reads counted below
    // were the store's.
    let index = NodeIndex::start_faulty(
        store.clone(),
        Arc::new(Faults {
            hold_pump: true.into(),
            timing: Some(unreachable_bounds()),
            ..Default::default()
        }),
    );
    assert!(index.sync().await);
    let _noise = Noise::start(&store);
    for i in 0..100 {
        store
            .put(ikey_.clone(), identity.clone(), Precondition::None)
            .await
            .unwrap();
        let (reads, _) = store.op_counts();
        crate::service::heartbeat_check(&index, &store, &n("n1"), &issued.cert_der)
            .await
            .unwrap();
        store
            .delete(ikey_.clone(), Precondition::None)
            .await
            .unwrap();
        let r = crate::service::heartbeat_check(&index, &store, &n("n1"), &issued.cert_der).await;
        assert_eq!(
            r.map_err(|s| s.code()),
            Err(tonic::Code::PermissionDenied),
            "revocation {i}"
        );
        assert_eq!(store.op_counts().0, reads, "answered from the index ({i})");
    }
    drop(_noise);
    store.shutdown().await.unwrap();
}

/// A new stream's first set holds a write answered just before the stream was asked for, with
/// other changes queued all the while.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_stream_holds_a_write_answered_just_before() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    // Nothing is taken from the watch while the index confirms: what a sync must see is still
    // in the store's buffer then. The index's bounds, and the stream's wait for its first sync,
    // are out of this test's reach: past them a stream ends `UNAVAILABLE` and its node asks
    // again, by design; with the production ones a slow disk made a confirmation late (over
    // CONFIRM_QUORUM), and the stream ended before its first set (#139).
    let index = NodeIndex::start_faulty(
        store.clone(),
        Arc::new(Faults {
            hold_pump: true.into(),
            timing: Some(unreachable_bounds()),
            ..Default::default()
        }),
    );
    assert!(index.sync().await);
    let _noise = Noise::start(&store);
    for i in 0..50 {
        let name = format!("a{i}");
        store
            .put(
                ikey(&name),
                instance(&name, Some("n1"), &[]),
                Precondition::None,
            )
            .await
            .unwrap();
        let mut rx = stream(&index, &store, "n1", cert.clone(), Duration::from_secs(90));
        let first = rx.recv().await.unwrap().unwrap();
        assert_eq!(first.instances_json.len(), i + 1, "stream {i}");
    }
    drop(_noise);
    store.shutdown().await.unwrap();
}

/// A change applied while the last confirmation has grown past its window (between two
/// confirmations, with nothing announced) wakes the stream, which waits; the next confirmation
/// that succeeds wakes it again, and it sends the change then, not at its five-second re-check.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_made_while_waiting_is_sent_at_the_next_confirmation() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    // A 300 ms window, confirmations 2 s apart: the window ends between two of them.
    let timing = Timing {
        every: Duration::from_secs(2),
        ..quick(Duration::from_millis(300), Duration::from_secs(60))
    };
    let faults = Arc::new(Faults {
        timing: Some(timing),
        ..Default::default()
    });
    let index = NodeIndex::start_faulty(store.clone(), faults);
    assert!(index.sync().await);
    let started = std::time::Instant::now();
    let mut rx = stream(
        &index,
        &store,
        "n1",
        cert.clone(),
        crate::service::STREAM_SYNC,
    );
    assert_eq!(rx.recv().await.unwrap().unwrap().instances_json.len(), 0);
    tokio::time::sleep(timing.confirmed_for * 3).await;
    assert!(matches!(index.view(&caller("n1"), &cert), View::Wait));
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let set = tokio::time::timeout(Duration::from_secs(10), rx.recv())
        .await
        .expect("sent")
        .unwrap()
        .unwrap();
    assert_eq!(set.instances_json.len(), 1);
    // At the next confirmation (2 s after the index was ready, at most a confirmation later),
    // before the stream's own re-check, 5 s after it started.
    assert!(
        started.elapsed() < Duration::from_millis(4500),
        "sent {:?} after the stream started",
        started.elapsed()
    );
    store.shutdown().await.unwrap();
}

// ---------- what production selects, object by object ----------

/// The objects of `list` by their `metadata.uid`.
fn by_uid(list: &[Vec<u8>]) -> BTreeMap<String, Vec<Vec<u8>>> {
    let mut out: BTreeMap<String, Vec<Vec<u8>>> = BTreeMap::new();
    for b in list {
        let v: Value = serde_json::from_slice(b).unwrap();
        let uid = v["metadata"]["uid"].as_str().unwrap().to_owned();
        out.entry(uid).or_default().push(b.clone());
    }
    out
}

/// What production selects for a node (`World::wanted_rows`, the networks included) against the
/// full read, kind by kind: a kind the full read cannot give is unreadable there, and otherwise
/// the same objects by uid, each with the bytes of an object of that uid in the full read (two
/// stored objects of one uid are one object of the protocol: the generated histories share uids
/// on purpose).
fn same_objects(want: &NodeSet, got: &sync::WantedObjects, what: &str) {
    use torngat_proto::v1::Kind as K;
    let (objects, unreadable) = got;
    let check = |kind: K, oracle: Option<&[Vec<u8>]>| {
        let mine: BTreeMap<&str, &Vec<u8>> = objects
            .iter()
            .filter(|((k, _), _)| *k == kind)
            .map(|((_, id), b)| (id.as_str(), b))
            .collect();
        let Some(list) = oracle else {
            assert!(
                unreadable.contains(&kind),
                "{what}: {kind:?} should be unreadable"
            );
            assert!(mine.is_empty(), "{what}: {kind:?} sent while unreadable");
            return;
        };
        assert!(!unreadable.contains(&kind), "{what}: {kind:?} unreadable");
        let o = by_uid(list);
        assert_eq!(
            mine.keys().copied().collect::<BTreeSet<_>>(),
            o.keys().map(String::as_str).collect::<BTreeSet<_>>(),
            "{what}: {kind:?} by uid"
        );
        for (id, b) in &mine {
            assert!(o[*id].contains(b), "{what}: {kind:?} {id}: other bytes");
        }
    };
    check(K::Instance, want.instances.as_ref().ok().map(Vec::as_slice));
    let storage = want.storage.as_ref();
    check(K::Pool, storage.map(|s| s.0.pools.as_slice()));
    check(K::Volume, storage.map(|s| s.0.volumes.as_slice()));
    check(K::VolumeType, storage.map(|s| s.0.volume_types.as_slice()));
    check(K::Image, storage.map(|s| s.1.as_slice()));
    let single = |kind: K, oracle: Option<&Vec<u8>>| match oracle {
        Some(b) => assert_eq!(
            objects.get(&(kind, String::new())),
            Some(b),
            "{what}: {kind:?}"
        ),
        None => assert!(
            unreadable.contains(&kind),
            "{what}: {kind:?} should be unreadable"
        ),
    };
    single(K::ImageSettings, storage.map(|s| &s.2));
    single(K::Networks, want.networks.as_ref());
    single(K::Holds, want.holds.as_ref());
}

/// A node is wanted only what is its own, kind by kind: not the volume on another node's pool,
/// not the image another node imports, not another node's pool or instance, not a volume type
/// only another node's volumes use.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_is_wanted_only_what_is_its_own_kind_by_kind() {
    use torngat_proto::v1::Kind as K;
    let (_dir, store) = store().await;
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let p = &projects()[0];
    let u = |i: u128| Uuid::from_u128(0x9000 + i);
    let put = async |k: Key, v: Value| {
        store
            .put(k, serde_json::to_vec(&v).unwrap(), Precondition::None)
            .await
            .unwrap();
    };
    for (i, node) in [(1, "n1"), (2, "n2")] {
        store
            .put(
                keys::node(&n(node)).unwrap(),
                node_record(node, node_uid(node)),
                Precondition::None,
            )
            .await
            .unwrap();
        let pool = format!("p{i}");
        put(
            keys::storage_pool(&n(&pool)).unwrap(),
            json!({"metadata": {"name": pool, "scope": Scope::Platform, "uid": u(i), "generation": 1},
                   "spec": {"node": node, "driver": "lvm", "source": "vg"},
                   "status": {"claimed": true, "ready": true, "node_uid": node_uid(node)}}),
        )
        .await;
        let ty = format!("t{i}");
        put(
            keys::volume_type(&n(&ty)).unwrap(),
            json!({"metadata": {"name": ty, "scope": Scope::Platform, "uid": u(10 + i), "generation": 1},
                   "spec": {"pools": [pool], "description": "d"}}),
        )
        .await;
        let vol = format!("v{i}");
        put(
            keys::volume(p, &n(&vol)).unwrap(),
            json!({"metadata": {"name": vol, "scope": p, "uid": u(20 + i), "generation": 1},
                   "spec": {"volume_type": ty, "size_gib": 1},
                   "status": {"phase": "placed", "pool": {"name": pool, "uid": u(i)}}}),
        )
        .await;
        let img = format!("i{i}");
        put(
            keys::image(p, &n(&img)).unwrap(),
            json!({"metadata": {"name": img, "scope": p, "uid": u(30 + i), "generation": 1},
                   "spec": {"source": {"url": "https://example.com/i.raw", "checksum": {"sha256": "ab".repeat(32)}},
                            "volume_type": "t1"},
                   "status": {"phase": "importing", "node": node, "node_uid": node_uid(node)}}),
        )
        .await;
        let inst = format!("a{i}");
        store
            .put(
                ikey(&inst),
                instance(&inst, Some(node), &[]),
                Precondition::None,
            )
            .await
            .unwrap();
    }
    assert!(index.sync().await);
    let (objects, unreadable) = index.wanted_objects(&n("n1")).unwrap();
    assert!(unreadable.is_empty(), "{unreadable:?}");
    let ids = |kind: K| -> BTreeSet<String> {
        objects
            .keys()
            .filter(|(k, _)| *k == kind)
            .map(|(_, id)| id.clone())
            .collect()
    };
    let one = |i: u128| BTreeSet::from([u(i).hyphenated().to_string()]);
    assert_eq!(ids(K::Pool), one(1), "its own pool only");
    assert_eq!(ids(K::Volume), one(21), "not the volume on n2's pool");
    assert_eq!(
        ids(K::VolumeType),
        one(11),
        "not the type only n2's volume uses"
    );
    assert_eq!(ids(K::Image), one(31), "not the image n2 imports");
    assert_eq!(
        ids(K::Instance),
        BTreeSet::from([instance_uid("a1")]),
        "not n2's instance"
    );
    store.shutdown().await.unwrap();
}
/// What a node is told of its membership of the store's Raft group, from its records alone: a
/// non-voting member `adding`, `learner` or `ready` joins, with its address and this controller
/// (the leader) as its leader, named by the peer key pinned for it (#144 S1-3), at the largest of
/// the two records' and the pin's revisions; a member being removed is told nothing; a node whose
/// records are all removed leaves, for its latest; a controller member that holds the keys
/// (`ready`) is told to run the controller's services; a voter, a node without a record, a leader
/// without an address and a leader without a pin get nothing; a record that does not decode, or
/// two current records of one node, leave what the node is told unknown.
#[test]
fn a_node_is_told_of_its_membership_from_its_records() {
    use torngat_api::node::{MemberAction, MemberInstruction, MemberKind, MemberState};
    use torngat_members::Record;
    let layout = Layout::new().unwrap();
    let uid = torngat_store::ClusterUid::from_bytes([7; 16]);
    let at = |k: u8| Some(std::net::SocketAddr::from(([192, 0, 2, k], 7445)));
    let record = |node: &str, kind, state, k: u8| Record {
        node: n(node),
        kind,
        state,
        address: at(k),
        spki_sha256: format!("{k:02x}").repeat(32),
        since: time::OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    };
    let ctl = record("ctl", MemberKind::Controller, MemberState::Voter, 1);
    let standby = |state| record("s2", MemberKind::NonVoting, state, 2);
    let row = |id: u64, value: Vec<u8>| {
        let v = Versioned {
            revision: id * 10,
            value,
        };
        (torngat_members::record_key(id).unwrap(), v)
    };
    // The key pinned for member `id`: never its record's.
    let pin = |id: u64| format!("{:02x}", id + 0x80).repeat(32);
    let pin_row = |id: u64, revision: u64| {
        let v = Versioned {
            revision,
            value: torngat_members::peerkeys::encode_pin(&pin(id)).unwrap(),
        };
        (torngat_members::pin_key(id).unwrap(), v)
    };
    let unpinned = |records: &[(u64, &Record)]| {
        let rows = records
            .iter()
            .map(|(id, r)| row(*id, torngat_members::encode(r).unwrap()))
            .collect();
        World::build(&layout, rows, HashMap::new(), 0)
    };
    let world = |records: &[(u64, &Record)]| {
        let rows = records
            .iter()
            .flat_map(|(id, r)| {
                [
                    row(*id, torngat_members::encode(r).unwrap()),
                    pin_row(*id, id * 10),
                ]
            })
            .collect();
        World::build(&layout, rows, HashMap::new(), 0)
    };
    let told = |w: &World, node: &str| {
        w.member_of(&n(node), 1, uid).map(|o| {
            o.map(|(rev, json)| {
                let i: MemberInstruction = serde_json::from_slice(&json).unwrap();
                i.validate().unwrap();
                (rev, i)
            })
        })
    };
    for state in [
        MemberState::Adding,
        MemberState::Learner,
        MemberState::Ready,
    ] {
        let s = standby(state);
        let w = world(&[(1, &ctl), (2, &s)]);
        let (rev, i) = told(&w, "s2").unwrap().unwrap();
        assert_eq!((rev, i.id, i.action), (20, 2, MemberAction::Join));
        assert_eq!(i.cluster_uid, uid.to_string());
        assert_eq!(i.address, at(2));
        let l = i.leader.unwrap();
        assert_eq!((l.id, l.node, l.address), (1, n("ctl"), at(1).unwrap()));
        assert_eq!(l.spki_sha256, pin(1), "the key pinned for the leader");
        assert_ne!(l.spki_sha256, ctl.spki_sha256, "not its node key");
        // The leader's record is newer: its revision.
        let w = world(&[(3, &ctl), (2, &s)]);
        assert_eq!(w.member_of(&n("s2"), 3, uid).unwrap().unwrap().0, 30);
        // The controller itself, a node without a record: nothing.
        assert_eq!(told(&w, "ctl"), Ok(None));
        assert_eq!(told(&w, "other"), Ok(None));
        // Another controller id than this one's: no leader to name, nothing.
        assert_eq!(w.member_of(&n("s2"), 9, uid), Ok(None));
    }
    // A controller that does not vote yet joins as a standby does, told its kind; once removing,
    // nothing.
    for state in [
        MemberState::Adding,
        MemberState::Learner,
        MemberState::Ready,
    ] {
        let c = record("c2", MemberKind::Controller, state, 3);
        let (rev, i) = told(&world(&[(1, &ctl), (6, &c)]), "c2").unwrap().unwrap();
        assert_eq!(
            (rev, i.id, i.kind, i.action, i.address),
            (60, 6, MemberKind::Controller, MemberAction::Join, at(3))
        );
        assert_eq!(i.leader.unwrap().id, 1);
        // Told to run the controller's services once it holds the keys (`ready`) only; a
        // standby never.
        assert_eq!(i.run_controller, state == MemberState::Ready, "{state:?}");
        let s = standby(state);
        let (_, i) = told(&world(&[(1, &ctl), (2, &s)]), "s2").unwrap().unwrap();
        assert!(!i.run_controller, "{state:?}");
    }
    // A voter (made one from `ready`): nothing more.
    let c = record("c2", MemberKind::Controller, MemberState::Voter, 3);
    assert_eq!(told(&world(&[(1, &ctl), (6, &c)]), "c2"), Ok(None));
    let c = record("c2", MemberKind::Controller, MemberState::Removing, 3);
    assert_eq!(told(&world(&[(1, &ctl), (6, &c)]), "c2"), Ok(None));
    let removing = standby(MemberState::Removing);
    assert_eq!(told(&world(&[(1, &ctl), (2, &removing)]), "s2"), Ok(None));
    let removed = standby(MemberState::Removed);
    let (rev, i) = told(&world(&[(1, &ctl), (2, &removed)]), "s2")
        .unwrap()
        .unwrap();
    assert_eq!((rev, i.id, i.action), (20, 2, MemberAction::Leave));
    let (_, i) = told(&world(&[(1, &ctl), (2, &removed), (4, &removed)]), "s2")
        .unwrap()
        .unwrap();
    assert_eq!((i.id, i.action), (4, MemberAction::Leave), "its latest");
    // Removed, then a member again under a new id: it joins as that one.
    let adding = standby(MemberState::Adding);
    let (_, i) = told(&world(&[(1, &ctl), (2, &removed), (5, &adding)]), "s2")
        .unwrap()
        .unwrap();
    assert_eq!((i.id, i.action), (5, MemberAction::Join));
    // A leader without an address: nothing.
    let mut bare = ctl.clone();
    bare.address = None;
    assert_eq!(told(&world(&[(1, &bare), (2, &adding)]), "s2"), Ok(None));
    // A leader without a pin: nothing (the member could not verify it).
    assert_eq!(told(&unpinned(&[(1, &ctl), (2, &adding)]), "s2"), Ok(None));
    // The leader's pin is newer than both records: its revision.
    let rows = vec![
        row(1, torngat_members::encode(&ctl).unwrap()),
        row(2, torngat_members::encode(&adding).unwrap()),
        pin_row(1, 70),
    ];
    let w = World::build(&layout, rows, HashMap::new(), 0);
    assert_eq!(w.member_of(&n("s2"), 1, uid).unwrap().unwrap().0, 70);
    // Two current records of one node, or one that does not decode: unknown.
    assert_eq!(
        told(&world(&[(1, &ctl), (2, &adding), (3, &adding)]), "s2"),
        Err(())
    );
    let rows = vec![
        row(1, torngat_members::encode(&ctl).unwrap()),
        row(8, b"{}".to_vec()),
    ];
    let w = World::build(&layout, rows, HashMap::new(), 0);
    assert_eq!(told(&w, "s2"), Err(()));
}

/// #144 S1-3: a joining member is told its leader by the key pinned for it, never by the leader
/// record's key; while the leader has no pin, the member is told nothing (it could not verify the
/// leader), and once the pin is written it is told to join.
#[test]
fn a_join_names_its_leader_by_its_pinned_key() {
    use torngat_api::node::{MemberAction, MemberInstruction, MemberKind, MemberState};
    use torngat_members::Record;
    let layout = Layout::new().unwrap();
    let uid = torngat_store::ClusterUid::from_bytes([7; 16]);
    let record = |node: &str, kind, state, k: u8| Record {
        node: n(node),
        kind,
        state,
        address: Some(std::net::SocketAddr::from(([192, 0, 2, k], 7445))),
        spki_sha256: format!("{k:02x}").repeat(32),
        since: time::OffsetDateTime::UNIX_EPOCH,
        keys_sent: None,
    };
    let ctl = record("ctl", MemberKind::Controller, MemberState::Voter, 1);
    let standby = record("s2", MemberKind::NonVoting, MemberState::Adding, 2);
    let versioned = |revision, value| Versioned { revision, value };
    let mut rows = vec![
        (
            torngat_members::record_key(1).unwrap(),
            versioned(10, torngat_members::encode(&ctl).unwrap()),
        ),
        (
            torngat_members::record_key(2).unwrap(),
            versioned(20, torngat_members::encode(&standby).unwrap()),
        ),
    ];
    let unpinned = World::build(&layout, rows.clone(), HashMap::new(), 0);
    assert_eq!(unpinned.member_of(&n("s2"), 1, uid), Ok(None));
    let pin = "e1".repeat(32);
    rows.push((
        torngat_members::pin_key(1).unwrap(),
        versioned(30, torngat_members::peerkeys::encode_pin(&pin).unwrap()),
    ));
    let pinned = World::build(&layout, rows, HashMap::new(), 0);
    let (rev, json) = pinned.member_of(&n("s2"), 1, uid).unwrap().unwrap();
    let i: MemberInstruction = serde_json::from_slice(&json).unwrap();
    i.validate().unwrap();
    assert_eq!((rev, i.action), (30, MemberAction::Join));
    assert_eq!(i.leader.unwrap().spki_sha256, pin);
}
/// The bytes that a node is given of the row of `key` in `w`.
fn bytes_of(w: &World, key: &Key) -> Vec<u8> {
    let (i, v, m) = (w.instances.ok(key), w.volumes.ok(key), w.images.ok(key));
    let row = i.map(|r| &r.bytes).or(v.map(|r| &r.bytes));
    row.or(m.map(|r| &r.bytes)).unwrap().to_vec()
}

/// A node is sent a record that says another scope or name than its key as the key says (#571), one
/// that is its key's byte for byte as it is stored (an instance less what only its guest needs, which
/// this one has not). What was corrected is logged once per key and revision, also when the index is
/// built again, never with what the record says.
#[test]
fn a_node_is_sent_the_corrected_record() {
    let layout = Layout::new().unwrap();
    let [web, db] = &projects()[..] else {
        unreachable!()
    };
    let object = |name: &str, scope: &Scope, spec: Value, status: Value| {
        let m = json!({"name": name, "scope": scope, "uid": Uuid::from_u128(9), "generation": 1});
        serde_json::to_vec(&json!({"metadata": m, "spec": spec, "status": status})).unwrap()
    };
    let volume = |name: &str, scope: &Scope| {
        let spec = json!({"volume_type": "fast", "size_gib": 1});
        object(name, scope, spec, json!({"phase": "placed"}))
    };
    let image = |name: &str, scope: &Scope| {
        let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
        let spec = json!({"source": source, "volume_type": "fast"});
        object(name, scope, spec, json!({"phase": "importing"}))
    };
    let vm = |name: &str, scope: &Scope| {
        let mut v: Value = serde_json::from_slice(&instance(name, Some("n1"), &["net"])).unwrap();
        v["metadata"]["scope"] = json!(scope);
        v["metadata"]["uid"] = json!(Uuid::from_u128(9));
        serde_json::to_vec(&v).unwrap()
    };
    type Make<'a> = &'a dyn Fn(&str, &Scope) -> Vec<u8>;
    let kinds: [(Key, Make); 3] = [
        (keys::instance(web, &n("a")).unwrap(), &vm),
        (keys::volume(web, &n("a")).unwrap(), &volume),
        (keys::image(web, &n("a")).unwrap(), &image),
    ];
    for (key, make) in &kinds {
        let world = |value: &[u8], logged| {
            let value = value.to_vec();
            let rows = vec![(key.clone(), Versioned { revision: 5, value })];
            World::build(&layout, rows, logged, 0)
        };
        let honest = make("a", web);
        let mut w = World::default();
        assert_eq!(logged(|| w = world(&honest, HashMap::new())), "");
        assert_eq!(bytes_of(&w, key), honest, "as it is stored");
        let honest: Value = serde_json::from_slice(&honest).unwrap();
        for lie in [make("a", db), make("other-name", web)] {
            let told = logged(|| w = world(&lie, HashMap::new()));
            assert_eq!(told.matches(key.as_str()).count(), 1, "{told}");
            assert!(
                !told.contains("other-name") && !told.contains("db"),
                "{told}"
            );
            let sent: Value = serde_json::from_slice(&bytes_of(&w, key)).unwrap();
            for field in ["name", "scope", "uid"] {
                assert_eq!(
                    sent["metadata"][field], honest["metadata"][field],
                    "{key:?}"
                );
            }
            // Built again, and applied again at the same revision: not logged again.
            let noted = w.logged.clone();
            assert_eq!(logged(|| w = world(&lie, noted)), "");
            assert_eq!(logged(|| drop(w.apply(&layout, key, Some(&lie), 5))), "");
            // Another revision is; an honest one forgets it.
            let again = logged(|| drop(w.apply(&layout, key, Some(&lie), 6)));
            assert_eq!(again.matches(key.as_str()).count(), 1, "{again}");
            w.apply(&layout, key, Some(&make("a", web)), 7);
            assert!(w.logged.is_empty());
        }
    }
    // The networks of an instance are its key's project's.
    let lie = vm("a", db);
    let mut w = World::default();
    w.apply(&layout, &kinds[0].0, Some(&lie), 5);
    let named = &w.instances.ok(&kinds[0].0).unwrap().networks;
    assert_eq!(*named, [(web.clone(), n("net"))]);
}

/// The rows of node `name`'s record (its roles) and, if given, its removal record of `compute`.
fn roles_rows(name: &str, roles: &[&str], removal: Option<Vec<u8>>) -> Vec<(Key, Versioned)> {
    let record = json!({
        "metadata": {"name": name, "scope": Scope::Platform, "uid": Uuid::from_u128(1), "generation": 1},
        "spec": {"roles": roles}, "status": {"phase": "active"}});
    let mut rows = vec![(
        keys::node(&n(name)).unwrap(),
        Versioned {
            revision: 3,
            value: serde_json::to_vec(&record).unwrap(),
        },
    )];
    if let Some(value) = removal {
        let key = torngat_members::removal::removal_key(&n(name), torngat_api::node::Role::Compute)
            .unwrap();
        rows.push((key, Versioned { revision: 4, value }));
    }
    rows
}

/// What node `name` is told of its roles in a world of `rows`, as text.
fn roles_told(rows: Vec<(Key, Versioned)>, name: &str) -> Result<Option<String>, ()> {
    let layout = Layout::new().unwrap();
    let w = World::build(&layout, rows, HashMap::new(), 0);
    w.roles_of(&n(name))
        .map(|o| o.map(|b| String::from_utf8(b).unwrap()))
}

/// A node is told `forced` only from the stored start (`force_started`, #240 RR-6, owner's
/// decision Q240 b), never from a clock: a force whose due moment has long passed and that has no
/// start is told as not forced; one with its start is told forced. A removal that is over, or of
/// a role the node holds again, is not told. The same index serves the leader and every voting
/// member (7d-2), so what one tells the other tells.
#[test]
fn a_node_is_told_forced_only_from_the_stored_start() {
    use torngat_members::removal::{End, Removal, encode_removal};
    let past_due = Removal::open(1, OffsetDateTime::UNIX_EPOCH)
        .with_force(OffsetDateTime::UNIX_EPOCH, None, time::Duration::ZERO)
        .unwrap();
    let started = Removal {
        force_started: Some(OffsetDateTime::UNIX_EPOCH),
        ..past_due.clone()
    };
    let over = Removal {
        ended: Some((OffsetDateTime::UNIX_EPOCH, End::Forced)),
        ..started.clone()
    };
    let told = |roles: &[&str], r: &Removal| {
        roles_told(
            roles_rows("n1", roles, Some(encode_removal(r).unwrap())),
            "n1",
        )
    };
    assert_eq!(
        told(&[], &past_due),
        Ok(Some(
            r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#
                .into()
        ))
    );
    assert_eq!(
        told(&[], &started),
        Ok(Some(
            r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":true}]}"#
                .into()
        ))
    );
    for (roles, r) in [(&[][..], &over), (&["compute"][..], &past_due)] {
        let t = told(roles, r).unwrap().unwrap();
        assert!(!t.contains("removals"), "{t}");
    }
}

/// A removal record that cannot be read tells nothing: the roles are not sent (the node keeps
/// what it has), and never `forced`.
#[test]
fn an_unreadable_removal_record_tells_no_node_forced() {
    for bad in [&b"{}"[..], br#"{"version":9,"number":1}"#] {
        assert_eq!(
            roles_told(roles_rows("n1", &[], Some(bad.to_vec())), "n1"),
            Err(())
        );
    }
    // Another node's roles are told as before.
    let mut rows = roles_rows("n1", &[], Some(b"{}".to_vec()));
    rows.extend(
        roles_rows("n2", &["compute"], None)
            .into_iter()
            .map(|(k, mut v)| {
                let mut node: Value = serde_json::from_slice(&v.value).unwrap();
                node["metadata"]["name"] = json!("n2");
                node["metadata"]["uid"] = json!(Uuid::from_u128(2));
                v.value = serde_json::to_vec(&node).unwrap();
                (k, v)
            }),
    );
    assert_eq!(
        roles_told(rows, "n2"),
        Ok(Some(r#"{"version":1,"roles":["compute"]}"#.into()))
    );
}

/// A change of a node's removal record wakes that node's stream, and no other's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_removal_record_wakes_its_node() {
    let (_dir, store) = store().await;
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let mut w: Vec<NodeWatch> = ["n1", "n2"].iter().map(|x| index.watch(&n(x))).collect();
    for x in &mut w {
        x.seen();
    }
    let key =
        torngat_members::removal::removal_key(&n("n1"), torngat_api::node::Role::Compute).unwrap();
    let r = torngat_members::removal::Removal::open(1, OffsetDateTime::UNIX_EPOCH);
    store
        .put(
            key,
            torngat_members::removal::encode_removal(&r).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    assert!(index.sync().await);
    assert!(woken(&mut w[0]).await, "n1");
    assert!(!woken(&mut w[1]).await, "n2");
    store.shutdown().await.unwrap();
}
/// The changes of one transaction reach a node whole (#258, #240 RR-6): its node record without
/// `compute` and its removal opened in one write are told together, so the first roles the node
/// takes after it carry the removal (the index tracks the node once the whole revision is in;
/// tracked between the two, it would tell the roles alone under that revision, and the node,
/// which has the revision, would never take the removal). A transaction that deletes the node
/// record and its removal record leaves nothing of either in the index.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_transactions_changes_reach_a_node_whole() {
    use torngat_members::removal::{Removal, encode_removal, removal_key};
    use torngat_store::{Condition, Operation, Transaction};
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let index = NodeIndex::start(store.clone());
    assert!(index.sync().await);
    let mut rx = stream(&index, &store, "n1", cert, crate::service::STREAM_SYNC);
    let first = rx.recv().await.unwrap().unwrap();
    assert_eq!(
        first
            .roles
            .map(|r| String::from_utf8(r).unwrap())
            .as_deref(),
        Some(r#"{"version":1,"roles":["compute"]}"#)
    );
    let key = keys::node(&n("n1")).unwrap();
    let removal = removal_key(&n("n1"), torngat_api::node::Role::Compute).unwrap();
    let mut record: Value = serde_json::from_slice(&node_record("n1", node_uid("n1"))).unwrap();
    record["spec"]["roles"] = json!([]);
    let open = encode_removal(&Removal::open(1, OffsetDateTime::UNIX_EPOCH)).unwrap();
    store
        .transact(Transaction::new(
            vec![Condition::Absent {
                key: removal.clone(),
            }],
            vec![
                Operation::Put {
                    key: key.clone(),
                    value: serde_json::to_vec(&record).unwrap(),
                },
                Operation::Put {
                    key: removal.clone(),
                    value: open,
                },
            ],
        ))
        .await
        .unwrap();
    let next = rx.recv().await.unwrap().unwrap();
    assert_eq!(
        next.roles.map(|r| String::from_utf8(r).unwrap()).as_deref(),
        Some(
            r#"{"version":1,"roles":[],"removals":[{"role":"compute","number":1,"forced":false}]}"#
        )
    );
    // The node record and its removal record deleted in one write: the index keeps neither.
    store
        .transact(Transaction::new(
            vec![Condition::Exists { key: key.clone() }],
            vec![
                Operation::Delete { key },
                Operation::Delete { key: removal },
            ],
        ))
        .await
        .unwrap();
    assert!(index.sync().await);
    {
        let st = index.shared.read();
        assert_eq!(st.world.roles_of(&n("n1")), Ok(None));
        assert!(st.world.removals.rows.is_empty(), "no removal row kept");
    }
    store.shutdown().await.unwrap();
}

/// `Feed::same_revision` gives the rest of a revision's group and nothing of the next revision
/// (left first in the queue, in order); a group that may have been cut (the queue ran over, or a
/// lag comes first) is told as such, so that nothing is tracked from a part of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_feed_gives_a_revisions_group_whole_and_tells_a_cut() {
    use torngat_store::{Operation, Transaction};
    let (_dir, store) = store().await;
    let watch = store.watch_any(vec![keys::all_instances().unwrap()]);
    let mut feed = Feed::new(watch, Hooks::default());
    let rev = store
        .transact(Transaction::new(
            Vec::new(),
            vec![
                Operation::Put {
                    key: ikey("a"),
                    value: instance("a", None, &[]),
                },
                Operation::Put {
                    key: ikey("b"),
                    value: instance("b", None, &[]),
                },
            ],
        ))
        .await
        .unwrap();
    let later = store
        .put(ikey("c"), instance("c", None, &[]), Precondition::None)
        .await
        .unwrap();
    let first = feed.next().await.unwrap();
    assert_eq!((first.revision, first.key.clone()), (rev, ikey("a")));
    let second = feed.same_revision(rev).unwrap().unwrap();
    assert_eq!((second.revision, second.key.clone()), (rev, ikey("b")));
    // Wait until the next revision's change is there: it is not of the group, and stays.
    while feed.queue.is_empty() {
        match feed.watch.try_next() {
            Some(r) => feed.hold(r),
            None => tokio::time::sleep(Duration::from_millis(10)).await,
        }
    }
    assert_eq!(feed.same_revision(rev).unwrap(), None);
    let third = feed.next().await.unwrap();
    assert_eq!((third.revision, third.key), (later, ikey("c")));
    // Cut: the queue ran over with nothing left in it, or a lag comes first.
    feed.over = true;
    assert_eq!(feed.same_revision(later).unwrap_err(), Cut);
    feed.over = false;
    feed.queue.push_back(Err(StoreError::WatchLagged));
    assert_eq!(feed.same_revision(later).unwrap_err(), Cut);
    store.shutdown().await.unwrap();
}

/// Whether the index holds `name`'s identity and its node record (whether or not each decodes).
fn identity_and_record(index: &NodeIndex, name: &Name) -> (bool, bool) {
    let st = index.shared.read();
    (
        st.world
            .identities
            .rows
            .contains_key(&keys::node_identity(name).unwrap()),
        st.world.nodes.rows.contains_key(&keys::node(name).unwrap()),
    )
}

/// #167 (owner's decision Q263 a): the join's one write puts the identity and the node record
/// under one revision, and the index applies a revision whole, so neither the leader's index nor
/// the index of a voter that serves streams ever holds a joined node's identity without its
/// record: no heartbeat and no stream is checked between the two. Polled while the joins are
/// written, and checked after each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_join_reaches_the_node_index_whole() {
    use std::sync::atomic::AtomicBool;
    let (_dir, store) = store().await;
    let leader = NodeIndex::start(store.clone());
    let (_faults, _reads, voter) = follower::follower(&store, Faults::default()).await;
    assert!(leader.sync().await);
    assert!(voter.sync().await);
    let ca = torngat_pki::Ca::generate().unwrap();
    let names: Vec<Name> = (0..20).map(|i| n(&format!("j{i}"))).collect();
    let done = AtomicBool::new(false);
    let writes = async {
        for name in &names {
            let token = torngat_pki::JoinToken::generate().unwrap();
            let tkey = keys::join_token(token.id()).unwrap();
            let revision = store
                .put(tkey.clone(), b"{}".to_vec(), Precondition::Absent)
                .await
                .unwrap();
            let ident = ca
                .issue_node(name)
                .unwrap()
                .identity(torngat_pki::KeyStorage::File, uuid::Uuid::now_v7())
                .unwrap();
            crate::join::enroll_in_one_write(
                &store,
                tkey,
                revision,
                (token.id(), false),
                name,
                &ident,
            )
            .await
            .unwrap();
            for (index, which) in [(&leader, "the leader's"), (&voter, "a voter's")] {
                assert!(index.sync().await, "{which}");
                assert_eq!(
                    identity_and_record(index, name),
                    (true, true),
                    "{name}: {which} index"
                );
            }
        }
        done.store(true, SeqCst);
    };
    let polls = async {
        while !done.load(SeqCst) {
            for (index, which) in [(&leader, "the leader's"), (&voter, "a voter's")] {
                for name in &names {
                    let (identity, record) = identity_and_record(index, name);
                    assert!(
                        !identity || record,
                        "{name}: {which} index holds the identity without the record"
                    );
                }
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    tokio::join!(writes, polls);
    store.shutdown().await.unwrap();
}

/// Owner's decision Q272 b: a heartbeat is answered only for a node that registered. A node
/// record in phase `joining` (its join made it) or `provisioning` (the first node's, made by
/// `init`) is refused "register first", as one with no record, from the leader's index, from a
/// voter's and from the store when the index cannot tell; once its first `Register` made it
/// `active`, every path admits it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_joined_node_s_heartbeat_is_refused_until_it_registers() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let faults = Arc::new(Faults::default());
    let leader = NodeIndex::start_faulty(store.clone(), faults.clone());
    let (_f, _reads, voter) = follower::follower(&store, Faults::default()).await;
    let n1 = n("n1");
    let got = |r: Result<(As, Uuid), tonic::Status>| {
        r.map(drop).map_err(|s| (s.code(), s.message().to_owned()))
    };
    for phase in ["joining", "provisioning", "active"] {
        let mut record: Value = serde_json::from_slice(&node_record("n1", node_uid("n1"))).unwrap();
        record["status"]["phase"] = json!(phase);
        store
            .put(
                keys::node(&n1).unwrap(),
                serde_json::to_vec(&record).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();
        let want = if phase == "active" {
            Ok(())
        } else {
            Err((tonic::Code::FailedPrecondition, "register first".to_owned()))
        };
        assert!(leader.sync().await, "{phase}");
        let r = crate::service::heartbeat_check(&leader, &store, &n1, &cert).await;
        assert_eq!(got(r), want, "{phase}: the leader's index");
        assert!(voter.sync().await, "{phase}");
        let r = crate::service::heartbeat_check(&voter, &store, &n1, &cert).await;
        assert_eq!(got(r), want, "{phase}: a voter's index");
        // The leader's index cannot tell: the store is read, and answers the same.
        let r = from_the_store(phase, &leader, &faults, &store, &n1, &cert).await;
        assert_eq!(got(r), want, "{phase}: the store");
        faults.not_leader.store(false, SeqCst);
    }
    store.shutdown().await.unwrap();
}

/// `heartbeat_check` of `node` once `index` (started with `faults`) can no longer tell, as a
/// leader whose confirmation fails: its answer, after a read of `store`. `what` names the case in
/// the failure messages.
async fn from_the_store(
    what: &str,
    index: &NodeIndex,
    faults: &Faults,
    store: &Store,
    node: &Name,
    cert: &[u8],
) -> Result<(As, Uuid), tonic::Status> {
    faults.not_leader.store(true, SeqCst);
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while index.heartbeat(node, cert).await.is_some() {
        assert!(
            std::time::Instant::now() < deadline,
            "{what}: still answered"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (reads, _) = store.op_counts();
    let r = crate::service::heartbeat_check(index, store, node, cert).await;
    assert!(store.op_counts().0 > reads, "{what}: the store was read");
    r
}

/// A node record that does not decode has no phase to read: it counts as registered, as any record
/// did before Q272 b, on both paths alike (the index's `World::registered` and the store's read in
/// `heartbeat_check`), so the two never answer a heartbeat differently.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_undecodable_node_record_counts_as_registered_on_both_paths() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let n1 = n("n1");
    for value in ["{not json", r#"{"status":{"phase":"later"}}"#] {
        store
            .put(keys::node(&n1).unwrap(), value.into(), Precondition::None)
            .await
            .unwrap();
        let faults = Arc::new(Faults::default());
        let index = NodeIndex::start_faulty(store.clone(), faults.clone());
        assert!(index.sync().await, "{value}");
        let r = crate::service::heartbeat_check(&index, &store, &n1, &cert).await;
        assert!(r.is_ok(), "{value}: the index: {r:?}");
        let r = from_the_store(value, &index, &faults, &store, &n1, &cert).await;
        assert!(r.is_ok(), "{value}: the store: {r:?}");
    }
    store.shutdown().await.unwrap();
}

/// #158 (owner's decision of 2026-12-19): the node write budget's setting in effect, as the index
/// hands it to the control service's budget, is the stored value as soon as the index has it, and
/// the defaults (`enforce`, 5 a second, 200) with no record and for a value that does not decode
/// (another version, a shape this release does not read, a value out of bounds): never "no limit",
/// never the last value read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_unreadable_setting_enforces_the_defaults() {
    use torngat_api::settings::BudgetMode;
    let (_dir, store) = store().await;
    let key = keys::node_writes().unwrap();
    let index = NodeIndex::start(store.clone());
    let writes = index.node_writes();
    assert!(index.sync().await);
    assert_eq!(*writes.borrow(), Some(NodeWrites::default()), "no record");
    let count = NodeWrites::new(Some(1), Some(50), Some(BudgetMode::Count)).unwrap();
    let put = |value: &str| {
        let (store, key, value) = (store.clone(), key.clone(), value.as_bytes().to_vec());
        async move {
            store.put(key, value, Precondition::None).await.unwrap();
        }
    };
    for bad in [
        r#"{"version":2,"mode":"count"}"#,
        r#"{"version":1,"mode":"off"}"#,
        r#"{"version":1,"burst":0,"mode":"count"}"#,
        r#"{"version":1,"writes_per_second":1,"mode":"count","extra":1}"#,
        "{not json",
    ] {
        put(r#"{"version":1,"writes_per_second":1,"burst":50,"mode":"count"}"#).await;
        assert!(index.sync().await);
        assert_eq!(
            *writes.borrow(),
            Some(count),
            "the stored value, before {bad}"
        );
        put(bad).await;
        assert!(index.sync().await);
        let now = writes.borrow().unwrap();
        assert_eq!(now, NodeWrites::default(), "{bad}");
        assert_eq!(now.mode(), BudgetMode::Enforce, "{bad}");
    }
    // Deleted: the defaults too.
    put(r#"{"version":1,"mode":"count"}"#).await;
    assert!(index.sync().await);
    assert_eq!(writes.borrow().map(|w| w.mode()), Some(BudgetMode::Count));
    store.delete(key.clone(), Precondition::None).await.unwrap();
    assert!(index.sync().await);
    assert_eq!(*writes.borrow(), Some(NodeWrites::default()), "deleted");
    // A new index reads a stored value at its build.
    put(r#"{"version":1,"mode":"count"}"#).await;
    let again = NodeIndex::start(store.clone());
    assert!(again.sync().await);
    assert_eq!(
        again.node_writes().borrow().map(|w| w.mode()),
        Some(BudgetMode::Count)
    );
    store.shutdown().await.unwrap();
}
// ---------- Over the handle's second form (#144 S2-5d) ----------

/// The handle over a socket of `store` (its second form), the server's handle the first form.
/// Node `n1`'s record is written first, of the id its instances carry (#181).
async fn over_socket(store: &Store) -> torngat_seam::testing::OverSocket {
    store
        .put(
            keys::node(&n("n1")).unwrap(),
            node_record("n1", node_uid("n1")),
            Precondition::None,
        )
        .await
        .unwrap();
    torngat_seam::testing::over_socket(
        Seam::serving(store.clone(), None),
        Arc::new(torngat_seam::testing::LeaderReads(store.clone())),
        Arc::new(|_| None),
        torngat_store::ClusterUid::from_bytes([7; 16]),
        "the CA's certificate".into(),
    )
    .await
}

/// Waits until `f` holds, at most 20 s.
async fn until(mut f: impl FnMut() -> bool) {
    tokio::time::timeout(Duration::from_secs(20), async {
        while !f() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .unwrap();
}

/// S2-5d C1: built from a handle of the second form, the index becomes ready, and a later write
/// of a node's object reaches its stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_index_builds_and_follows_over_the_socket() {
    let (_dir, store) = store().await;
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let over = over_socket(&store).await;
    let index = NodeIndex::start_on(over.seam.clone(), Arc::default());
    assert!(index.sync().await);
    assert_eq!(index.set_for(&n("n1")).unwrap().instances.unwrap().len(), 1);
    let mut w = index.watch(&n("n1"));
    w.seen();
    store
        .put(
            ikey("b"),
            instance("b", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let woke = tokio::time::timeout(Duration::from_secs(10), w.changed()).await;
    assert!(woke.is_ok(), "the stream is woken");
    assert!(index.sync().await);
    assert_eq!(
        index.set_for(&n("n1")),
        Some(oracle::set_for(&store, &n("n1")).await.unwrap())
    );
    assert_eq!(index.set_for(&n("n1")).unwrap().instances.unwrap().len(), 2);
    drop(index);
    drop(over);
    store.shutdown().await.unwrap();
}

/// The index of `over`'s handle, its watch bringing no change of its own accord: as the leader's, or
/// (`follows`) as that of a voting member that does not lead, its read indexes from `store`.
async fn behind(
    store: &Store,
    over: &torngat_seam::testing::OverSocket,
    follows: bool,
    timing: Timing,
) -> (Arc<Faults>, NodeIndex) {
    over.hold_groups(true);
    let faults = Arc::new(Faults {
        follower: follows.into(),
        not_leader: follows.into(),
        timing: Some(timing),
        ..Default::default()
    });
    let seam = over.seam.clone();
    let index = if follows {
        follower::set_streams(store, true).await;
        NodeIndex::start_reading_on(seam, faults.clone(), follower::Reads::new(store))
    } else {
        NodeIndex::start_on(seam, faults.clone())
    };
    assert!(index.sync().await);
    (faults, index)
}

/// A confirmation that is answered after its own bounds (its call waited for a place) still leaves
/// the watch time to bring what was written: the syncs are answered. The same wait, on the feed
/// itself, for a read index of the leader answered as its time ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_slow_confirmation_leaves_the_watch_its_time() {
    let (_dir, store) = store().await;
    let over = over_socket(&store).await;
    let timing = Timing {
        // No tick among the syncs.
        every: Duration::from_secs(600),
        quorum: Duration::from_millis(500),
        apply: Duration::from_millis(500),
        ..unreachable_bounds()
    };
    let (faults, index) = behind(&store, &over, false, timing).await;
    let write = async || {
        let put = store.put(ikey("a"), instance("a", None, &[]), Precondition::None);
        put.await.unwrap()
    };
    for i in 0..3 {
        *faults.slow_once.lock().unwrap() = Some(Duration::from_millis(1100));
        write().await;
        assert!(index.sync().await, "{i}");
    }
    let prefixes = vec![Prefix::new("compute", ["orgs"]).unwrap()];
    let watch = over.seam.watch_any(prefixes).await.unwrap();
    let mut feed = Feed::new(watch, Hooks::default());
    let wrote = write().await;
    // Well past: a timer rounds up, and the mark can come within a millisecond.
    let ended = tokio::time::Instant::now() - Duration::from_millis(50);
    assert!(!feed.reached(wrote, ended).await);
    assert!(feed.reached_after(wrote, ended).await);
    drop(index);
    drop(over);
    store.shutdown().await.unwrap();
}

/// What a watch brought is applied also when it did not reach the confirmation in time, with syncs
/// that keep coming: the open stream of a node whose identity was removed ends then, not at its
/// next check of the store.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_late_watch_does_not_keep_a_revoked_node_s_stream() {
    for follows in [false, true] {
        let (_dir, store) = store().await;
        let ca = torngat_pki::Ca::generate().unwrap();
        let cert = enrolled(&store, &ca, "n1").await;
        let half = Duration::from_millis(500);
        let faults = Faults {
            timing: Some(Timing {
                quorum: half,
                apply: half,
                // The bound of the watch on a member that does not lead.
                confirmed_for: if follows { half * 2 } else { half * 120 },
                identities_every: Duration::from_secs(600),
                identities_for: Duration::from_secs(600),
                ..unreachable_bounds()
            }),
            ..Default::default()
        };
        let (faults, index) = if follows {
            let (faults, _, index) = follower::follower(&store, faults).await;
            (faults, index)
        } else {
            let faults = Arc::new(faults);
            let index = NodeIndex::start_faulty(store.clone(), faults.clone());
            (faults, index)
        };
        assert!(index.sync().await);
        let first_sync = crate::service::STREAM_SYNC;
        let mut rx = stream(&index, &store, "n1", cert, first_sync);
        rx.recv().await.unwrap().unwrap();
        faults.watch_late.store(true, SeqCst);
        // Callers that do not wait for each other: one is always queued.
        let callers = tokio::spawn({
            let index = index.clone();
            async move {
                loop {
                    let index = index.clone();
                    tokio::spawn(async move { index.sync().await });
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        });
        let gone = store.delete(keys::node_identity(&n("n1")).unwrap(), Precondition::None);
        gone.await.unwrap();
        // Two waits at most, well before the stream's own check (5 s).
        let end = tokio::time::timeout(Duration::from_secs(4), async {
            loop {
                if let Err(s) = rx.recv().await.unwrap() {
                    break s;
                }
            }
        });
        let end = end.await.map(|s| s.code());
        assert_eq!(end, Ok(tonic::Code::PermissionDenied), "{follows}");
        callers.abort();
        store.shutdown().await.unwrap();
    }
}

/// Over the socket the index's watch is another stream than the answers of the calls: a node whose
/// identity another program removed is refused by its next heartbeat also while the watch is behind,
/// on the leader and on a member that does not lead, and let in by the next once it is there again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_revoked_by_another_program_is_refused_while_the_watch_is_behind() {
    for follows in [false, true] {
        let (_dir, store) = store().await;
        let ca = torngat_pki::Ca::generate().unwrap();
        let cert = enrolled(&store, &ca, "n1").await;
        let identity = keys::node_identity(&n("n1")).unwrap();
        let held = store.get(&identity).await.unwrap().unwrap().value;
        let over = over_socket(&store).await;
        let (_faults, index) = behind(&store, &over, follows, unreachable_bounds()).await;
        let builds = index.builds();
        for i in 0..10 {
            let let_in = index.heartbeat(&n("n1"), &cert).await.unwrap();
            assert_eq!(let_in.unwrap(), node_uid("n1"), "{follows} {i}");
            let gone = store.delete(identity.clone(), Precondition::None);
            gone.await.unwrap();
            let refused = index.heartbeat(&n("n1"), &cert).await.unwrap();
            assert_eq!(
                refused.map_err(|s| s.code()),
                Err(tonic::Code::PermissionDenied),
                "{follows} {i}"
            );
            let back = store.put(identity.clone(), held.clone(), Precondition::None);
            back.await.unwrap();
        }
        assert_eq!(index.builds(), builds, "never rebuilt");
        drop(index);
        drop(over);
        store.shutdown().await.unwrap();
    }
}

/// A member that does not lead compares the identities it reads with its index only once its watch
/// holds every change up to the read: a watch that is behind is no difference and rebuilds nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_identity_read_waits_for_a_watch_that_is_behind() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let over = over_socket(&store).await;
    let timing = Timing {
        identities_every: Duration::from_millis(20),
        floor: Duration::from_millis(5),
        ..Timing::default()
    };
    let (faults, index) = behind(&store, &over, true, timing).await;
    let builds = index.builds();
    for i in 0..20 {
        enrolled(&store, &ca, &format!("a{i}")).await;
        let read = faults.identity_reads.load(SeqCst);
        until(|| faults.identity_reads.load(SeqCst) > read + 1).await;
    }
    assert_eq!(index.identity_differences(), 0);
    assert_eq!(index.builds(), builds, "never rebuilt");
    drop(index);
    drop(over);
    store.shutdown().await.unwrap();
}

/// A watch that does not bring what was committed in time: no sync is answered, no heartbeat is
/// judged from the index and the confirmations count for nothing, so that streams wait; the index is
/// not rebuilt, and serves again as soon as the watch is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_index_whose_watch_is_late_is_not_current_and_not_rebuilt() {
    let (_dir, store) = store().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let cert = enrolled(&store, &ca, "n1").await;
    let faults = Arc::new(Faults {
        timing: Some(Timing {
            every: Duration::from_millis(50),
            confirmed_for: Duration::from_secs(1),
            // How long the late watch is waited for.
            quorum: Duration::from_secs(1),
            apply: Duration::from_secs(1),
            ..unreachable_bounds()
        }),
        ..Default::default()
    });
    let index = NodeIndex::start_faulty(store.clone(), faults.clone());
    assert!(index.sync().await);
    let builds = index.builds();
    faults.watch_late.store(true, SeqCst);
    assert!(!index.sync().await);
    assert!(index.heartbeat(&n("n1"), &cert).await.is_none());
    until(|| matches!(index.serving(), View::Wait)).await;
    faults.watch_late.store(false, SeqCst);
    until(|| matches!(index.serving(), View::Ready(As::Leader))).await;
    assert!(index.sync().await);
    assert!(index.heartbeat(&n("n1"), &cert).await.unwrap().is_ok());
    assert_eq!(index.builds(), builds, "never rebuilt");
    store.shutdown().await.unwrap();
}

/// S2-5d C2: the seam's server stops while the index is ready (the connection is lost): the
/// index is unavailable meanwhile, its task tries again, and once the server is back it is
/// ready again, with what was written meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_node_index_builds_again_after_the_seam_s_connection_was_lost() {
    let (_dir, store) = store().await;
    store
        .put(
            ikey("a"),
            instance("a", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    let mut over = over_socket(&store).await;
    let index = NodeIndex::start_on(over.seam.clone(), Arc::default());
    assert!(index.sync().await);
    over.stop_server().await;
    // Rebuilt first (being built), then unavailable while its reads fail, with no sets.
    until(|| {
        matches!(index.view(&caller("n1"), b"cert"), View::Unavailable)
            && index.set_for(&n("n1")).is_none()
    })
    .await;
    store
        .put(
            ikey("b"),
            instance("b", Some("n1"), &[]),
            Precondition::None,
        )
        .await
        .unwrap();
    // Longer than a retry: the task is still there, trying.
    tokio::time::sleep(RETRY * 2).await;
    assert!(!index._task.0.is_finished(), "the index's task goes on");
    over.start_server();
    until(|| index.set_for(&n("n1")).is_some()).await;
    assert!(index.sync().await);
    assert_eq!(
        index.set_for(&n("n1")),
        Some(oracle::set_for(&store, &n("n1")).await.unwrap())
    );
    assert_eq!(index.set_for(&n("n1")).unwrap().instances.unwrap().len(), 2);
    drop(index);
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d C3: a prefix off the serving program's read list still ends the index's task, in both
/// forms of the handle: a refusal is a fault of the build, not a read that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_prefix_off_the_list_still_ends_the_node_index_s_task() {
    let (_dir, store) = store().await;
    let over = over_socket(&store).await;
    for (form, seam) in [
        ("first", Seam::serving(store.clone(), None)),
        ("second", over.seam.clone()),
    ] {
        let faults = Arc::new(Faults::default());
        faults.off_list.store(true, SeqCst);
        let index = NodeIndex::start_on(seam, faults);
        until(|| index._task.0.is_finished()).await;
        assert!(
            matches!(index.view(&caller("n1"), b"cert"), View::Unavailable),
            "{form}"
        );
        assert!(!index.sync().await, "{form}");
    }
    drop(over);
    store.shutdown().await.unwrap();
}

/// S2-5d round 1: a store that closed ends the index's task when its watch cannot be opened
/// again, as when its read fails: a watch refused `Closed`, or one that cannot be opened (over
/// the seam's socket, a lost connection) once Raft stopped. Not tried again forever.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_store_that_closed_ends_the_node_index_s_task_at_its_watch() {
    // Refused `Closed`.
    let (_dir, closed) = store().await;
    let faults = Arc::new(Faults::default());
    let index = NodeIndex::start_on(Seam::serving(closed.clone(), None), faults.clone());
    assert!(index.sync().await);
    *faults.watch_fails.lock().unwrap() = Some(|| StoreError::Closed);
    faults.lag();
    until(|| index._task.0.is_finished()).await;
    drop(index);
    closed.shutdown().await.unwrap();

    // Not opened while Raft stopped.
    let (_dir2, store2) = store().await;
    let faults = Arc::new(Faults::default());
    let index = NodeIndex::start_on(Seam::serving(store2.clone(), None), faults.clone());
    assert!(index.sync().await);
    *faults.watch_fails.lock().unwrap() = Some(|| StoreError::Unavailable);
    faults.lag();
    until(|| matches!(index.view(&caller("n1"), b"cert"), View::Unavailable)).await;
    store2.shutdown().await.unwrap();
    until(|| index._task.0.is_finished()).await;
}

#[derive(Debug, Clone, Copy, PartialEq)]
enum Sent {
    Instance,
    Volume,
    Image,
}

/// What `node` is sent of `kind`; `None` while that is not known. Object by object it is the same
/// ([`same_objects`], in the histories).
fn sent(w: &World, node: &str, kind: Sent) -> Option<Vec<Vec<u8>>> {
    let set = w.set_for(&n(node));
    match kind {
        Sent::Instance => set.instances.ok(),
        Sent::Volume => set.storage.map(|s| s.0.volumes),
        Sent::Image => set.storage.map(|s| s.1),
    }
}

/// Of the records with one uid, a node is sent the one used and no other (#571): beside one of the
/// platform's own organization a customer's is never sent, also when it says that it is being deleted,
/// which would delete the disk. Of two customers' none is sent; the node of such an instance is held,
/// as it would else stop the machine and forget it. The one left is sent again once the other is gone,
/// and every node that this changes is woken.
#[test]
fn a_record_with_another_s_uid_is_never_sent_to_a_node() {
    let layout = Layout::new().unwrap();
    let system = Scope::Project {
        org: n("system"),
        project: n("tools"),
    };
    let [web, db] = &projects()[..] else {
        unreachable!()
    };
    let object = |scope: &Scope, spec: Value, status: Value| {
        let m = json!({"name": "a", "scope": scope, "uid": Uuid::from_u128(9), "generation": 1});
        serde_json::to_vec(&json!({"metadata": m, "spec": spec, "status": status})).unwrap()
    };
    let on =
        |node: &str, phase: &str| json!({"phase": phase, "node": node, "node_uid": node_uid(node)});
    let volume = |scope: &Scope, node: &str, lies: bool| {
        let spec = json!({"volume_type": "fast", "size_gib": 1});
        let phase = if lies { "deleting" } else { "ready" };
        let pool = json!({"name": "p", "uid": Uuid::new_v5(&node_uid(node), b"pool")});
        object(scope, spec, json!({"phase": phase, "pool": pool}))
    };
    let image = |scope: &Scope, node: &str, _: bool| {
        let source = json!({"checksum": {"sha256": "ab".repeat(32)}});
        let spec = json!({"source": source, "volume_type": "fast"});
        object(scope, spec, on(node, "importing"))
    };
    let vm = |scope: &Scope, node: &str, _: bool| {
        object(
            scope,
            json!({"vcpus": 1, "memory_mib": 64}),
            on(node, "running"),
        )
    };
    type Make<'a> = &'a dyn Fn(&Scope, &str, bool) -> Vec<u8>;
    type At = fn(&Scope, &Name) -> Result<Key, torngat_store::KeyError>;
    let kinds: [(Sent, At, Make); 3] = [
        (Sent::Instance, keys::instance, &vm),
        (Sent::Volume, keys::volume, &volume),
        (Sent::Image, keys::image, &image),
    ];
    for (kind, at, make) in kinds {
        let at = |s: &Scope| at(s, &n("a")).unwrap();
        // Two nodes, a pool on each, and the honest record on n1.
        let mut w = World::default();
        for node in ["n1", "n2"] {
            let record = node_record(node, node_uid(node));
            w.apply(&layout, &keys::node(&n(node)).unwrap(), Some(&record), 1);
            let uid = Uuid::new_v5(&node_uid(node), b"pool");
            let pool = json!({"metadata": {"name": node, "scope": Scope::Platform, "uid": uid, "generation": 1},
                "spec": {"node": node, "driver": "lvm", "source": "vg"},
                "status": {"claimed": true, "node_uid": node_uid(node)}});
            let pool = serde_json::to_vec(&pool).unwrap();
            w.apply(
                &layout,
                &keys::storage_pool(&n(node)).unwrap(),
                Some(&pool),
                1,
            );
        }
        let put = |w: &mut World, s: &Scope, value: Option<&[u8]>| {
            let t = w.apply(&layout, &at(s), value, 5);
            t.all || t.nodes.contains(&n("n1"))
        };
        for (honest, liar) in [(&system, web), (web, db)] {
            let real = make(honest, "n1", false);
            put(&mut w, honest, Some(&real));
            assert_eq!(sent(&w, "n1", kind), Some(vec![real.clone()]));
            for node in ["n1", "n2"] {
                let lie = make(liar, node, true);
                let woken = put(&mut w, liar, Some(&lie));
                if *honest == system {
                    assert_eq!(sent(&w, "n1", kind), Some(vec![real.clone()]), "{kind:?}");
                    assert_eq!(sent(&w, "n2", kind), Some(vec![]), "{kind:?}");
                } else {
                    assert!(woken, "{kind:?}: n1 is not woken");
                    let none = (kind != Sent::Instance).then(Vec::new);
                    assert_eq!(sent(&w, "n1", kind), none, "{kind:?}");
                    assert_eq!(sent(&w, node, kind), none, "{kind:?}");
                }
                // Gone, the honest one is sent again.
                let woken = put(&mut w, liar, None);
                assert!(woken || *honest == system, "{kind:?}: n1 is not woken");
                assert_eq!(sent(&w, "n1", kind), Some(vec![real.clone()]));
            }
            put(&mut w, honest, None);
        }
    }
}

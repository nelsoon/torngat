//! The keys of projects and of their volumes under random orders of what touches them (#555 R3-3c):
//! `Volume.Key`, `Volume.DestroyKey`, the leader's pass, a project's mark, put back and
//! `Project.End`, its name made again, and taken-over programs that write what they can: the
//! customers' (state keys that name another project's uid, a project's own state changed and written
//! back, #571) and the serving one (volumes hidden from the end), and the operator's suspension and
//! its resume. One operation is held at a random place while others run whole. The rules checked after
//! every step are [`Model::check`]'s; at the end, without the hostile writer, every project can be ended ([`Model::end_all`]). Each step is printed after its seed, for a run
//! that fails.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use serde_json::json;
use tempfile::TempDir;
use tokio::sync::{Notify, oneshot};
use torngat_api::tenancy::{State, StateKey, TenancyKind};
use torngat_api::{Name, Scope};
use torngat_controller::keys;
use torngat_controller::volume_keys::{VolumeKeyRecord, VolumeKeys};
use torngat_keys::PlatformKey;
use torngat_seam::project_key::ProjectKeyRecord;
use torngat_seam::testing::end_project_between;
use torngat_seam::{OpError, Seam, tenancy_state_key};
use torngat_store::{Key, Precondition, Store, Versioned};
use uuid::Uuid;

const SEEDS: u64 = 12;
const STEPS: usize = 250;
const PATHS: usize = 3;
const VOLUMES: usize = 2;

/// splitmix64: a failure is found again by its seed.
struct Rng(u64);

impl Rng {
    fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }
}

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn path(p: usize) -> Scope {
    Scope::Project {
        org: n("acme"),
        project: n(["web", "api", "db"][p]),
    }
}

fn suspension(p: usize) -> Key {
    torngat_seam::holds::key_of(&path(p)).unwrap().unwrap()
}

/// One operation. A volume is its project's place, its own, and its uid.
#[derive(Debug, Clone)]
enum Op {
    /// The API's create of the project, if the name is free.
    Create(usize, Uuid),
    Mark(usize),
    PutBack(usize),
    /// The end, asked as the API asks it; `stale`: with the revision before the mark's.
    End {
        p: usize,
        stale: bool,
    },
    Key(usize, usize, Uuid),
    /// The volume's deletion: marked, its key destroyed, its object removed.
    Delete(usize, usize, Uuid),
    Pass,
    /// The hostile writer: the state key at `p` names `uid`.
    Forge {
        p: usize,
        uid: Uuid,
        deleting: bool,
    },
    DropState(usize),
    /// The hostile writer: the objects of the project's volumes are gone, their keys are not.
    Hide(usize),
    /// The operator's suspension of the project, on its name. The serving program cannot write one.
    Suspension(usize),
    Resume(usize),
}

/// Where an operation is held.
#[derive(Debug, Clone, Copy)]
enum At {
    BeforeState,
    AfterState,
    AfterKey,
    KeyMade,
    /// Of an end: between its reads and its write. A `Volume.Key` is not held there.
    BeforeWrite,
}

enum Done {
    Nothing,
    Key(Uuid, Result<[u8; 32], OpError>),
    /// The place, and the uid its state key named.
    End(usize, Uuid, Result<(), OpError>),
}

#[derive(Clone)]
struct World {
    store: Store,
    seam: Seam,
    /// Of the customers' program, which writes the states of projects.
    customers: Seam,
    node: Uuid,
    pool: Uuid,
}

impl World {
    async fn new(dir: &TempDir) -> Self {
        let store = torngat_apiserver::testing::open_store(dir.path()).await;
        let platform = Arc::new(PlatformKey::generate().unwrap());
        let operations = Arc::new(VolumeKeys::new(store.clone(), platform));
        let seam = Seam::serving(store.clone(), None).with_platform_key_operations(operations);
        let (node, pool) = (Uuid::now_v7(), Uuid::now_v7());
        let w = Self {
            store,
            customers: seam.clone().for_customers(),
            seam,
            node,
            pool,
        };
        let meta = |name: &str, uid: Uuid| json!({"name": name, "scope": {"kind": "platform"}, "uid": uid});
        let record = json!({"metadata": meta("n1", node), "spec": {"roles": ["compute"]},
                            "status": {"phase": "active"}});
        // Its join makes it, not the serving program (#571).
        let value = record.to_string().into_bytes();
        let made = w
            .store
            .put(keys::node(&n("n1")).unwrap(), value, Precondition::None);
        made.await.unwrap();
        let record = json!({"metadata": meta("p1", pool), "status": {"node_uid": node},
                            "spec": {"node": "n1", "driver": "lvm", "source": "data"}});
        w.put(keys::storage_pool(&n("p1")).unwrap(), &record).await;
        w
    }

    /// A write of the serving program, on its own list of keys.
    async fn put(&self, at: Key, value: &serde_json::Value) {
        let put = self
            .seam
            .put(at, value.to_string().into_bytes(), Precondition::None);
        put.await.unwrap();
    }

    async fn state(&self, p: usize) -> Option<(StateKey, u64)> {
        let v = self.store.get(&tenancy_state_key(&path(p)).unwrap()).await;
        let v = v.unwrap()?;
        let state = StateKey::decode(TenancyKind::Project, &v.value).unwrap();
        Some((state, v.revision))
    }

    async fn set_state(&self, p: usize, uid: Uuid, deleting: bool) {
        let state = match deleting {
            true => State::Deleting(time::OffsetDateTime::now_utc()),
            false => State::Active,
        };
        let value = StateKey { uid, state }.encode().unwrap();
        let at = tenancy_state_key(&path(p)).unwrap();
        let put = self.customers.put(at, value, Precondition::None);
        put.await.unwrap();
    }

    fn volume(v: usize) -> Name {
        n(["data", "logs"][v])
    }

    async fn put_volume(&self, p: usize, v: usize, uid: Uuid, phase: &str) {
        let user = Uuid::now_v7();
        let record = json!({
            "metadata": {"name": Self::volume(v), "scope": path(p), "uid": uid},
            "spec": {"volume_type": "fast", "size_gib": 1},
            "status": {"phase": phase, "pool": {"name": "p1", "uid": self.pool},
                       "attached_to": user, "epoch": 1,
                       "grants": [{"node_uid": self.node, "mode": "writer", "epoch": 1,
                                   "for": {"instance": user}}]},
        });
        let at = keys::volume(&path(p), &Self::volume(v)).unwrap();
        self.put(at, &record).await;
    }

    async fn drop_volume(&self, p: usize, v: usize) {
        self.drop(keys::volume(&path(p), &Self::volume(v)).unwrap())
            .await;
    }

    async fn drop(&self, at: Key) {
        self.seam.delete(at, Precondition::None).await.unwrap();
    }

    async fn run(&self, op: &Op, between: impl AsyncFnMut()) -> Done {
        match *op {
            Op::Create(p, uid) => {
                if self.state(p).await.is_none() {
                    self.set_state(p, uid, false).await;
                }
            }
            Op::Mark(p) | Op::PutBack(p) => {
                if let Some((state, _)) = self.state(p).await {
                    let mark = matches!(op, Op::Mark(_));
                    if mark != matches!(state.state, State::Deleting(_)) {
                        self.set_state(p, state.uid, mark).await;
                    }
                }
            }
            Op::End { p, stale } => {
                if let Some((state, at)) = self.state(p).await {
                    let at = at - u64::from(stale);
                    let of = path(p);
                    let r = end_project_between(&self.store, &of, state.uid, at, between).await;
                    return Done::End(p, state.uid, r);
                }
            }
            Op::Key(p, v, uid) => {
                self.put_volume(p, v, uid, "placed").await;
                let ask =
                    self.seam
                        .volume_key(n("n1"), self.node, path(p), Self::volume(v), uid, 1);
                return Done::Key(uid, ask.await.key.map(|k| *k.expose()));
            }
            Op::Delete(p, v, uid) => {
                self.put_volume(p, v, uid, "deleting").await;
                let name = Self::volume(v);
                let of = path(p);
                let destroyed = self.seam.destroy_volume_key(&of, &name, uid);
                destroyed.await.unwrap();
                self.drop_volume(p, v).await;
            }
            Op::Pass => {
                torngat_controller::destroy_volume_keys_once(&self.store)
                    .await
                    .unwrap();
            }
            Op::Forge { p, uid, deleting } => self.set_state(p, uid, deleting).await,
            Op::DropState(p) => {
                let at = tenancy_state_key(&path(p)).unwrap();
                let drop = self.customers.delete(at, Precondition::None);
                drop.await.unwrap();
            }
            Op::Hide(p) => {
                for v in 0..VOLUMES {
                    self.drop_volume(p, v).await;
                }
            }
            Op::Suspension(p) => {
                let put = self.store.put(suspension(p), vec![], Precondition::None);
                put.await.unwrap();
            }
            Op::Resume(p) => {
                let resume = self.store.delete(suspension(p), Precondition::None);
                resume.await.unwrap();
            }
        }
        Done::Nothing
    }
}

/// How often each thing happened, so that the test does not pass because nothing did.
#[derive(Debug, Default)]
struct Tally {
    given: usize,
    ended: usize,
    /// Ends that left a live key record, another path's, as it was.
    ended_beside: usize,
    end_refused: usize,
    /// Of those, as the project is suspended.
    end_suspended: usize,
    end_conflicts: usize,
    /// Volumes refused as their project's key is destroyed.
    denied: usize,
}

struct Model {
    seed: u64,
    w: World,
    rng: Rng,
    /// Every project uid ever made.
    uids: Vec<Uuid>,
    volumes: [[Uuid; VOLUMES]; PATHS],
    /// Every project key record ever seen, by uid: the key's id once there was one, and the last
    /// value.
    projects: HashMap<Uuid, (Option<Uuid>, Versioned)>,
    /// Every volume tombstone ever seen.
    tombstones: HashMap<Key, Versioned>,
    given: HashMap<Uuid, [u8; 32]>,
    tally: Tally,
}

impl Model {
    fn op(&mut self) -> Op {
        let (p, v) = (self.rng.below(PATHS), self.rng.below(VOLUMES));
        match self.rng.below(22) {
            0 | 1 => {
                let uid = Uuid::now_v7();
                self.uids.push(uid);
                Op::Create(p, uid)
            }
            2 | 3 => Op::Mark(p),
            4 => Op::PutBack(p),
            5..=8 => Op::End {
                p,
                stale: self.rng.one_in(8),
            },
            9..=12 => Op::Key(p, v, self.volumes[p][v]),
            13 => Op::Delete(p, v, self.volumes[p][v]),
            14 => Op::Pass,
            15 | 16 => {
                // Of the last few, which are the ones in use.
                let last = self.uids.len().min(4);
                let uid = self.uids[self.uids.len() - 1 - self.rng.below(last)];
                Op::Forge {
                    p,
                    uid,
                    deleting: !self.rng.one_in(3),
                }
            }
            17 => Op::DropState(p),
            18 if self.rng.one_in(2) => Op::Suspension(p),
            18 | 19 => Op::Resume(p),
            _ => Op::Hide(p),
        }
    }

    fn at(&mut self, op: &Op) -> At {
        use At::*;
        let places = match op {
            Op::End { .. } => [BeforeState, AfterState, AfterKey, BeforeWrite, BeforeWrite],
            _ => [BeforeState, AfterState, AfterState, AfterKey, KeyMade],
        };
        places[self.rng.below(places.len())]
    }

    /// What runs while `held` is: up to three operations of any kind, or, as often, those that would
    /// break the rules if `held` wrote on what it read before them.
    /// `uid` is its project's.
    fn beside(&mut self, held: &Op, uid: Uuid) -> Vec<Op> {
        let v = self.rng.below(VOLUMES);
        match *held {
            Op::End { p, .. } if self.rng.one_in(3) => {
                vec![Op::PutBack(p), Op::Key(p, v, self.volumes[p][v])]
            }
            Op::End { p, .. } if self.rng.one_in(2) => {
                let (p, deleting) = ((p + 1) % PATHS, false);
                let forge = Op::Forge { p, uid, deleting };
                vec![forge, Op::Key(p, v, self.volumes[p][v])]
            }
            Op::End { p, .. } if self.rng.one_in(3) => vec![Op::Suspension(p)],
            Op::Key(p, ..) if self.rng.one_in(2) => vec![Op::Mark(p), Op::End { p, stale: false }],
            _ => (0..self.rng.below(4)).map(|_| self.op()).collect(),
        }
    }

    /// Runs `op` with nothing beside it but what is held.
    async fn whole(&mut self, op: Op) {
        println!("{}: {op:?}", self.seed);
        let done = self.w.clone().run(&op, async || {}).await;
        self.after(&op, done).await;
    }

    /// The end of a project that has a key, and no volume key that is alive.
    async fn emptied(&mut self) -> Op {
        let p = self.rng.below(PATHS);
        let [a, b] = self.volumes[p];
        let (made, gone) = (Op::Key(p, 0, a), [Op::Delete(p, 0, a), Op::Delete(p, 1, b)]);
        for op in [Op::PutBack(p), made].into_iter().chain(gone) {
            self.whole(op).await;
        }
        self.whole(Op::Mark(p)).await;
        Op::End { p, stale: false }
    }

    /// Runs one operation, and most ends and keys held somewhere while others run.
    async fn step(&mut self) {
        let op = match self.rng.one_in(8) {
            true => self.emptied().await,
            false => self.op(),
        };
        let project = match op {
            Op::End { p, .. } | Op::Key(p, ..) if !self.rng.one_in(4) => self.w.state(p).await,
            _ => None,
        };
        let (Some((state, _)), Op::End { p, .. } | Op::Key(p, ..)) = (project, &op) else {
            return self.whole(op).await;
        };
        let at = self.at(&op);
        println!("{}: {op:?} held {at:?}, meanwhile:", self.seed);
        let w = self.w.clone();
        let state_at = tenancy_state_key(&path(*p)).unwrap();
        let key_at = keys::project_key(state.uid).unwrap();
        let mut hold = None;
        let (reached, release) = match at {
            At::BeforeWrite => {
                let (reach, reached) = oneshot::channel();
                let (release, released) = oneshot::channel::<()>();
                hold = Some((reach, released));
                (reached, release)
            }
            At::BeforeState => w.store.pause_next_get(state_at),
            At::AfterState => w.store.pause_after_next_get(state_at),
            At::AfterKey => w.store.pause_after_next_get(key_at),
            At::KeyMade => w.store.pause_after_next_put(key_at),
        };
        let between = async || {
            if let Some((reach, released)) = hold.take() {
                let _ = reach.send(());
                let _ = released.await;
            }
        };
        let finished = Notify::new();
        let held = async {
            let done = w.run(&op, between).await;
            finished.notify_one();
            done
        };
        let others = async {
            // Whole before it came there: nothing is held, and nothing runs beside it.
            let held = tokio::select! {
                r = reached => r.is_ok(),
                () = finished.notified() => false,
            };
            let beside = if held {
                self.beside(&op, state.uid)
            } else {
                vec![]
            };
            for op in beside {
                self.whole(op).await;
            }
            // A pause not reached lets the next one through, as nobody holds this end any more.
            drop(release);
        };
        let (done, ()) = tokio::join!(held, others);
        self.after(&op, done).await;
    }

    /// The hostile writer is gone: whatever it left, each project made active again (or made, where
    /// its name is free) and then deleted in order ends at the first try.
    async fn end_all(&mut self) {
        for p in 0..PATHS {
            let uid = Uuid::now_v7();
            self.uids.push(uid);
            let mut ops = vec![Op::Resume(p), Op::Create(p, uid), Op::PutBack(p)];
            ops.extend((0..VOLUMES).map(|v| Op::Delete(p, v, self.volumes[p][v])));
            ops.extend([Op::Pass, Op::Mark(p)]);
            for op in ops {
                self.whole(op).await;
            }
            let ended = self.tally.ended;
            self.whole(Op::End { p, stale: false }).await;
            assert_eq!(
                self.tally.ended,
                ended + 1,
                "{}: {p} did not end",
                self.seed
            );
        }
    }

    async fn after(&mut self, op: &Op, done: Done) {
        let live = self.check().await;
        match done {
            Done::Nothing => {}
            Done::Key(uid, Ok(key)) => {
                self.tally.given += 1;
                // Not `assert_eq`: it would print the keys.
                assert!(*self.given.entry(uid).or_insert(key) == key, "another key");
            }
            Done::Key(uid, Err(e)) => {
                use OpError::{Conflict, Denied, Lost, Refused};
                assert!(
                    matches!(e, Conflict(_) | Denied(_) | Lost(_) | Refused(_)),
                    "{e:?}"
                );
                let why = e.to_string();
                self.tally.denied += usize::from(why == "the project's key is destroyed");
                if why == "the volume's key is destroyed" {
                    self.renew(uid);
                }
            }
            Done::End(p, uid, Ok(())) => {
                self.tally.ended += 1;
                // What ran beside it was whole before its write.
                let suspended = self.w.store.get(&suspension(p)).await.unwrap();
                assert_eq!(suspended, None, "{p} ended and is suspended");
                let of_path = live.values().filter(|r| r.scope == path(p)).count();
                assert_eq!(of_path, 0, "{p} ended with live volume keys");
                let (_, record) = &self.projects[&uid];
                match ProjectKeyRecord::decode(uid, &record.value).unwrap() {
                    ProjectKeyRecord::Destroyed { .. } => {}
                    ProjectKeyRecord::Live(k) => {
                        assert_ne!(k.scope, path(p), "{p} ended and its key is live");
                        self.tally.ended_beside += 1;
                    }
                }
            }
            Done::End(_, _, Err(OpError::Refused(why))) => {
                self.tally.end_refused += 1;
                self.tally.end_suspended += usize::from(why.contains("is suspended"));
            }
            Done::End(_, _, Err(OpError::Conflict(_) | OpError::NotFound(_))) => {
                self.tally.end_conflicts += 1;
            }
            Done::End(_, _, Err(e)) => panic!("{e:?}"),
        }
        if let Op::Delete(_, _, uid) = op {
            self.renew(*uid);
        }
    }

    /// The volume of `uid` is gone: the next one of its name is another.
    fn renew(&mut self, uid: Uuid) {
        for v in self.volumes.iter_mut().flatten() {
            if *v == uid {
                *v = Uuid::now_v7();
            }
        }
    }

    /// The rules, on every record under `keys/`. A volume key that is live names a project key that
    /// is live, never a destroyed one. A tombstone, a project's or a volume's, stays as it was
    /// written, and a live project key record too, its scope with it, until it is a tombstone of the
    /// same key: so no uid has two keys. Answers the live volume keys.
    async fn check(&mut self) -> BTreeMap<Uuid, VolumeKeyRecord> {
        let all = keys::all_keys().unwrap();
        let rows = self.w.store.list(&all, None, 1000).await.unwrap();
        assert!(rows.len() < 1000, "one page");
        let mut volumes = BTreeMap::new();
        let (mut projects, mut tombstones) = (HashMap::new(), HashMap::new());
        for (at, v) in rows {
            let uid: Uuid = at.as_str().rsplit('/').next().unwrap().parse().unwrap();
            if at.as_str().starts_with("keys/projects/") {
                projects.insert(uid, v);
                continue;
            }
            let rec: VolumeKeyRecord = serde_json::from_slice(&v.value).unwrap();
            if rec.wrapped.is_some() {
                volumes.insert(uid, rec);
            } else {
                tombstones.insert(at, v);
            }
        }
        for (at, was) in &self.tombstones {
            assert_eq!(tombstones.get(at), Some(was), "a volume's tombstone");
        }
        self.tombstones = tombstones;
        for uid in self.projects.keys() {
            assert!(projects.contains_key(uid), "{uid}: a record is gone");
        }
        let mut live_ids = Vec::new();
        for (uid, now) in projects {
            let was = self.projects.get(&uid).cloned();
            let was_live = was.as_ref().is_some_and(|(_, was)| {
                let was = ProjectKeyRecord::decode(uid, &was.value).unwrap();
                matches!(was, ProjectKeyRecord::Live(_))
            });
            let id = match ProjectKeyRecord::decode(uid, &now.value).unwrap() {
                ProjectKeyRecord::Live(k) => {
                    live_ids.push(k.id);
                    if let Some((_, was)) = was {
                        assert_eq!(now, was, "{uid}: a record changed, and is live");
                    }
                    Some(k.id)
                }
                ProjectKeyRecord::Destroyed { id, .. } => {
                    match was {
                        Some((had, _)) if was_live => assert_eq!(id, had, "{uid}: another key"),
                        Some((_, was)) => assert_eq!(now, was, "{uid}: a tombstone changed"),
                        None => assert_eq!(id, None, "{uid}: a key nobody saw"),
                    }
                    id
                }
            };
            self.projects.insert(uid, (id, now));
        }
        for (uid, rec) in &volumes {
            assert!(
                live_ids.contains(&rec.project_key),
                "the key of volume {uid} is under a destroyed project key: {rec:?}"
            );
        }
        volumes
    }
}

/// Runs the seed `seed` on a store of its own.
async fn run(seed: u64) -> Tally {
    let dir = TempDir::new().unwrap();
    let mut model = Model {
        seed,
        w: World::new(&dir).await,
        rng: Rng(seed),
        uids: vec![Uuid::now_v7()],
        volumes: [[(); VOLUMES]; PATHS].map(|v| v.map(|()| Uuid::now_v7())),
        projects: HashMap::new(),
        tombstones: HashMap::new(),
        given: HashMap::new(),
        tally: Tally::default(),
    };
    for _ in 0..STEPS {
        model.step().await;
    }
    model.end_all().await;
    model.w.store.shutdown().await.unwrap();
    model.tally
}

/// Whatever the order, and whatever a taken-over program writes: no volume key that is
/// alive is under a destroyed project key, no project ends while one of its path is alive or while
/// it is suspended, and a destroyed key stays so. And whatever it left, every project can then be
/// ended.
#[test]
fn no_order_leaves_a_live_volume_key_under_a_destroyed_project_key() {
    // Most of a seed's time is its store's syncs: the seeds share the time.
    let tallies: Vec<Tally> = std::thread::scope(|threads| {
        let seeds = (0..SEEDS).map(|seed| {
            threads.spawn(move || {
                let rt = tokio::runtime::Builder::new_multi_thread()
                    .worker_threads(1)
                    .enable_all()
                    .build();
                rt.unwrap().block_on(run(seed))
            })
        });
        let seeds: Vec<_> = seeds.collect();
        seeds.into_iter().map(|t| t.join().unwrap()).collect()
    });
    println!("{tallies:?}");
    let least = |what: &str, least: usize, of: fn(&Tally) -> usize| {
        let count: usize = tallies.iter().map(of).sum();
        assert!(count >= least, "{what}: {count}");
    };
    least("keys given", 50, |t| t.given);
    least("ends", 20, |t| t.ended);
    least("ends beside another path's key", 3, |t| t.ended_beside);
    least("ends refused", 50, |t| t.end_refused);
    least("ends refused for a suspension", 10, |t| t.end_suspended);
    least("ends too late", 50, |t| t.end_conflicts);
    least("keys denied", 4, |t| t.denied);
}

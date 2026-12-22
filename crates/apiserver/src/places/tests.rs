//! No test here depends on how fast the machine is: requests are held by a hook of the store or by
//! places the test took, and what must come is waited for with a long deadline.

#![allow(clippy::unwrap_used, clippy::panic)]

use super::*;

/// Four shared places, and one in each reserve.
const SMALL: Bounds = Bounds {
    total: 6,
    loopback_reserve: 1,
    platform_reserve: 1,
    per_principal: 2,
};
/// [`free`] of [`SMALL`] with nothing taken.
const ALL_FREE: (u32, u32, u32, usize) = (1, 4, 1, 0);

/// The holder of the administrator key number `i`.
fn key(i: u8) -> Principal {
    Principal::AdminKey {
        name: Name::new(format!("k{i}")).unwrap(),
        fingerprint: AdminFingerprint([i; 32]),
    }
}

/// Free places of each part (loopback, shared, platform), and how many principals have a count.
fn free(p: &Places) -> (u32, u32, u32, usize) {
    let st = p.lock();
    (st.loopback, st.shared, st.platform, st.by_key.len())
}

/// What this minute's counts say: the peak, and the refusals by reason.
fn minute(p: &Places) -> (u32, u64, u64) {
    let m = &p.lock().minute;
    (m.peak, m.busy, m.over_own)
}

/// The bounds; and the API's requests alone, which make their calls one after another, cannot fill
/// the calls in flight of the handle on the store.
#[test]
fn the_bounds_are_pinned() {
    assert_eq!(
        Bounds::default(),
        Bounds {
            total: 320,
            loopback_reserve: 32,
            platform_reserve: 32,
            per_principal: 128,
        }
    );
    assert!((MAX_REQUESTS as usize) < torngat_seam::bounds::CALLS_IN_FLIGHT);
    assert_eq!(LOG_EVERY, Duration::from_secs(60));
    assert_eq!(free(&Places::default()), (32, 256, 32, 0));
}

/// A request refused, by either bound, takes nothing: no place, no count.
#[test]
fn a_place_is_taken_all_or_nothing() {
    let p = Places::with(SMALL);
    let mut held = vec![
        p.take(Listener::Network, &key(1)).unwrap(),
        p.take(Listener::Network, &key(1)).unwrap(),
    ];
    let before = free(&p);
    let r = p.take(Listener::Network, &key(1));
    assert!(matches!(r, Err(ApiError::PrincipalInFlight)), "{r:?}");
    assert_eq!(free(&p), before);
    // Another key is served, up to the total.
    for i in [2, 2, 3] {
        held.push(p.take(Listener::Network, &key(i)).unwrap());
    }
    let before = free(&p);
    assert_eq!(before, (1, 0, 0, 3));
    for i in [3, 4] {
        let r = p.take(Listener::Network, &key(i));
        assert!(matches!(r, Err(ApiError::ApiBusy)), "{r:?}");
        assert_eq!(free(&p), before);
    }
    // One at its own bound hears of that, not of the controller's load.
    let r = p.take(Listener::Network, &key(1));
    assert!(matches!(r, Err(ApiError::PrincipalInFlight)), "{r:?}");
}

/// Whatever the network takes, the places kept for the loopback listener are there; that listener
/// takes them first and has no bound per key.
#[test]
fn the_loopback_reserve_is_not_taken_from_the_network() {
    let p = Places::default();
    let mut network = Vec::new();
    for i in 1..=u8::MAX {
        while let Ok(h) = p.take(Listener::Network, &key(i)) {
            network.push(h);
        }
    }
    assert_eq!(network.len(), 288);
    assert_eq!(free(&p).0, LOOPBACK_RESERVE);
    let own: Vec<_> = (0..LOOPBACK_RESERVE)
        .map(|_| p.take(Listener::Loopback, &key(1)).unwrap())
        .collect();
    let r = p.take(Listener::Loopback, &key(1));
    assert!(matches!(r, Err(ApiError::ApiBusy)), "{r:?}");
    // Given back to the part they came from: the network gains none of them.
    drop(own);
    assert_eq!(free(&p).0, LOOPBACK_RESERVE);
    let r = p.take(Listener::Network, &key(200));
    assert!(matches!(r, Err(ApiError::ApiBusy)), "{r:?}");
    drop(network);
    let all: Vec<_> = (0..MAX_REQUESTS)
        .map(|_| p.take(Listener::Loopback, &key(1)).unwrap())
        .collect();
    assert_eq!(p.in_flight(), MAX_REQUESTS);
    drop(all);
    assert_eq!(free(&p), (32, 256, 32, 0));
}

/// A caller that runs the platform leaves its reserve for last; any other caller never takes from
/// it, nor, from the network, from the loopback listener's.
#[test]
fn a_platform_caller_takes_the_shared_part_first() {
    let p = Places::with(Bounds {
        per_principal: 6,
        ..SMALL
    });
    let first = p.take(Listener::Network, &key(1)).unwrap();
    assert_eq!(first.part, Part::Shared);
    let others: Vec<_> =
        std::iter::from_fn(|| p.take_as(Listener::Network, &key(2), false).ok()).collect();
    assert_eq!(others.len(), 3);
    assert!(others.iter().all(|h| h.part == Part::Shared));
    assert_eq!(free(&p), (1, 0, 1, 2));
    let last = p.take(Listener::Network, &key(1)).unwrap();
    assert_eq!(last.part, Part::Platform);
    let own = p.take_as(Listener::Loopback, &key(2), false).unwrap();
    assert_eq!(own.part, Part::Loopback);
    assert_eq!(free(&p), (0, 0, 0, 2));
}

/// Every administrator key runs the platform.
#[test]
fn an_administrator_key_runs_the_platform() {
    assert!(runs_the_platform(&key(1)));
}

/// A principal's count goes with its last request: the counts hold no one who holds no place.
#[test]
fn a_count_at_zero_is_dropped() {
    let p = Places::with(SMALL);
    let (a, b) = (
        p.take(Listener::Network, &key(1)).unwrap(),
        p.take(Listener::Network, &key(1)).unwrap(),
    );
    assert_eq!(free(&p).3, 1);
    drop(a);
    assert_eq!(free(&p).3, 1);
    drop(b);
    assert_eq!(free(&p), ALL_FREE);
    // A request on the loopback listener is in no count of its key.
    let _held = p.take(Listener::Loopback, &key(1)).unwrap();
    assert_eq!(free(&p).3, 0);
}

/// A seeded walk of 20,000 steps: at each, what is taken is what the walk holds, no bound is
/// passed, and a request is refused only when its bound is reached; given back in any order, all
/// is free again.
#[test]
fn every_order_of_take_and_give_back_ends_at_zero() {
    let p = Places::with(SMALL);
    let mut held: Vec<Held> = Vec::new();
    let mut x: u64 = 0x9e37_79b9_7f4a_7c15;
    let mut random = |n: usize| {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        usize::try_from(x % n as u64).unwrap()
    };
    let (mut taken, mut refused) = (0, 0);
    for step in 0..20_000 {
        if random(5) < 2 && !held.is_empty() {
            drop(held.swap_remove(random(held.len())));
        } else {
            let who = key(u8::try_from(random(4)).unwrap());
            let platform = random(2) == 0;
            let from = [Listener::Network, Listener::Loopback][random(2)];
            let mine = |h: &&Held| h.counted == Some(who.fingerprint());
            let own = held.iter().filter(mine).count();
            let of = |part| held.iter().filter(|h| h.part == part).count();
            let room = of(Part::Shared) < 4
                || (platform && of(Part::Platform) < 1)
                || (from == Listener::Loopback && of(Part::Loopback) < 1);
            match p.take_as(from, &who, platform) {
                Ok(h) => {
                    assert!(room, "step {step}");
                    assert!(from == Listener::Loopback || own < 2, "step {step}");
                    held.push(h);
                    taken += 1;
                }
                Err(ApiError::PrincipalInFlight) => {
                    assert!(from == Listener::Network && own == 2, "step {step}");
                    refused += 1;
                }
                Err(ApiError::ApiBusy) => {
                    assert!(!room, "step {step}");
                    refused += 1;
                }
                Err(e) => panic!("step {step}: {e:?}"),
            }
        }
        assert_eq!(p.in_flight() as usize, held.len(), "step {step}");
    }
    assert!(taken > 1000 && refused > 1000, "{taken} {refused}");
    held.clear();
    assert_eq!(free(&p), ALL_FREE);
}

/// The minute's line: none while nothing was refused and no peak passed half its bound; else the
/// peaks, the refusals by reason and the three keys refused most, once. Peaks start again from
/// what is in flight.
#[test]
fn the_minute_s_summary_says_what_was_held_back_and_only_then() {
    let p = Places::with(SMALL);
    assert_eq!(p.take_summary(), None);
    drop(p.take(Listener::Network, &key(1)).unwrap());
    assert_eq!(p.take_summary(), None, "a peak of 1 of 2, and 1 of 6");
    let held: Vec<_> = [1, 1, 2, 2, 3]
        .into_iter()
        .map(|i| p.take(Listener::Network, &key(i)).unwrap())
        .collect();
    for (i, times) in [(1, 3), (2, 1), (3, 2), (4, 4)] {
        for _ in 0..times {
            assert!(p.take(Listener::Network, &key(i)).is_err());
        }
    }
    let said = |i, n| (key(i).name().clone(), key(i).fingerprint(), n);
    assert_eq!(
        p.take_summary().unwrap(),
        Summary {
            peak: 5,
            peak_of_one: 2,
            busy: 6,
            over_own: 4,
            most_refused: vec![said(4, 4), said(1, 3), said(3, 2)],
        }
    );
    // Still in flight: still past half.
    let s = p.take_summary().unwrap();
    assert_eq!((s.peak, s.busy, s.over_own), (5, 0, 0));
    assert_eq!(s.most_refused, []);
    drop(held);
    assert!(p.take_summary().is_some(), "in flight within this one");
    assert_eq!(p.take_summary(), None);
}

/// The refusals kept by name are bounded, whoever is refused; the counts have all.
#[test]
fn the_refusals_named_are_bounded() {
    let p = Places::with(SMALL);
    let _held: Vec<_> = (0..SMALL.total)
        .map(|_| p.take(Listener::Loopback, &key(0)).unwrap())
        .collect();
    for i in 1..=100 {
        assert!(p.take(Listener::Network, &key(i)).is_err());
    }
    assert_eq!(p.lock().minute.refused.len(), SMALL.total as usize);
    assert_eq!(minute(&p), (SMALL.total, 100, 0));
}

#[cfg(feature = "test-util")]
mod gate {
    use std::collections::BTreeMap;

    use axum::Router;
    use axum::body::Body;
    use axum::http::{HeaderMap, Request, StatusCode, header};
    use axum::response::Response;
    use serde_json::{Value, json};
    use tokio::sync::Notify;
    use torngat_iam::{Decision, EvaluationError, Evaluator, Permission, Scope};
    use torngat_store::{Key, Store};
    use tower::ServiceExt as _;

    use super::*;
    use crate::admin_keys::{AdminKey, AdminKeys};
    use crate::testing::{self, hold_network_places, hold_places};
    use crate::{AppState, Backup};

    const NODES: &str = "/v1/platform/nodes";
    const BACKUP: &str = "/v1/platform/backup";
    const INSTANCES: &str = "/v1/orgs/acme/projects/web/instances";
    /// An administrator key the store does not hold.
    const STRANGER: AdminFingerprint = AdminFingerprint([250; 32]);

    struct Env {
        state: AppState,
        store: Store,
        _dir: tempfile::TempDir,
    }

    impl Env {
        async fn new(bounds: Bounds) -> Self {
            let dir = tempfile::tempdir().unwrap();
            let store = testing::open_store(dir.path()).await;
            testing::write_project(&store, "acme", "web").await;
            let mut state = testing::state(&store, dir.path());
            state.places = Places::with(bounds);
            Self {
                state,
                store,
                _dir: dir,
            }
        }

        fn app(&self) -> Router {
            crate::router(self.state.clone())
        }

        fn places(&self) -> &Places {
            &self.state.places
        }
    }

    /// The key of the administrator the store holds.
    fn admin() -> Option<AdminFingerprint> {
        Some(testing::admin_key().1)
    }

    fn request(
        method: &str,
        uri: &str,
        key: Option<AdminFingerprint>,
        from: Listener,
    ) -> Request<Body> {
        let body = match method {
            "POST" => json!({"spec": {"vcpus": 1, "memory_mib": 2048}}).to_string(),
            _ => String::new(),
        };
        let r = Request::builder().method(method).uri(uri);
        r.header(header::CONTENT_TYPE, "application/json")
            .extension(testing::proved(key))
            .extension(from)
            .body(Body::from(body))
            .unwrap()
    }

    /// A `GET` of the administrator's from the network.
    fn get(uri: &str) -> Request<Body> {
        request("GET", uri, admin(), Listener::Network)
    }

    /// The administrator's create of the instance `name`, from the network.
    fn create(name: &str) -> Request<Body> {
        let uri = format!("{INSTANCES}?instance_id={name}");
        request("POST", &uri, admin(), Listener::Network)
    }

    fn instance(name: &str) -> Key {
        let segs = ["orgs", "acme", "projects", "web", "instances", name];
        Key::new("compute", segs).unwrap()
    }

    async fn send(app: &Router, r: Request<Body>) -> (StatusCode, HeaderMap, Value) {
        let r: Response = app.clone().oneshot(r).await.unwrap();
        let (head, body) = r.into_parts();
        let body = axum::body::to_bytes(body, 1 << 20).await.unwrap();
        let body = serde_json::from_slice(&body).unwrap_or_default();
        (head.status, head.headers, body)
    }

    async fn status(app: &Router, r: Request<Body>) -> StatusCode {
        send(app, r).await.0
    }

    /// Sends `r`: held back for `reason`, with `Retry-After: 1`, its connection kept.
    async fn is_held_back(app: &Router, r: Request<Body>, reason: &str) {
        let (status, headers, v) = send(app, r).await;
        assert_eq!(status, StatusCode::TOO_MANY_REQUESTS, "{reason}: {v}");
        assert_eq!(headers[header::RETRY_AFTER], "1");
        assert!(headers.get(header::CONNECTION).is_none());
        assert_eq!(v["error"]["status"], "RESOURCE_EXHAUSTED", "{v}");
        let why = &v["error"]["details"][0];
        assert_eq!(why["reason"], reason, "{v}");
        assert_eq!(why["domain"], "api.torngat", "{v}");
        assert_eq!(why["metadata"]["place"], "request", "{v}");
    }

    /// Sends `r` in a task and drops it, as when its client goes away, once `reached` says that it
    /// is held.
    async fn leaves(app: &Router, r: Request<Body>, reached: impl Future) {
        let client = tokio::spawn(app.clone().oneshot(r));
        reached.await;
        client.abort();
        assert!(client.await.unwrap_err().is_cancelled());
    }

    /// Waits until no place is taken.
    async fn until_all_free(p: &Places) {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
        while p.in_flight() != 0 {
            assert!(tokio::time::Instant::now() < deadline, "{:?}", free(p));
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// Case 1: a key at its bound is refused from the network, with the reason; on the loopback
    /// listener it is served, as is another key from the network.
    #[tokio::test]
    async fn one_key_cannot_take_every_place() {
        let e = Env::new(SMALL).await;
        let second = AdminFingerprint([7; 32]);
        let keys = [("test", testing::admin_key().1), ("second", second)].map(|(n, f)| AdminKey {
            name: Name::new(n).unwrap(),
            fingerprint: f,
        });
        testing::write_keys(&e.store, &AdminKeys::new(keys.to_vec()).unwrap()).await;
        let app = e.app();
        let held = hold_places(e.places(), Listener::Network, testing::admin_key().1);
        assert_eq!(held.len(), 2);
        is_held_back(&app, get(NODES), "PRINCIPAL_IN_FLIGHT").await;
        let other = request("GET", NODES, Some(second), Listener::Network);
        assert_eq!(status(&app, other).await, 200);
        let local = request("GET", NODES, admin(), Listener::Loopback);
        assert_eq!(status(&app, local).await, 200);
        drop(held);
        assert_eq!(status(&app, get(NODES)).await, 200);
        assert_eq!(free(e.places()), ALL_FREE);
        e.store.shutdown().await.unwrap();
    }

    /// Case 2: with every place the network can take taken, a request from it is refused, and the
    /// operator's on the loopback listener is served.
    #[tokio::test]
    async fn the_operator_is_served_on_loopback_while_the_network_is_full() {
        let e = Env::new(Bounds::default()).await;
        let app = e.app();
        let _held = hold_network_places(e.places());
        assert_eq!(e.places().in_flight(), MAX_REQUESTS - LOOPBACK_RESERVE);
        is_held_back(&app, get(NODES), "API_BUSY").await;
        let local = || request("GET", NODES, admin(), Listener::Loopback);
        assert_eq!(status(&app, local()).await, 200);
        // One that names no listener has nothing of the loopback one's.
        let mut r = local();
        r.extensions_mut().remove::<Listener>();
        is_held_back(&app, r, "API_BUSY").await;
        e.store.shutdown().await.unwrap();
    }

    /// Case 3: the version, the health check, is answered with every place taken, on both
    /// listeners.
    #[tokio::test]
    async fn the_version_is_answered_with_every_place_taken() {
        let e = Env::new(Bounds::default()).await;
        let app = e.app();
        let _network = hold_network_places(e.places());
        let _local = hold_places(e.places(), Listener::Loopback, testing::admin_key().1);
        assert_eq!(e.places().in_flight(), MAX_REQUESTS);
        for from in [Listener::Network, Listener::Loopback] {
            let version = request("GET", "/v1/version", admin(), from);
            assert_eq!(status(&app, version).await, 200);
            is_held_back(&app, request("GET", NODES, admin(), from), "API_BUSY").await;
        }
        e.store.shutdown().await.unwrap();
    }

    /// Case 18: a write held back did nothing: nothing was written, and the same one is made once
    /// a place is free.
    #[tokio::test]
    async fn a_held_back_request_does_nothing() {
        let e = Env::new(SMALL).await;
        let app = e.app();
        let held = hold_network_places(e.places());
        let (_, writes) = e.store.op_counts();
        is_held_back(&app, create("vm-1"), "API_BUSY").await;
        assert_eq!(e.store.op_counts().1, writes, "nothing written");
        drop(held);
        assert_eq!(status(&app, create("vm-1")).await, 200);
        assert!(e.store.get(&instance("vm-1")).await.unwrap().is_some());
        e.store.shutdown().await.unwrap();
    }

    /// Case 7: a caller with no key, or one the store does not hold, takes no place, from either
    /// listener; it is told the same, to the byte, whether places are free or all taken, and the
    /// counts do not move.
    #[tokio::test]
    async fn a_refused_key_takes_no_place() {
        let e = Env::new(SMALL).await;
        let app = e.app();
        let mut told = Vec::new();
        let mut held = Vec::new();
        for full in [false, true] {
            if full {
                held = hold_network_places(e.places());
                let local = hold_places(e.places(), Listener::Loopback, testing::admin_key().1);
                held.extend(local);
                assert_eq!(held.len(), SMALL.total as usize);
            }
            let before = minute(e.places());
            for from in [Listener::Network, Listener::Loopback] {
                for key in [Some(STRANGER), None] {
                    for uri in [NODES, "/v1/nothing"] {
                        let answer = send(&app, request("GET", uri, key, from)).await;
                        assert_eq!(answer.0, StatusCode::UNAUTHORIZED);
                        told.push(answer);
                    }
                }
            }
            assert_eq!(minute(e.places()), before, "full: {full}");
        }
        assert!(told.iter().all(|t| *t == told[0]), "{told:?}");
        drop(held);
        e.store.shutdown().await.unwrap();
    }

    /// Case 8: a controller that does not lead sends a request to the leader, or says that there
    /// is none, whether its places are free or all taken: it takes none for it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_redirected_request_takes_no_place() {
        use torngat_members::leader::Leader;
        let dir = tempfile::tempdir().unwrap();
        let three = testing::Three::form(dir.path(), Listener::Network).await;
        let leader = three.leader_id().await;
        let me = three.store(three.others(leader)[0]).clone();
        let ids = three.ids().into_iter();
        let stores: BTreeMap<_, _> = ids.map(|id| (id, three.store(id).clone())).collect();
        let at = std::net::SocketAddr::new(testing::ip(leader), 7444);
        let record = Arc::new(move |_| Some((Name::new("m").unwrap(), at)));
        let named = Leader::new(me.clone(), record);
        for (leader, want) in [(named, 307), (Leader::unnamed(me.clone()), 503)] {
            let mut st = testing::state(&me, dir.path());
            st.leader = leader;
            let reads = testing::reads_in_process(three.net.clone(), me.clone(), stores.clone());
            assert!(st.current.read_from(reads));
            let places = st.places.clone();
            let app = crate::router(st);
            assert_eq!(status(&app, create("vm-1")).await, want);
            assert_eq!(minute(&places), (0, 0, 0));
            let _held = hold_network_places(&places);
            let before = minute(&places);
            assert_eq!(status(&app, create("vm-1")).await, want);
            assert_eq!(minute(&places), before);
        }
        three.shutdown().await;
    }

    /// Case 4: a create whose client went away keeps its place, and its key's count, until its own
    /// task ends.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn work_in_its_own_task_keeps_its_place_after_its_client_left() {
        let e = Env::new(SMALL).await;
        let (reached, release) = e.store.pause_after_next_put(instance("vm-1"));
        leaves(&e.app(), create("vm-1"), reached).await;
        assert_eq!(free(e.places()), (1, 3, 1, 1), "given back under its work");
        release.send(()).unwrap();
        until_all_free(e.places()).await;
        assert_eq!(free(e.places()), ALL_FREE);
        e.store.shutdown().await.unwrap();
    }

    /// Case 5: a client that sends a create and closes, again and again, has no more tasks than
    /// its key's bound; the next is refused and does nothing.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_client_that_leaves_each_time_is_held_at_its_bound() {
        let e = Env::new(SMALL).await;
        let app = e.app();
        let mut releases = Vec::new();
        for name in ["vm-1", "vm-2"] {
            let (reached, release) = e.store.pause_after_next_put(instance(name));
            leaves(&app, create(name), reached).await;
            releases.push(release);
        }
        for _ in 0..3 {
            is_held_back(&app, create("vm-3"), "PRINCIPAL_IN_FLIGHT").await;
        }
        assert!(e.store.get(&instance("vm-3")).await.unwrap().is_none());
        for r in releases {
            r.send(()).unwrap();
        }
        until_all_free(e.places()).await;
        assert_eq!(status(&app, create("vm-3")).await, 200);
        e.store.shutdown().await.unwrap();
    }

    /// A backup is made in a task of its own too: it keeps its place when its client goes away.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_backup_keeps_its_place_after_its_client_left() {
        let mut e = Env::new(SMALL).await;
        let (begun, go) = (Arc::new(Notify::new()), Arc::new(Notify::new()));
        let hooks = (begun.clone(), go.clone());
        e.state.backup = Backup::new(move || {
            let (begun, go) = hooks.clone();
            async move {
                begun.notify_one();
                go.notified().await;
                Ok(None)
            }
        });
        leaves(&e.app(), get(BACKUP), begun.notified()).await;
        assert_eq!(e.places().in_flight(), 1);
        go.notify_one();
        until_all_free(e.places()).await;
        e.store.shutdown().await.unwrap();
    }

    /// A client that goes away while its request is served in its own future gives the place back
    /// with it.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_request_whose_client_left_gives_its_place_back() {
        let e = Env::new(SMALL).await;
        let (reached, _release) = e.store.pause_next_get(instance("vm-1"));
        let held = async {
            reached.await.unwrap();
            assert_eq!(e.places().in_flight(), 1);
        };
        leaves(&e.app(), get(&format!("{INSTANCES}/vm-1")), held).await;
        assert_eq!(free(e.places()), ALL_FREE);
        e.store.shutdown().await.unwrap();
    }

    /// An evaluator that panics, or denies.
    #[derive(Debug)]
    enum Faulty {
        Panics,
        Denies,
    }

    impl Evaluator for Faulty {
        fn decide(
            &self,
            _: &Principal,
            _: Permission,
            _: Scope<'_>,
        ) -> Result<Decision, EvaluationError> {
            match self {
                Self::Panics => panic!("made to panic by the test"),
                Self::Denies => Ok(Decision::Deny),
            }
        }
    }

    /// Case 6: a panic gives the place back, in the request's own future and in a task of its own;
    /// so does a refusal once the place is taken. Each more often than its key has places.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_panic_gives_the_place_back() {
        let mut e = Env::new(SMALL).await;
        e.state.backup = Backup::new(|| async { panic!("made to panic by the test") });
        let app = |f| crate::router_with(e.state.clone(), Arc::new(f));
        for _ in 0..=SMALL.per_principal {
            let r = tokio::spawn(app(Faulty::Panics).oneshot(get(NODES))).await;
            assert!(r.unwrap_err().is_panic());
            assert_eq!(free(e.places()), ALL_FREE);
            assert_eq!(status(&app(Faulty::Denies), get(NODES)).await, 403);
            assert_eq!(free(e.places()), ALL_FREE);
            assert_eq!(status(&e.app(), get(BACKUP)).await, 500);
            until_all_free(e.places()).await;
        }
        assert_eq!(minute(e.places()), (1, 0, 0), "each took one");
        e.store.shutdown().await.unwrap();
    }

    /// Every other end gives it back too: an answer, an error, an unknown path or method, a path
    /// or a query that does not read.
    #[tokio::test]
    async fn every_answer_gives_the_place_back() {
        let e = Env::new(SMALL).await;
        let app = e.app();
        for (method, uri, want) in [
            ("GET", NODES, 200),
            ("GET", "/v1/platform/nodes/none", 404),
            ("GET", "/v1/nothing", 404),
            ("PUT", NODES, 405),
            ("GET", "/v1/platform/nodes?consistency=no", 400),
            ("GET", "/v1/orgs/%ff/projects/web/instances", 400),
        ] {
            drop(e.places().take_summary());
            for _ in 0..=SMALL.per_principal {
                let r = request(method, uri, admin(), Listener::Network);
                assert_eq!(status(&app, r).await, want, "{method} {uri}");
                assert_eq!(free(e.places()), ALL_FREE, "{method} {uri}");
            }
            assert_eq!(minute(e.places()), (1, 0, 0), "{method} {uri}: took one");
        }
        e.store.shutdown().await.unwrap();
    }
}

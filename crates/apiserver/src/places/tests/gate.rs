//! Places as requests take them: through the router, at the gate.

use std::collections::BTreeMap;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use axum::response::Response;
use serde_json::{Value, json};
use tokio::sync::Notify;
use torngat_iam::{Evaluator, Facts, Outcome, Permission, Scope, Undecided, Who};
use torngat_seam::{NewUid, Seam};
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt as _;

use super::*;
use crate::admin_keys::{AdminKey, AdminKeys};
use crate::body_time::{BODY_IDLE, BODY_TIME};
use crate::creates::{tests::Env as Creates, with_new_uid};
use crate::routes::Side;
use crate::testing::{self, hold_network_places, hold_places, state_over_socket_of};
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
        crate::testing::both_sides(self.state.clone())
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

/// A create of each kind that waited too long for its principal's share of the line for uids (#571),
/// from either listener, is a `503` to send again after a second, and did nothing; its place was held
/// until then. Another principal's share is not its own.
#[tokio::test]
async fn a_create_that_waits_too_long_for_a_uid_does_nothing() {
    let e = Env::new(Bounds::default()).await;
    let app = e.app();
    let _another = uids::whole_share(e.places(), &testing::person(1, "ann"));
    let own = uids::whole_share(e.places(), &testing::principal());
    let mut asked_for = tokio::task::JoinSet::new();
    let volume = json!({"volume_type": "fast", "size_gib": 1});
    let by_id = format!("volumes?request_id={}&volume_id", Uuid::now_v7());
    let source = json!({"checksum": {"sha256": "0".repeat(64)}});
    let image = json!({"source": source, "volume_type": "fast"});
    let network = json!({"private": {"cidr": "10.0.0.0/24"}});
    let (_, writes) = e.store.op_counts();
    for (asked, spec) in [
        (
            "instances?instance_id",
            json!({"vcpus": 1, "memory_mib": 2048}),
        ),
        ("volumes?volume_id", volume.clone()),
        (&by_id, volume),
        ("images?image_id", image),
        ("networks?network_id", network),
    ] {
        for from in [Listener::Network, Listener::Loopback] {
            let uri = format!("/v1/orgs/acme/projects/web/{asked}=new");
            let body = json!({ "spec": spec }).to_string();
            let r = request("POST", &uri, admin(), from).map(|_| Body::from(body));
            let app = app.clone();
            asked_for.spawn(async move { (uri, send(&app, r).await) });
        }
    }
    let requests = u32::try_from(asked_for.len()).unwrap();
    let all_wait = [UID_SHARE as u32, UID_SHARE as u32 + requests];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(60);
    while uids::waiting(e.places()) != all_wait {
        assert!(tokio::time::Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(e.places().in_flight(), requests);
    // Nothing but the clock is left to wait for.
    tokio::time::pause();
    while let Some(answer) = asked_for.join_next().await {
        let (uri, (status, headers, v)) = answer.unwrap();
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE, "{uri}: {v}");
        assert_eq!(headers[header::RETRY_AFTER], "1", "{uri}");
        let why = ApiError::NoUid.to_string();
        assert_eq!(v["error"]["message"], why, "{uri}");
    }
    tokio::time::resume();
    assert_eq!(e.places().in_flight(), 0);
    assert_eq!(e.store.op_counts().1, writes, "nothing written");
    drop(own);
    assert_eq!(status(&app, create("vm-1")).await, 200);
    e.store.shutdown().await.unwrap();
}

/// Creates cut while they write under a name that is taken, over the socket between the two programs,
/// lose no uid (#571), again and again for each kind that takes no request id: a uid that a write still
/// uses is not given to the next create, which would be refused it and throw it away.
#[tokio::test]
async fn a_create_cut_while_it_is_refused_a_taken_name_loses_no_uid() {
    let e = Creates::new().await;
    let store = &e.store;
    let dir = tempfile::tempdir().unwrap();
    let gives = Seam::serving(store.clone(), None);
    let (st, over) = state_over_socket_of(Side::Tenant, store, dir.path(), gives.clone()).await;
    let app = testing::router_of(Side::Tenant, st.clone());
    let source = json!({"checksum": {"sha256": "0".repeat(64)}});
    let mut cut = 0;
    for (keyspace, asked, spec) in [
        (
            "images",
            "images?image_id",
            json!({"source": source, "volume_type": "fast"}),
        ),
        (
            "network",
            "networks?network_id",
            json!({"private": {"cidr": "10.0.0.0/24"}}),
        ),
        (
            "storage",
            "volumes?volume_id",
            json!({"volume_type": "fast", "size_gib": 1}),
        ),
    ] {
        let create = || {
            let uri = format!("/v1/orgs/acme/projects/web/{asked}=new");
            let body = json!({ "spec": spec }).to_string();
            request("POST", &uri, admin(), Listener::Network).map(|_| Body::from(body))
        };
        assert_eq!(status(&app, create()).await, StatusCode::OK, "{asked}");
        assert_eq!(status(&app, create()).await, StatusCode::CONFLICT);
        let kind = asked.split('?').next().unwrap();
        let key = Key::new(keyspace, ["orgs", "acme", "projects", "web", kind, "new"]);
        let key = key.unwrap();
        let taken = store.get(&key).await.unwrap().unwrap().value;
        // The next create, of the same name, but for the reads: they would wait for the write.
        let next = |uid: NewUid| {
            let mut new: Value = serde_json::from_slice(&taken).unwrap();
            new["metadata"]["uid"] = json!(uid.uid());
            let new = serde_json::to_vec(&new).unwrap();
            let made = st.seam.put(key.clone(), new, Precondition::Absent);
            async move { made.await.map_err(ApiError::from) }
        };
        let cut_before = cut;
        for _ in 0..5 {
            let given = gives.uids_unspent();
            let until = tokio::time::Instant::now() + Duration::from_millis(200);
            store.stall_apply_until(until).unwrap();
            let client = tokio::spawn(app.clone().oneshot(create()));
            // Its write has its uid, and waits for the store.
            while gives.uids_unspent() >= given && !client.is_finished() {
                tokio::time::sleep(Duration::from_millis(1)).await;
            }
            client.abort();
            cut += u32::from(client.await.is_err());
            let next = with_new_uid(&st, &testing::person(1, "ann"), next).await;
            assert!(next.is_err(), "{next:?}");
            until_all_free(&st.places).await;
        }
        assert!(cut > cut_before, "none of the {kind} was cut");
    }
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while gives.uids_unspent() != st.seam.uids_spare() {
        let (given, spare) = (gives.uids_unspent(), st.seam.uids_spare());
        assert!(
            tokio::time::Instant::now() < deadline,
            "{cut} cut: {given} given and not used, {spare} known"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    drop(over);
    store.shutdown().await.unwrap();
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
        assert!(st.current.read_from(reads.clone()));
        st.seam = st.seam.with_read_index(reads);
        let places = st.places.clone();
        let app = crate::testing::both_sides(st);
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
        _: &Facts,
        _: &Who,
        _: Permission,
        _: Scope<'_>,
    ) -> Result<Outcome, Undecided> {
        match self {
            Self::Panics => panic!("made to panic by the test"),
            Self::Denies => Ok(Outcome::Deny {
                held_by: Vec::new(),
                rules: Vec::new(),
                missing_tags: Default::default(),
            }),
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
/// The place is taken before the permission is looked at: with none free, a caller without the
/// permission is told so, and its permission is not evaluated.
#[tokio::test]
async fn a_place_is_taken_before_the_permission_is_looked_at() {
    let e = Env::new(SMALL).await;
    let app = |f| crate::router_with(e.state.clone(), Arc::new(f));
    let held = hold_network_places(e.places());
    for f in [Faulty::Denies, Faulty::Panics] {
        is_held_back(&app(f), get(NODES), "API_BUSY").await;
    }
    drop(held);
    assert_eq!(e.places().lock().denied.in_all, 0);
    assert_eq!(status(&app(Faulty::Denies), get(NODES)).await, 403);
    // Counted for the minute's line of the log, under its key.
    let denied = std::mem::take(&mut e.places().lock().denied);
    let ours = ("test".to_string(), Caller::Key(testing::admin_key().1), 1);
    assert_eq!((denied.in_all, denied.most()), (1, vec![ours]));
    e.store.shutdown().await.unwrap();
}

/// `r` with a body that tells `begun` once it is read, then sends `piece` after each `every`,
/// `times` times, and ends.
fn slowly(
    r: Request<Body>,
    begun: &Arc<Notify>,
    piece: &'static str,
    every: Duration,
    times: usize,
) -> Request<Body> {
    use futures_util::StreamExt as _;
    let begun = begun.clone();
    let first = futures_util::stream::once(async move {
        begun.notify_one();
        Ok::<_, std::io::Error>(Bytes::new())
    });
    let pieces = futures_util::stream::iter(0..times).then(move |_| async move {
        tokio::time::sleep(every).await;
        Ok(Bytes::from_static(piece.as_bytes()))
    });
    r.map(|_| Body::from_stream(first.chain(pieces)))
}

/// Sends `r`, whose body tells `begun` once it is read; from there the clock runs ahead. Its
/// answer, and how long it took. It holds its place until then, and none after.
async fn on_a_paused_clock(
    e: &Env,
    r: Request<Body>,
    begun: &Notify,
) -> ((StatusCode, HeaderMap, Value), Duration) {
    let app = e.app();
    let from = tokio::time::Instant::now();
    let client = tokio::spawn(async move { send(&app, r).await });
    begun.notified().await;
    tokio::time::pause();
    assert_eq!(e.places().in_flight(), 1);
    let answer = client.await.unwrap();
    let took = from.elapsed();
    tokio::time::resume();
    assert_eq!(free(e.places()), ALL_FREE);
    (answer, took)
}

/// The answer to a body cut for its time: `408`, and the connection closed.
fn is_too_slow((status, headers, v): (StatusCode, HeaderMap, Value)) {
    assert_eq!(status, StatusCode::REQUEST_TIMEOUT, "{v}");
    assert_eq!(headers[header::CONNECTION], "close");
    assert!(headers.get(header::RETRY_AFTER).is_none());
    assert_eq!(v["error"]["status"], "DEADLINE_EXCEEDED", "{v}");
}

/// Far past any bound on a body.
const HOUR: Duration = Duration::from_secs(3600);

/// A create whose client stops in the middle of its body, or vanished there, is ended after 30 s,
/// and so is one that sends a byte a second: nothing is written, and the place is free.
#[tokio::test]
async fn a_body_that_stalls_or_drips_gives_the_place_back() {
    assert_eq!((BODY_IDLE, BODY_TIME), (HOUR / 120, HOUR / 120));
    let e = Env::new(SMALL).await;
    let (_, writes) = e.store.op_counts();
    for (every, times) in [(HOUR, 1), (HOUR / 3600, 3600)] {
        let begun = Arc::new(Notify::new());
        let r = slowly(create("vm-1"), &begun, " ", every, times);
        let (answer, took) = on_a_paused_clock(&e, r, &begun).await;
        is_too_slow(answer);
        assert!(took >= BODY_TIME && took < HOUR, "{took:?}");
    }
    assert_eq!(e.store.op_counts().1, writes, "nothing written");
    assert_eq!(status(&e.app(), create("vm-1")).await, 200);
    e.store.shutdown().await.unwrap();
}

/// A part of an image that stalls is ended after 30 s without a byte, and is not kept; one that
/// comes slowly but steadily is taken, long past the time another body has in all.
#[tokio::test]
async fn a_stalled_part_gives_its_place_back_and_a_slow_one_is_taken() {
    let e = Env::new(SMALL).await;
    let image = json!({
        "metadata": {"name": "disk", "scope": torngat_api::Scope::Platform, "generation": 1,
            "uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b"},
        "spec": {"source": {"checksum": {"sha256": "0".repeat(64)}}, "volume_type": "fast"},
        "status": {},
    });
    let name = Name::new("disk").unwrap();
    let key = crate::images::IMAGES.key(&torngat_api::Scope::Platform, &name);
    let image = serde_json::to_vec(&image).unwrap();
    let any = torngat_store::Precondition::None;
    e.store.put(key.unwrap(), image, any).await.unwrap();
    let upload = "/v1/platform/images/disk/upload";
    let part = || {
        let uri = format!("{upload}/parts/1");
        request("PUT", &uri, admin(), Listener::Network)
    };

    let begun = Arc::new(Notify::new());
    let r = slowly(part(), &begun, "ab", HOUR, 1);
    let (answer, took) = on_a_paused_clock(&e, r, &begun).await;
    is_too_slow(answer);
    assert!(took >= BODY_IDLE && took < HOUR, "{took:?}");
    let (_, _, v) = send(&e.app(), get(upload)).await;
    assert_eq!(v["parts"], json!([]), "{v}");

    let every = BODY_IDLE - Duration::from_secs(10);
    let r = slowly(part(), &begun, "ab", every, 10);
    let ((status, _, v), took) = on_a_paused_clock(&e, r, &begun).await;
    assert_eq!((status, &v["bytes"]), (StatusCode::OK, &json!(20)), "{v}");
    assert!(took >= every * 10, "{took:?}");
    e.store.shutdown().await.unwrap();
}

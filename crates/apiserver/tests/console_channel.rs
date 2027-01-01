//! Consoles asked for on the local channel (#571): the customers' state as the program of that side
//! has it, on its caller's handle, with the node-facing program played over a real socket.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode};
use futures_util::{SinkExt, StreamExt};
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::{self, Message, client::IntoClientRequest};
use torngat_api::Name;
use torngat_apiserver::routes::Side;
use torngat_apiserver::shares::CONSOLES_OF_ONE;
use torngat_apiserver::{AppState, ConsoleError, Consoles, Customers, testing};
use torngat_seam::channel::CONSOLE_SOCKET;
use torngat_seam::channel::consoles::{self as channel, Answer, Client, InstancePath, Refused};
use torngat_seam::testing::ChannelDir;
use torngat_store::{Key, Precondition, Store};
use tower::ServiceExt;
use uuid::Uuid;

const VM: &str = "/v1/orgs/acme/projects/web/instances/vm-1";
const GUEST: &[u8] = b"login: \x1b[2J\xff";
const UID: Uuid = Uuid::from_u128(7);

/// What the played program was asked: the instance, and the bytes to read or whether it may type.
type Asked = (InstancePath, Result<u32, bool>);

/// Plays the node-facing program: it answers `GUEST`, echoes what is typed, or refuses.
#[derive(Clone, Default)]
struct Played {
    refuses: Arc<Mutex<Option<Refused>>>,
    asked: Arc<Mutex<Vec<Asked>>>,
}

impl Played {
    fn answer(&self, of: InstancePath, what: Result<u32, bool>) -> Result<(), Refused> {
        self.asked.lock().unwrap().push((of, what));
        self.refuses.lock().unwrap().map_or(Ok(()), Err)
    }

    fn asked(&self) -> Vec<Asked> {
        std::mem::take(&mut self.asked.lock().unwrap())
    }
}

impl channel::Consoles for Played {
    fn output(&self, of: InstancePath, max_bytes: u32) -> Answer<'_, Vec<u8>> {
        Box::pin(async move {
            self.answer(of, Ok(max_bytes))?;
            Ok(GUEST.to_vec())
        })
    }

    fn open(&self, of: InstancePath, may_type: bool) -> Answer<'_, channel::Session> {
        Box::pin(async move {
            self.answer(of, Err(may_type))?;
            let (input, output) = mpsc::channel(4);
            let cut = channel::Cut::default();
            Ok(channel::Session { input, output, cut })
        })
    }
}

/// A store with the instance `vm-1` on a node that has no record, and the played program's socket.
struct Env {
    store: Store,
    dir: TempDir,
    socket: ChannelDir,
    played: Played,
    stop: Option<oneshot::Sender<()>>,
}

impl Env {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        testing::write_project(&store, "acme", "web").await;
        let mut e = Self {
            store,
            dir,
            socket: ChannelDir::default(),
            played: Played::default(),
            stop: None,
        };
        e.vm("web").await;
        e.serve();
        e
    }

    /// Writes `vm-1` of the project `web`, whose record says it is of the project `says`.
    async fn vm(&self, says: &str) {
        let vm = json!({
            "metadata": {"name": "vm-1", "uid": UID, "generation": 1,
                "scope": {"kind": "project", "org": "acme", "project": says}},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {"node": "n1", "node_uid": Uuid::from_u128(1), "phase": "running"},
        });
        let at = ["orgs", "acme", "projects", "web", "instances", "vm-1"];
        let key = Key::new("compute", at).unwrap();
        let put = self
            .store
            .put(key, vm.to_string().into_bytes(), Precondition::None);
        put.await.unwrap();
    }

    fn serve(&mut self) {
        let socket = self.socket.bind(CONSOLE_SOCKET, None);
        let (stop, stopped) = oneshot::channel();
        let server = channel::Server::new(Arc::new(self.played.clone()));
        tokio::spawn(server.serve(socket, async {
            let _ = stopped.await;
        }));
        self.stop = Some(stop);
    }

    /// The customers' state, with these consoles.
    fn state(&self, consoles: Consoles) -> AppState {
        let state = testing::state_of(Side::Tenant, &self.store, self.dir.path());
        AppState::customers(Customers {
            seam: state.seam,
            ca_hash: state.ca_hash,
            cluster: state.cluster,
            uploads: state.uploads.unwrap(),
            consoles,
            leader: state.leader,
            current: state.current,
            places: state.places,
            formulas: state.formulas,
        })
        .unwrap()
    }

    fn by_channel(&self) -> AppState {
        self.state(Consoles::by_channel(Client::new(
            &self.socket.config(CONSOLE_SOCKET),
        )))
    }
}

async fn get(app: &Router, uri: &str) -> (StatusCode, HeaderMap, Bytes) {
    let req = Request::get(uri).extension(testing::admin());
    let req = req.body(Body::empty()).unwrap();
    let (head, body) = app.clone().oneshot(req).await.unwrap().into_parts();
    let body = body.collect().await.unwrap().to_bytes();
    (head.status, head.headers, body)
}

type Ws = tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>;

/// A session asked of `app`, served on a socket: the WebSocket, or the answer that refused it.
async fn session(app: &Router, query: &str) -> Result<Ws, (StatusCode, Bytes)> {
    session_of(app, VM, query).await
}

/// The same of the instance `vm`.
async fn session_of(app: &Router, vm: &str, query: &str) -> Result<Ws, (StatusCode, Bytes)> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    let app = app.clone().layer(axum::Extension(testing::admin()));
    tokio::spawn(async move { axum::serve(listener, app).await });
    let req = format!("ws://{at}{vm}/console{query}");
    let tcp = tokio::net::TcpStream::connect(at).await.unwrap();
    match tokio_tungstenite::client_async(req.into_client_request().unwrap(), tcp).await {
        Ok((ws, _)) => Ok(ws),
        Err(tungstenite::Error::Http(r)) => {
            let status = r.status();
            Err((status, r.into_body().unwrap_or_default().into()))
        }
        Err(e) => panic!("{e}"),
    }
}

/// #571: on the customers' caller's handle, which reads no node, an instance's console output and
/// its console are served though no record of its node is there: the channel is told the names in the
/// request, not those that the instance's record says of itself, and the instance's id, and what the
/// client asked. The other routes of the harness ([`testing::both_sides`]) are on the same handle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_request_reads_no_node_record() {
    let e = Env::new().await;
    e.vm("other").await;
    let name = |n| Name::new(n).unwrap();
    let vm = InstancePath {
        org: name("acme"),
        project: name("web"),
        instance: name("vm-1"),
        uid: Some(UID),
    };
    let state = e.by_channel();
    let node = Key::new("platform", ["nodes", "n1"]).unwrap();
    assert!(state.seam.get(&node).await.is_err(), "it may read a node");
    let apps = [
        testing::router_of(Side::Tenant, state.clone()),
        testing::both_sides(state),
    ];
    for app in apps {
        let (status, head, body) = get(&app, &format!("{VM}/consoleOutput?bytes=100")).await;
        assert_eq!((status, &body[..]), (StatusCode::OK, GUEST));
        assert_eq!(head["content-type"], "application/octet-stream");
        assert_eq!(e.played.asked(), [(vm.clone(), Ok(100))]);

        let mut ws = session(&app, "").await.unwrap();
        ws.send(Message::binary("uname\r")).await.unwrap();
        let shown = tokio::time::timeout(Duration::from_secs(10), ws.next()).await;
        let shown = shown.unwrap().unwrap().unwrap();
        assert_eq!(shown.into_data(), "uname\r");
        session(&app, "?mode=watch").await.unwrap();
        let asked = [(vm.clone(), Err(true)), (vm.clone(), Err(false))];
        assert_eq!(e.played.asked(), asked);
    }
    e.store.shutdown().await.unwrap();
}

/// Each refusal of the channel is one answer, the same for the output and the session, and where the
/// node is found by the API itself the same as there; it names no program, socket or node. So is a
/// node-facing program that is not there, which may be there at the next request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_refusal_of_the_channel_is_answered_as_without_it() {
    let mut e = Env::new().await;
    let app = testing::router_of(Side::Tenant, e.by_channel());
    let ask = async |app: &Router| {
        let (status, _, body) = get(app, &format!("{VM}/consoleOutput")).await;
        let refused = session(app, "").await.unwrap_err();
        assert_eq!(refused, (status, body.clone()));
        let v: Value = serde_json::from_slice(&body).unwrap();
        (status.as_u16(), v["error"]["message"].clone())
    };
    let later = "service unavailable, retry";
    let full = "too many console sessions are open: retry later";
    let taken = "another session types on this console: use mode=watch, or retry later";
    let old = "the instance has no interactive console: stop and start it";
    let gone = "orgs/acme/projects/web/instances/vm-1 not found";
    let no_node = "the instance is on no node (its node no longer exists, or it has no node id): no \
                   console";
    for (refused, status, message, today) in [
        (
            Refused::Unreachable,
            503,
            later,
            Some(ConsoleError::Unreachable),
        ),
        (Refused::Busy, 503, later, None),
        (Refused::Taken, 409, taken, Some(ConsoleError::Taken)),
        (Refused::Full, 409, full, Some(ConsoleError::Full)),
        (Refused::NoConsole, 400, old, Some(ConsoleError::NoConsole)),
        (Refused::NotFound, 404, gone, None),
        (
            Refused::NotPlaced,
            400,
            "the instance is not on a node yet: no console",
            None,
        ),
        (Refused::NoNode, 400, no_node, None),
        (
            Refused::Failed,
            500,
            "internal error",
            Some(ConsoleError::Failed("node n1".into())),
        ),
    ] {
        *e.played.refuses.lock().unwrap() = Some(refused);
        let answer = ask(&app).await;
        assert_eq!(answer, (status, json!(message)), "{refused:?}");
        if let Some(why) = today {
            assert_eq!(answer, ask(&found_here(&e, why).await).await, "{refused:?}");
        }
    }

    e.played.refuses.lock().unwrap().take();
    drop(e.stop.take());
    until(&app, StatusCode::SERVICE_UNAVAILABLE).await;
    assert_eq!(ask(&app).await, (503, json!(later)));
    e.serve();
    until(&app, StatusCode::OK).await;
    e.store.shutdown().await.unwrap();
}

/// #571: one organization has at most its share of the consoles that all customers have, whoever of it
/// asks and of whichever instance; another one opens its own meanwhile. A session that ends, and one
/// that was refused by the node-facing program, gives its place back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_organization_at_its_consoles_leaves_the_others_theirs() {
    let e = Env::new().await;
    testing::write_project(&e.store, "beta", "web").await;
    let vm = json!({
        "metadata": {"name": "vm-1", "uid": Uuid::from_u128(8), "generation": 1,
            "scope": {"kind": "project", "org": "beta", "project": "web"}},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": Uuid::from_u128(1), "phase": "running"},
    });
    let at = ["orgs", "beta", "projects", "web", "instances", "vm-1"];
    let (key, vm) = (Key::new("compute", at).unwrap(), vm.to_string());
    let put = e.store.put(key, vm.into_bytes(), Precondition::None);
    put.await.unwrap();
    let app = testing::router_of(Side::Tenant, e.by_channel());

    *e.played.refuses.lock().unwrap() = Some(Refused::Taken);
    for _ in 0..CONSOLES_OF_ONE {
        assert_eq!(session(&app, "").await.unwrap_err().0, StatusCode::CONFLICT);
    }
    e.played.refuses.lock().unwrap().take();
    let mut open = Vec::new();
    for _ in 0..CONSOLES_OF_ONE {
        open.push(session(&app, "?mode=watch").await.unwrap());
    }
    e.played.asked();
    let (status, body) = session(&app, "?mode=watch").await.unwrap_err();
    assert_eq!(status, StatusCode::TOO_MANY_REQUESTS);
    let v: Value = serde_json::from_slice(&body).unwrap();
    let why = &v["error"]["details"][0];
    assert_eq!(why["reason"], "ORGANIZATION_IN_FLIGHT", "{v}");
    assert_eq!(why["metadata"]["place"], "console", "{v}");
    assert!(e.played.asked().is_empty(), "the node is not asked");
    // The reads of outputs are counted apart.
    let (status, ..) = get(&app, &format!("{VM}/consoleOutput")).await;
    assert_eq!(status, StatusCode::OK);
    let of_beta = VM.replace("acme", "beta");
    let other = session_of(&app, &of_beta, "?mode=watch").await;
    other.unwrap();

    open.pop().unwrap().close(None).await.unwrap();
    let again = async {
        while session(&app, "?mode=watch").await.is_err() {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let again = tokio::time::timeout(Duration::from_secs(20), again).await;
    again.expect("the place of a session that ended is free");
    e.store.shutdown().await.unwrap();
}

/// Waits until `app` answers the console output with `status`, for 20 seconds.
async fn until(app: &Router, status: StatusCode) {
    let answered = async {
        while get(app, &format!("{VM}/consoleOutput")).await.0 != status {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let answered = tokio::time::timeout(Duration::from_secs(20), answered).await;
    answered.unwrap_or_else(|_| panic!("never {status}"));
}

/// The API that finds the node itself, on the serving program's handle, its node refusing with `why`.
async fn found_here(e: &Env, why: ConsoleError) -> Router {
    let n1 = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": Uuid::from_u128(1)},
        "spec": {"roles": ["compute"]}, "status": {}});
    let key = Key::new("platform", ["nodes", "n1"]).unwrap();
    let put = e
        .store
        .put(key, n1.to_string().into_bytes(), Precondition::None);
    put.await.unwrap();
    let why = Arc::new(why);
    let again = move || match &*why {
        ConsoleError::Unreachable => ConsoleError::Unreachable,
        ConsoleError::Taken => ConsoleError::Taken,
        ConsoleError::Full => ConsoleError::Full,
        ConsoleError::NoConsole => ConsoleError::NoConsole,
        ConsoleError::Failed(e) => ConsoleError::Failed(e.clone()),
    };
    let (read, open) = (again.clone(), again);
    let consoles = Consoles::new(
        move |_, _, _| std::future::ready(Err(read())),
        move |_, _, _| std::future::ready(Err(open())),
    );
    torngat_apiserver::router(AppState {
        consoles,
        ..testing::state(&e.store, e.dir.path())
    })
}

/// The customers' state makes no backup, also where a route for one would reach it, and shows no
/// scheduler; the routes for both are the operators' side's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_customers_state_makes_no_backup_and_shows_no_scheduler() {
    const BACKUP: &str = "/v1/platform/backup";
    let e = Env::new().await;
    let mut state = e.by_channel();
    // On a handle that knows the state, so that only the caller's refusal keeps it.
    state.seam = state.seam.with_scheduler_says(Default::default());
    let asked = state.seam.scheduler_state().await;
    let refused = matches!(
        asked,
        Err(torngat_seam::OpError::Store(
            torngat_store::StoreError::Refused(_)
        ))
    );
    assert!(refused, "{asked:?}");
    let both = torngat_apiserver::router(state.clone());
    assert_eq!(get(&both, BACKUP).await.0, StatusCode::SERVICE_UNAVAILABLE);
    let customers = testing::router_of(Side::Tenant, state);
    assert_eq!(get(&customers, BACKUP).await.0, StatusCode::NOT_FOUND);
    e.store.shutdown().await.unwrap();
}

//! An open console ends with what let it in (`crate::console`): its caller is checked again while it
//! is open.
#![allow(clippy::panic)]

use std::sync::atomic::{AtomicBool, AtomicUsize};

use futures_util::{SinkExt, StreamExt};
use tokio::io::AsyncWriteExt;
use tokio::sync::{mpsc, oneshot};
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::CloseFrame;
use tokio_tungstenite::tungstenite::{self, Message};
use torngat_members::leader::Leader;
use torngat_seam::channel::CONSOLE_SOCKET;
use torngat_seam::channel::consoles::{self, InstancePath, Refused};
use torngat_seam::testing::ChannelDir;
use torngat_store::{Leadership, NodeId, Unconfirmed};

use super::super::accounts::{ALL, acme_s, is_disabled};
use super::super::conditions::{Says, cond};
use super::super::grants::{WEB, give};
use super::session::key_of;
use super::*;
use crate::console::{
    CUT_OFF, ConsoleError, Consoles, NO_LONGER_LEADS, NOT_ALLOWED, NOT_BEGUN, NOT_CHECKED,
    SIGNED_OUT, Session,
};

const CONSOLE: &str = "/v1/orgs/acme/projects/web/instances/vm-1/console";
/// Longer than any test here takes.
const LONG: Duration = Duration::from_secs(3600);
const SOON: Duration = Duration::from_millis(200);

/// The reads of sets of a store, until they are cut off.
struct Cut {
    store: Store,
    off: AtomicBool,
    /// How many were asked for.
    asked: AtomicUsize,
}

impl Cut {
    fn off(&self, off: bool) {
        self.off.store(off, Ordering::SeqCst);
    }

    /// Waits for `more` of them.
    async fn until_asked(&self, more: usize) {
        let from = self.asked.load(Ordering::SeqCst);
        while self.asked.load(Ordering::SeqCst) < from + more {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }
}

impl ReadIndexed for Cut {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            self.asked.fetch_add(1, Ordering::SeqCst);
            if self.off.load(Ordering::SeqCst) {
                return Err("no answer".into());
            }
            Ok(self.store.read_set(&set).await?)
        })
    }
}

/// A replica that leads, whatever its store does.
struct Leads;

impl Leadership for Leads {
    fn id(&self) -> NodeId {
        1
    }

    fn known_leader(&self) -> Option<NodeId> {
        Some(1)
    }
}

/// The node's side of a console: what is typed on it, and what its guest writes.
type NodeSide = (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>);

/// The API with the instance `vm-1`, on a socket: the node's side of its consoles is given out as each
/// is opened.
struct Served {
    s: SignedIn,
    cut: Arc<Cut>,
    from: Limited,
    opened: tokio::sync::Mutex<mpsc::UnboundedReceiver<NodeSide>>,
    /// Why each console ended.
    ended: tokio::sync::Mutex<mpsc::UnboundedReceiver<&'static str>>,
    /// Where people are served, and where the administrator's key is.
    at: [std::net::SocketAddr; 2],
    _channel: Option<ChannelDir>,
    /// What stops the node-facing program's side, and that whose drop ends it with no word said.
    stop: oneshot::Sender<()>,
    runs: oneshot::Sender<()>,
}

/// The node-facing program's side of the channel: each session it is asked for is given out.
struct NodeFacing(mpsc::UnboundedSender<NodeSide>);

impl consoles::Consoles for NodeFacing {
    fn output(&self, _: InstancePath, _: u32) -> consoles::Answer<'_, Vec<u8>> {
        Box::pin(async { Err(Refused::Unreachable) })
    }

    fn open(&self, _: InstancePath, _: bool) -> consoles::Answer<'_, consoles::Session> {
        let (input, typed) = mpsc::channel(16);
        let (guest, output) = mpsc::channel(16);
        self.0.send((typed, guest)).unwrap();
        let cut = consoles::Cut::default();
        Box::pin(async { Ok(consoles::Session { input, output, cut }) })
    }
}

/// An open console: the client's side, and the node's.
struct Open {
    ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    typed: mpsc::Receiver<Vec<u8>>,
    guest: mpsc::Sender<Vec<u8>>,
}

/// The customers' API of `s`, with its sign-in. Without the channel a console finds the node itself, which
/// the customers' own handle does not read, so that route has the operators' there (#571).
fn with_consoles(s: &SignedIn) -> axum::Router {
    testing::both_sides_by(s.e.st.clone(), |side, st| match side {
        Side::Tenant => crate::customers_router(st, s.keys.clone()),
        Side::Platform => crate::router_for(Some(side), st, Arc::new(Roles::default())),
    })
}

/// Where `app` is served from now on, to connections from `from`.
pub(super) async fn serve(app: axum::Router, from: &Limited) -> std::net::SocketAddr {
    let app = app
        .layer(axum::Extension(Listener::Network))
        .layer(axum::Extension(crate::auth::Peer::of(
            [127, 0, 0, 1].into(),
        )))
        .layer(axum::Extension(from.clone()));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let at = listener.local_addr().unwrap();
    tokio::spawn(axum::serve(listener, app).into_future());
    at
}

impl Served {
    /// Callers are checked again every `check`, with an answer or without.
    async fn new(check: Duration, unchecked: Duration) -> Self {
        Self::with(check, check, unchecked).await
    }

    async fn with(check: Duration, again: Duration, unchecked: Duration) -> Self {
        Self::on(check, again, unchecked, LONG, None).await
    }

    /// The same as the customers' program has it (#571): on its own handle, its consoles over the local
    /// channel, whose other side opens them here. One stays open for `idle` without input.
    async fn by_channel(idle: Duration) -> Self {
        Self::on(SOON, SOON, LONG, idle, Some(ChannelDir::default())).await
    }

    async fn on(
        check: Duration,
        again: Duration,
        unchecked: Duration,
        idle: Duration,
        channel: Option<ChannelDir>,
    ) -> Self {
        let mut s = SignedIn::new().await;
        write_node(&s.e, &["compute"]).await;
        let vm = json!({
            "metadata": {"name": "vm-1", "scope": web(), "uid": Uuid::now_v7(), "generation": 1},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {"node": "n1", "node_uid": Uuid::from_u128(1), "phase": "running"},
        });
        s.e.put("compute/orgs/acme/projects/web/instances/vm-1", vm)
            .await;
        let (open, opened) = mpsc::unbounded_channel();
        let (stop, stopped) = oneshot::channel();
        let (runs, gone) = oneshot::channel::<()>();
        let consoles = match &channel {
            None => Consoles::new(
                |_, _, _| async { Err(ConsoleError::Unreachable) },
                move |_, _, _| {
                    let (input, typed) = mpsc::channel(16);
                    let (guest, output) = mpsc::channel(16);
                    open.send((typed, guest)).unwrap();
                    let cut = consoles::Cut::default();
                    async { Ok(Session { input, output, cut }) }
                },
            ),
            Some(dir) => {
                let server = consoles::Server::new(Arc::new(NodeFacing(open)));
                // Of one thread: once it is dropped nothing of it runs, as when a program is gone.
                let program = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                let socket = {
                    let _on = program.enter();
                    dir.bind(CONSOLE_SOCKET, None)
                };
                std::thread::spawn(move || {
                    program.spawn(server.serve(socket, async {
                        let _ = stopped.await;
                    }));
                    let _ = program.block_on(gone);
                });
                Consoles::by_channel(consoles::Client::new(&dir.config(CONSOLE_SOCKET)))
            }
        };
        let (tell, ended) = mpsc::unbounded_channel();
        s.e.st.consoles = consoles
            .with_idle(idle)
            .with_checks(check, again, unchecked)
            .with_ended(move |why| {
                let _ = tell.send(why);
            });
        s.e.st.leader = Leader::unnamed(Leads);
        let cut = Arc::new(Cut {
            store: s.e.store.clone(),
            off: AtomicBool::new(false),
            asked: AtomicUsize::new(0),
        });
        s.e.st.seam = s.e.st.seam.clone().with_read_index(cut.clone());
        s.app = with_consoles(&s);
        let from = an_address();
        let mut at = Vec::new();
        // The key's console is of the platform's own instances, on the operators' side, which has no
        // sign-in: here the same routes without it.
        let of_keys = testing::both_sides(s.e.st.clone());
        for (app, key) in [
            (s.app.clone(), testing::proved(None)),
            (of_keys, testing::admin()),
        ] {
            at.push(serve(app.layer(axum::Extension(key)), &from).await);
        }
        Self {
            s,
            cut,
            from,
            opened: tokio::sync::Mutex::new(opened),
            ended: tokio::sync::Mutex::new(ended),
            at: [at[0], at[1]],
            _channel: channel,
            stop,
            runs,
        }
    }

    /// The console, opened with the session `text`, or with the administrator's key.
    async fn console(&self, text: Option<&str>) -> Open {
        self.asked(text).await.unwrap_or_else(|s| panic!("{s}"))
    }

    /// The same, or the status that refused it.
    async fn asked(&self, text: Option<&str>) -> Result<Open, StatusCode> {
        let at = self.at[usize::from(text.is_none())];
        self.asked_at(at, text).await
    }

    /// The console, opened with the key number `n` of a service account.
    async fn console_by_key(&self, n: u8) -> Open {
        let open = self.asked_by_key(n).await;
        open.unwrap_or_else(|s| panic!("{s}"))
    }

    /// The same, or the status that refused it.
    async fn asked_by_key(&self, n: u8) -> Result<Open, StatusCode> {
        let key = testing::proved(Some(torngat_pki::admin::AdminFingerprint([n; 32])));
        let app = self.s.app.clone().layer(axum::Extension(key));
        let at = serve(app, &self.from).await;
        self.asked_at(at, None).await
    }

    async fn asked_at(
        &self,
        at: std::net::SocketAddr,
        text: Option<&str>,
    ) -> Result<Open, StatusCode> {
        self.asked_of(at, CONSOLE, text).await
    }

    async fn asked_of(
        &self,
        at: std::net::SocketAddr,
        console: &str,
        text: Option<&str>,
    ) -> Result<Open, StatusCode> {
        let mut req = format!("ws://{at}{console}").into_client_request().unwrap();
        if let Some(text) = text {
            let bearer = format!("Bearer {text}").parse().unwrap();
            req.headers_mut().insert("authorization", bearer);
        }
        let tcp = tokio::net::TcpStream::connect(at).await.unwrap();
        let ws = match tokio_tungstenite::client_async(req, tcp).await {
            Ok((ws, _)) => ws,
            Err(tungstenite::Error::Http(r)) => return Err(r.status()),
            Err(e) => panic!("{e}"),
        };
        let (typed, guest) = self.opened.lock().await.recv().await.unwrap();
        Ok(Open { ws, typed, guest })
    }

    /// The administrator's key is off the list, another in its place.
    async fn key_replaced(&self) {
        let another = torngat_pki::admin::AdminFingerprint([9; 32]);
        let keys = crate::admin_keys::AdminKeys::one(Name::new("other").unwrap(), another);
        testing::write_keys(&self.s.e.store, &keys).await;
    }
}

impl Open {
    /// The code and the text of its end, which the node is told too, within ten seconds.
    async fn end(&mut self) -> (u16, String) {
        let end = tokio::time::timeout(Duration::from_secs(10), self.ws.next()).await;
        let Ok(Some(Ok(Message::Close(Some(end))))) = end else {
            panic!("no close: {end:?}");
        };
        self.released().await;
        (end.code.into(), end.reason.to_string())
    }

    /// The node is told of the end, within ten seconds.
    async fn released(&mut self) {
        let released = tokio::time::timeout(Duration::from_secs(10), self.typed.recv()).await;
        assert_eq!(released, Ok(None));
    }

    async fn stays_open(&mut self, time: Duration) {
        let end = tokio::time::timeout(time, self.ws.next()).await;
        assert!(end.is_err(), "{end:?}");
    }
}

/// A client that leaves before it took the `101` had a session on the node, which ends, and its end is
/// told as any other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_that_never_began_is_told_as_ended() {
    let s = Served::new(LONG, LONG).await;
    let app = testing::both_sides(s.s.e.st.clone());
    let conns = crate::Connections::new(app, 1, Listener::Network);
    // Too small for the answer.
    let (mut client, served) = tokio::io::duplex(64);
    conns.serve(served, ([192, 0, 2, 1], 1).into(), testing::admin());
    let ask = format!(
        "GET {CONSOLE} HTTP/1.1\r\nHost: x\r\nConnection: upgrade\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    );
    let within = Duration::from_secs(10);
    let node = async {
        client.write_all(ask.as_bytes()).await.unwrap();
        s.opened.lock().await.recv().await.unwrap()
    };
    let (mut typed, _guest) = tokio::time::timeout(within, node).await.unwrap();
    drop(client);
    let end = tokio::time::timeout(within, async { s.ended.lock().await.recv().await }).await;
    assert_eq!(end, Ok(Some(NOT_BEGUN)));
    assert_eq!(tokio::time::timeout(within, typed.recv()).await, Ok(None));
}

/// What takes a console from who opened it.
#[derive(Debug, Clone, Copy)]
enum Taken {
    SignOut,
    ProviderStopped,
    ProviderChanged,
    ProviderGone,
    OrganizationGone,
    Role,
    DenyRule,
    /// What is stored lets nobody be decided on: no answer, and none to wait for.
    DamagedState,
    DamagedTags,
    DamagedRule,
}

/// Each way in which who opened a console may not use it any more ends it at the next check, with a
/// close code and a text that say so, and frees the node's side; an answer that will not come ends it
/// too, though the time for a store that does not answer is far from over. Until then it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_with_what_let_it_in() {
    use Taken::*;
    let mut wrong = Vec::new();
    for (taken, why) in [
        (SignOut, SIGNED_OUT),
        (ProviderStopped, SIGNED_OUT),
        (ProviderChanged, SIGNED_OUT),
        (ProviderGone, SIGNED_OUT),
        (OrganizationGone, SIGNED_OUT),
        (Role, NOT_ALLOWED),
        (DenyRule, NOT_ALLOWED),
        (DamagedState, NOT_ALLOWED),
        (DamagedTags, NOT_ALLOWED),
        (DamagedRule, NOT_ALLOWED),
    ] {
        let a = Served::new(SOON, LONG).await;
        let s = &a.s;
        let role = s.e.grant(&web(), "editor", "ann").await;
        let ann = s.signed("ann").await;
        let mut open = a.console(Some(&ann)).await;
        open.stays_open(SOON * 4).await;
        match taken {
            SignOut => {
                let out = request("DELETE", CURRENT, &ann, json!(null));
                assert_eq!(s.send(out).await.0, 200);
            }
            ProviderStopped => s.change(|r| r["spec"]["disabled"] = json!(true)).await,
            ProviderChanged => {
                let age = json!(7200);
                s.change(|r| r["spec"]["max_token_age_seconds"] = age).await;
            }
            ProviderGone => {
                let gone = Operation::Delete { key: at(IDP_KEY) };
                s.e.moves(&org(), vec![gone]).await;
            }
            OrganizationGone => s.gone(Vec::new()).await,
            Role => s.e.revoke(&web(), &role).await,
            DenyRule => s.rule_about("quiet", json!([{"kind": "users"}])).await,
            DamagedState => {
                let state = state_key(&org()).unwrap();
                s.e.put_raw(state.as_str(), b"{}".to_vec()).await;
            }
            DamagedTags => s.e.put("iam/orgs/acme/tags", json!({"v": 9})).await,
            DamagedRule => s.e.put_rule("quiet", b"{}".to_vec()).await,
        }
        let end = tokio::time::timeout(Duration::from_secs(5), open.end()).await;
        if end != Ok((1008, why.to_owned())) {
            wrong.push((taken, end));
        }
        a.s.end().await;
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// The console of a guest at another organization ends in the same way with what their switch rests on at
/// home, though nothing changed where it is open; and with their role there, or by a rule about them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_of_a_guest_ends_with_the_session_at_home() {
    let there = Scope::Project {
        org: Name::new("partner").unwrap(),
        project: Name::new("web").unwrap(),
    };
    for (taken, why) in [
        ("sign-out", SIGNED_OUT),
        ("provider", SIGNED_OUT),
        ("agreement", SIGNED_OUT),
        ("role", NOT_ALLOWED),
        ("rule", NOT_ALLOWED),
    ] {
        let a = Served::new(SOON, LONG).await;
        let s = &a.s;
        testing::write_project(&s.e.store, "partner", "web").await;
        s.agree().await;
        let vm = s.e.raw("compute/orgs/acme/projects/web/instances/vm-1");
        let mut vm: Value = serde_json::from_slice(&vm.await.value).unwrap();
        vm["metadata"]["scope"] = json!(there);
        s.e.put("compute/orgs/partner/projects/web/instances/vm-1", vm)
            .await;
        let who = json!({"kind": "user", "organization": "acme", "provider": "idp", "id": "ann"});
        let role = json!({"spec": {"role": "editor", "principal": who}});
        let roles = "/v1/orgs/partner/projects/web/roleBindings";
        let role = s.e.done("POST", roles, role).await;
        let role = role["metadata"]["uid"].as_str().unwrap();
        let ann = s.signed("ann").await;
        let switch = s.switches(&ann).await;
        let path = CONSOLE.replace("acme", "partner");
        let open = a.asked_of(a.at[0], &path, Some(&switch)).await;
        let mut open = open.unwrap_or_else(|s| panic!("{s}"));
        open.stays_open(SOON * 4).await;
        match taken {
            "sign-out" => {
                let out = request("DELETE", CURRENT, &ann, json!(null));
                assert_eq!(s.send(out).await.0, 200);
            }
            "provider" => s.change(|r| r["spec"]["disabled"] = json!(true)).await,
            "agreement" => {
                let ours = "/v1/orgs/acme/externalOrganizations/partner";
                s.e.done("DELETE", ours, json!({})).await;
            }
            "role" => {
                let role = format!("{roles}/{role}");
                s.e.done("DELETE", &role, json!({})).await;
            }
            _ => {
                let on = json!({"kind": "organization", "org": "partner"});
                let everybody = json!([{"kind": "external", "organization": "acme"}]);
                let rule = json!({
                    "node": on, "spec": {"principals": everybody, "sets": ["changes"]},
                });
                let new = "/v1/orgs/partner/denyRules?deny_rule_id=quiet";
                s.e.done("POST", new, rule).await;
            }
        }
        let end = tokio::time::timeout(Duration::from_secs(5), open.end()).await;
        assert_eq!(end, Ok((1008, why.to_owned())), "{taken}");
        a.s.end().await;
    }
}

/// The console of a service account that acts in another organization ends so too, with what either of the
/// two says of the accounts, with its key and with the role of the account that it acts as, and as that
/// account's addresses are changed to others than the caller's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_of_a_service_ends_with_what_lets_it_act() {
    use super::switch::services::{ALLOWED, APP_THERE, CI, PROG, TRUST};
    let key = format!("{PROG}/keys/ci");
    for (taken, why) in [
        (ALLOWED, SIGNED_OUT),
        (TRUST, SIGNED_OUT),
        (&*key, SIGNED_OUT),
        ("role", NOT_ALLOWED),
        ("address", SIGNED_OUT),
    ] {
        let a = Served::new(SOON, LONG).await;
        let s = &a.s;
        testing::write_project(&s.e.store, "partner", "web").await;
        s.agree().await;
        let (reference, role) = s.has_services().await;
        let vm = s.e.raw("compute/orgs/acme/projects/web/instances/vm-1");
        let mut vm: Value = serde_json::from_slice(&vm.await.value).unwrap();
        vm["metadata"]["scope"]["org"] = json!("partner");
        s.e.put("compute/orgs/partner/projects/web/instances/vm-1", vm)
            .await;
        let token = s.acts(&reference).await;
        let proved = testing::proved(Some(torngat_pki::admin::AdminFingerprint([CI; 32])));
        let at = serve(s.app.clone().layer(axum::Extension(proved)), &a.from).await;
        let path = CONSOLE.replace("acme", "partner");
        // The session is none without the key.
        let refused = a.asked_of(a.at[0], &path, Some(&token)).await;
        assert_eq!(refused.err(), Some(StatusCode::UNAUTHORIZED));
        let open = a.asked_of(at, &path, Some(&token)).await;
        let mut open = open.unwrap_or_else(|s| panic!("{s}"));
        open.stays_open(SOON * 4).await;
        if taken == "address" {
            let from = |range: &str| json!({"usable_from": {"addresses": [range]}});
            s.change_account(APP_THERE, from("127.0.0.0/8")).await;
            open.stays_open(SOON * 4).await;
            s.change_account(APP_THERE, from("192.0.2.0/24")).await;
        } else {
            let gone = if taken == "role" { &role } else { taken };
            s.e.done("DELETE", gone, json!({})).await;
        }
        let end = tokio::time::timeout(Duration::from_secs(5), open.end()).await;
        assert_eq!(end, Ok((1008, why.to_owned())), "{taken}");
        a.s.end().await;
    }
}

/// A suspension, however far it goes and whether of the project or of its organization, leaves open the
/// consoles there are, a person's and an administrator's key's, as it lets them open one: a check under
/// it lets them on, and still ends the console of who lost it otherwise. What it stops, it stops on the
/// node.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_stays_under_a_suspension() {
    let a = Served::new(SOON, LONG).await;
    let s = &a.s;
    s.e.grant(&web(), "editor", "ann").await;
    let ann = s.signed("ann").await;
    let mut open = [a.console(Some(&ann)).await, a.console(None).await];
    for level in LEVELS {
        for on in [org(), web()] {
            let suspension = s.e.suspension_to(&on, level).await;
            let vm = CONSOLE.trim_end_matches("/console");
            let change = request("PATCH", vm, &ann, json!({"labels": {"a": "b"}}));
            let (status, _, v) = s.send(change).await;
            assert_eq!((status.as_u16(), reason(&v)), (403, &json!("SUSPENDED")));
            for console in &mut open {
                console.stays_open(SOON * 4).await;
            }
            s.e.resume(&suspension).await;
        }
    }
    s.e.suspension_to(&org(), "stopped").await;
    s.e.delete(&key_of(&ann)).await;
    a.key_replaced().await;
    for mut console in open {
        assert_eq!(console.end().await, (1008, SIGNED_OUT.to_owned()));
    }
    a.s.end().await;
}

/// A suspension that is resumed before the next check leaves nothing: the console goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_does_not_notice_a_suspension_lifted_before_its_check() {
    let check = Duration::from_secs(4);
    let a = Served::new(check, LONG).await;
    a.s.e.grant(&web(), "editor", "ann").await;
    let ann = a.s.signed("ann").await;
    let mut open = [a.console(Some(&ann)).await, a.console(None).await];
    for level in LEVELS {
        for on in [org(), web()] {
            let suspension = a.s.e.suspension_to(&on, level).await;
            a.s.e.resume(&suspension).await;
        }
    }
    for console in &mut open {
        console.stays_open(check + SOON).await;
    }
    a.s.end().await;
}

/// #571: over the local channel too the gate comes first: nobody without credentials, without the
/// permission or under a deny rule has the node-facing program asked. A suspension refuses no console.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_by_the_channel_is_asked_for_only_past_the_gate() {
    let a = Served::by_channel(LONG).await;
    let s = &a.s;
    let output = format!("{CONSOLE}Output");
    let ann = s.signed("ann").await;
    let refused = async |who: &str, status: u16| {
        let asked = a.asked(Some(who)).await.map(drop);
        assert_eq!(asked.unwrap_err().as_u16(), status);
        assert_eq!(s.get(&output, who).await.0, status);
        let none = a.opened.lock().await.try_recv();
        assert!(none.is_err(), "the channel was asked: {status}");
    };
    refused("nothing", 401).await;
    refused(&ann, 403).await;
    s.e.grant(&web(), "editor", "ann").await;
    s.rule_about("quiet", json!([{"kind": "users"}])).await;
    refused(&ann, 403).await;
    s.e.no_rule("quiet").await;
    s.e.suspension_to(&org(), "stopped").await;
    a.console(Some(&ann)).await.stays_open(SOON).await;
    // Past the gate: what the played side says of an output.
    assert_eq!(s.get(&output, &ann).await.0, 503);
    a.s.end().await;
}

/// #571: a console over the local channel ends as one without it, with the same code and text, and the
/// node-facing program's side is freed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_by_the_channel_ends_with_what_let_it_in() {
    let a = Served::by_channel(LONG).await;
    let s = &a.s;
    let role = s.e.grant(&web(), "editor", "ann").await;
    for (taken, why) in [
        (Taken::DenyRule, NOT_ALLOWED),
        (Taken::SignOut, SIGNED_OUT),
        (Taken::Role, NOT_ALLOWED),
    ] {
        let ann = s.signed("ann").await;
        let mut open = a.console(Some(&ann)).await;
        open.stays_open(SOON * 4).await;
        match taken {
            Taken::DenyRule => s.rule_about("quiet", json!([{"kind": "users"}])).await,
            Taken::Role => s.e.revoke(&web(), &role).await,
            _ => s.e.delete(&key_of(&ann)).await,
        }
        assert_eq!(open.end().await, (1008, why.to_owned()), "{taken:?}");
        if matches!(taken, Taken::DenyRule) {
            s.e.no_rule("quiet").await;
        }
    }
    let mut open = a.console(None).await;
    // A loss from before the session began would not count.
    open.stays_open(SOON * 4).await;
    let lost = Err(Unconfirmed::NotLeader { leader: None });
    s.e.st.current.record(std::time::Instant::now(), &lost);
    assert_eq!(open.end().await, (1012, NO_LONGER_LEADS.to_owned()));
    a.s.end().await;
}

/// #571: so does the console of a service account's key over the channel: nothing is asked of the channel
/// for an account without a role; one with it types on the guest, until its key is removed or it is
/// disabled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_by_the_channel_ends_with_a_service_account_s_key() {
    let a = Served::by_channel(LONG).await;
    with_app(&a).await;
    a.s.e.new_key("app", "cd", 2).await;
    a.s.e.new_account("other").await;
    a.s.e.new_key("other", "ci", 3).await;
    let refused = a.asked_by_key(3).await.map(drop);
    assert_eq!(refused.unwrap_err(), StatusCode::FORBIDDEN);
    let none = a.opened.lock().await.try_recv();
    assert!(none.is_err(), "the channel was asked");

    let app = format!("{ALL}/app");
    for (key, method, uri, body) in [
        (1, "DELETE", format!("{app}/keys/ci"), json!({})),
        (2, "PATCH", app, is_disabled(true)),
    ] {
        let mut open = a.console_by_key(key).await;
        open.ws.send(Message::binary("typed")).await.unwrap();
        assert_eq!(open.typed.recv().await.unwrap(), b"typed");
        open.stays_open(SOON * 4).await;
        a.s.e.done(method, &uri, body).await;
        assert_eq!(open.end().await, (1008, SIGNED_OUT.to_owned()), "{method}");
    }
    a.s.end().await;
}

/// #571: a console that its node or its guest ended is closed for good (1000); one that the channel
/// ended with an error, or whose node-facing program stops or is gone, says to open it again (1012),
/// as neither of them ended it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_by_the_channel_says_whether_to_open_it_again() {
    let a = Served::by_channel(LONG).await;
    let mut open = [
        a.console(None).await,
        a.console(None).await,
        a.console(None).await,
    ];
    for console in &mut open {
        console.stays_open(SOON).await;
    }
    let [ended, mut failed, mut cut] = open;
    // Longer than the 4 KiB a piece may be.
    failed.guest.send(vec![0; 4 * 1024 + 1]).await.unwrap();
    assert_eq!(failed.end().await, (1012, CUT_OFF.to_owned()));
    let Open {
        mut ws,
        typed,
        guest,
    } = ended;
    drop((typed, guest));
    let close = tokio::time::timeout(Duration::from_secs(10), ws.next()).await;
    let Ok(Some(Ok(Message::Close(Some(close))))) = close else {
        panic!("no close: {close:?}");
    };
    let node_s = (1000, "closed by the node");
    assert_eq!((close.code.into(), close.reason.as_str()), node_s);

    a.stop.send(()).unwrap();
    assert_eq!(cut.end().await, (1012, CUT_OFF.to_owned()));
    a.s.end().await;

    let a = Served::by_channel(LONG).await;
    let mut cut = a.console(None).await;
    cut.stays_open(SOON).await;
    drop(a.runs);
    assert_eq!(cut.end().await, (1012, CUT_OFF.to_owned()));
    a.s.end().await;
}

/// #571: a console over the local channel whose client is silent ends after the time for that (30
/// minutes: `the_times_of_a_session_are_pinned`), whatever its guest writes; what it says, a ping too,
/// begins the time again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_console_by_the_channel_ends_without_input() {
    let idle = Duration::from_secs(2);
    let a = Served::by_channel(idle).await;
    let mut open = a.console(None).await;
    let from = Instant::now();
    while from.elapsed() < idle * 2 {
        open.ws.send(Message::Ping(vec![].into())).await.unwrap();
        tokio::time::sleep(idle / 8).await;
    }
    open.ws.send(Message::binary("last")).await.unwrap();
    assert_eq!(open.typed.recv().await.unwrap(), b"last");
    let guest = open.guest.clone();
    tokio::spawn(async move {
        while guest.send(b"shown".to_vec()).await.is_ok() {
            tokio::time::sleep(idle / 40).await;
        }
    });
    let mut last_shown = from;
    let closed = async {
        loop {
            match open.ws.next().await.unwrap().unwrap() {
                Message::Pong(_) => {}
                Message::Binary(b) => {
                    assert_eq!(&b[..], b"shown");
                    last_shown = Instant::now();
                }
                Message::Close(Some(end)) => break (end.code.into(), end.reason.to_string()),
                m => panic!("{m:?}"),
            }
        }
    };
    let closed = tokio::time::timeout(idle * 5, closed).await;
    assert_eq!(closed, Ok((1000u16, "idle".to_owned())));
    assert!(from.elapsed() >= idle * 3);
    assert!(last_shown.elapsed() < idle / 2, "the guest was silent");
    open.released().await;
    a.s.end().await;
}

/// The log says once who opened a console, by which session, and not again at each check of it. On one
/// thread: the lines are of the thread that asks.
#[tokio::test]
async fn the_log_says_once_who_opened_a_console() {
    let a = Served::new(SOON, LONG).await;
    a.s.e.grant(&web(), "editor", "ann").await;
    let ann = a.s.signed("ann").await;
    let id = torngat_pki::SessionToken::parse(&ann).unwrap();
    let id = id.id().id();
    let (_set, lines) = crate::places::tests::logged("a request was allowed");
    let before = a.cut.asked.load(Ordering::SeqCst);
    let mut open = a.console(Some(&ann)).await;
    open.stays_open(SOON * 4).await;
    assert!(a.cut.asked.load(Ordering::SeqCst) >= before + 3);
    let lines = lines();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let want = format!("session=\"{id}\" method=GET path={CONSOLE}");
    assert!(lines[0].ends_with(&want), "{lines:?}");
    a.s.end().await;
}

/// The same path ends the console of an administrator's key that was taken off the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_with_its_key() {
    let a = Served::new(SOON, LONG).await;
    let mut open = a.console(None).await;
    open.stays_open(SOON * 4).await;
    a.key_replaced().await;
    assert_eq!(open.end().await, (1008, SIGNED_OUT.to_owned()));
    a.s.end().await;
}

/// So does the console of who had the project from a role on its folder, when the project is moved out of it,
/// or a folder that it is in is. One that the role still reaches after the move goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_as_its_project_is_moved_away() {
    for (moved, to, ends) in [
        ("projects/web", json!(null), true),
        ("folders/team", json!(null), true),
        ("projects/web", json!("eng"), false),
    ] {
        let a = Served::new(SOON, LONG).await;
        let e = &a.s.e;
        for new in ["eng", "team&parent=eng"] {
            let new = format!("/v1/orgs/acme/folders?folder_id={new}");
            e.done("POST", &new, json!({"spec": {}})).await;
        }
        let web = "/v1/orgs/acme/projects/web:move";
        e.done("POST", web, json!({"parent": "team"})).await;
        let given = give("editor", "user", "ann");
        e.done("POST", "/v1/orgs/acme/folders/eng/roleBindings", given)
            .await;
        let ann = a.s.signed("ann").await;
        let mut open = a.console(Some(&ann)).await;
        open.stays_open(SOON * 4).await;
        let uri = format!("/v1/orgs/acme/{moved}:move");
        e.done("POST", &uri, json!({ "parent": to })).await;
        match ends {
            true => assert_eq!(open.end().await, (1008, NOT_ALLOWED.to_owned()), "{moved}"),
            false => open.stays_open(SOON * 4).await,
        }
        a.s.end().await;
    }
}

/// Makes the service account `app` with the key number 1 and the role `editor` on the project. The path
/// of that role is returned.
async fn with_app(a: &Served) -> String {
    a.s.e.new_account("app").await;
    a.s.e.new_key("app", "ci", 1).await;
    let made = a.s.e.done("POST", WEB, acme_s("editor", "app")).await;
    format!("{WEB}/{}", made["metadata"]["uid"].as_str().unwrap())
}

/// E18: so does the console of a service account's key: when the key is removed, when its account is
/// disabled, with the role it was given, and at the key's own end, not at the check after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_with_a_service_account_s_key() {
    let app = format!("{ALL}/app");
    let ci = format!("{app}/keys/ci");
    for (method, uri, body, why) in [
        ("DELETE", Some(ci), json!({}), SIGNED_OUT),
        ("PATCH", Some(app), is_disabled(true), SIGNED_OUT),
        ("DELETE", None, json!({}), NOT_ALLOWED),
    ] {
        let a = Served::new(SOON, LONG).await;
        let role = with_app(&a).await;
        let mut open = a.console_by_key(1).await;
        open.stays_open(SOON * 4).await;
        let uri = uri.unwrap_or(role);
        a.s.e.done(method, &uri, body).await;
        assert_eq!(open.end().await, (1008, why.to_owned()), "{method} {uri}");
        a.s.end().await;
    }
    // Nor does it go on for another account, whose the key is at the next look: one with the role too.
    let a = Served::new(SOON, LONG).await;
    with_app(&a).await;
    a.s.e.new_account("other").await;
    a.s.e.done("POST", WEB, acme_s("editor", "other")).await;
    let mut open = a.console_by_key(1).await;
    open.stays_open(SOON * 4).await;
    let other = a.s.e.uid_of_account("other").await;
    a.s.change_key(1, |r| {
        (r["account"], r["account_uid"]) = (json!("other"), json!(other));
    })
    .await;
    assert_eq!(open.end().await, (1008, SIGNED_OUT.to_owned()));
    a.s.end().await;

    let a = Served::new(LONG, LONG).await;
    with_app(&a).await;
    let ends = now() + Duration::from_secs(6);
    a.s.key_ends(1, ends).await;
    let mut open = a.console_by_key(1).await;
    assert_eq!(open.end().await, (1008, SIGNED_OUT.to_owned()));
    let late = (now() - ends).whole_seconds();
    assert!(now() >= ends && late <= 2, "{late}");
    a.s.end().await;
}

/// S-R27: an open console goes on while its caller's address is in the ranges of the account, and ends at
/// the look after they are set to others.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_as_its_address_is_taken_out() {
    let app = format!("{ALL}/app");
    let a = Served::new(SOON, LONG).await;
    with_app(&a).await;
    let ranges = async |range: &str| {
        let read = a.s.e.done("GET", &app, json!({})).await;
        let spec = json!({"usable_from": {"addresses": [range]}});
        let body = json!({"etag": read["metadata"]["etag"], "spec": spec});
        a.s.e.done("PATCH", &app, body).await;
    };
    let mut open = a.console_by_key(1).await;
    ranges("127.0.0.0/8").await;
    open.stays_open(SOON * 4).await;
    ranges("192.0.2.0/24").await;
    assert_eq!(open.end().await, (1008, SIGNED_OUT.to_owned()));
    let refused = a.asked_by_key(1).await.err();
    assert_eq!(refused, Some(StatusCode::UNAUTHORIZED));
    a.s.end().await;
}

/// A console ends when the session it was opened with does, not at the check after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_at_its_session_s_end() {
    let a = Served::new(LONG, LONG).await;
    a.s.e.grant(&web(), "editor", "ann").await;
    let ends = now().unix_timestamp() + 6;
    let ann = a.s.exchanged(&a.s.token_with(json!({"exp": ends}))).await;
    let mut open = a.console(Some(&ann)).await;
    assert_eq!(open.end().await, (1008, SIGNED_OUT.to_owned()));
    let late = now().unix_timestamp() - ends;
    assert!((0..=2).contains(&late), "{late}");
    a.s.end().await;
}

/// A store that does not answer ends no console before the time for that is over, counted from the last
/// good check; then it ends, and the text says to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_outlives_a_store_that_does_not_answer_for_a_time() {
    let unchecked = Duration::from_secs(3);
    let a = Served::new(SOON, unchecked).await;
    a.s.e.grant(&web(), "editor", "ann").await;
    let ann = a.s.signed("ann").await;
    let mut open = a.console(Some(&ann)).await;
    for _ in 0..2 {
        a.cut.off(true);
        open.stays_open(unchecked / 2).await;
        a.cut.off(false);
        open.stays_open(SOON * 4).await;
    }
    a.cut.off(true);
    let from = Instant::now();
    assert_eq!(open.end().await, (1013, NOT_CHECKED.to_owned()));
    let after = from.elapsed();
    assert!(after > unchecked - SOON * 4, "{after:?}");
    a.s.end().await;
}

/// The same where it is the decision that has no answer, an administrator's key's too, or no place for
/// its read: the console stays, and the next answer counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_stays_until_its_decision_is_answered() {
    for no_place in [false, true] {
        let a = Served::new(SOON, LONG).await;
        a.s.e.grant(&web(), "editor", "ann").await;
        let ann = a.s.signed("ann").await;
        let mut open = [a.console(Some(&ann)).await, a.console(None).await];
        let loads = &a.s.e.st.loads;
        let mut taken = Vec::new();
        if no_place {
            for (places, all) in [(&loads.sets, SETS), (&loads.key_sets, KEY_SETS)] {
                let all = u32::try_from(all).unwrap();
                taken.push(places.acquire_many(all).await.unwrap());
            }
        } else {
            a.cut.off(true);
        }
        // One wait for a place is over by then.
        tokio::time::sleep(LOAD_WITHIN + SOON * 4).await;
        for console in &mut open {
            console.stays_open(SOON).await;
        }
        drop(taken);
        a.cut.off(false);
        for console in &mut open {
            console.stays_open(SOON * 4).await;
        }
        a.s.e.delete(&key_of(&ann)).await;
        a.key_replaced().await;
        for mut console in open {
            assert_eq!(console.end().await, (1008, SIGNED_OUT.to_owned()));
        }
        a.s.end().await;
    }
}

/// The same where it is a condition that has no answer, of the role that opened it: once it says that it
/// is false, the console ends at the next check, and while it says nothing not before its time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_with_the_condition_that_let_it_in() {
    for ends_by in [Some(false), None] {
        let unchecked = Duration::from_secs(3);
        let mut a = Served::new(SOON, unchecked).await;
        let says = Says::new();
        let program = {
            let says = says.clone();
            a.s.e.judged_by(move |r| says.of(r))
        };
        let app = with_consoles(&a.s);
        let nobody = axum::Extension(testing::proved(None));
        a.at[0] = serve(app.layer(nobody), &a.from).await;
        a.s.e.grant_under(&web(), "editor", "ann", cond("x")).await;
        let ann = a.s.signed("ann").await;
        let mut open = a.console(Some(&ann)).await;
        open.stays_open(SOON * 4).await;
        assert!(program.asked().len() > 1, "each check asks");
        says.now(None);
        open.stays_open(unchecked / 2).await;
        says.now(Some(true));
        open.stays_open(SOON * 4).await;
        says.now(ends_by);
        let end = match ends_by {
            Some(_) => (1008, NOT_ALLOWED.to_owned()),
            None => (1013, NOT_CHECKED.to_owned()),
        };
        assert_eq!(open.end().await, end);
        a.s.end().await;
    }
}

/// The same where the list of the administrators' keys cannot be read: a store that has stopped.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_outlives_a_list_of_keys_that_cannot_be_read_for_a_time() {
    let unchecked = Duration::from_secs(3);
    let a = Served::new(SOON, unchecked).await;
    let mut open = a.console(None).await;
    a.s.e.store.shutdown().await.unwrap();
    open.stays_open(unchecked / 2).await;
    assert_eq!(open.end().await, (1013, NOT_CHECKED.to_owned()));
}

/// After a check without an answer the next ones come soon, and after an answer as rarely as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_is_soon_checked_again_when_there_was_no_answer() {
    let check = Duration::from_secs(4);
    let a = Served::with(check, SOON, LONG).await;
    a.s.e.grant(&web(), "editor", "ann").await;
    let ann = a.s.signed("ann").await;
    let _open = a.console(Some(&ann)).await;
    a.cut.off(true);
    let soon = tokio::time::timeout(check * 2, a.cut.until_asked(1)).await;
    soon.unwrap();
    let soon = tokio::time::timeout(check / 2, a.cut.until_asked(3)).await;
    soon.unwrap();
    a.cut.off(false);
    // The session, then what the decision needs.
    let answered = tokio::time::timeout(check / 2, a.cut.until_asked(2)).await;
    answered.unwrap();
    let next = tokio::time::timeout(check / 2, a.cut.until_asked(1)).await;
    assert!(next.is_err(), "checked again too soon");
    a.s.end().await;
}

/// A controller that no longer leads ends its consoles at once, with the code that says to open them
/// again, also while their checks have no answer: the time for that is not for a change of leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_with_the_lead_while_its_checks_have_no_answer() {
    let a = Served::new(SOON, LONG).await;
    let mut open = a.console(None).await;
    a.cut.off(true);
    open.stays_open(SOON * 4).await;
    let lost = Err(Unconfirmed::NotLeader { leader: None });
    a.s.e.st.current.record(std::time::Instant::now(), &lost);
    let end = tokio::time::timeout(Duration::from_secs(5), open.end()).await;
    assert_eq!(end, Ok((1012, NO_LONGER_LEADS.to_owned())));
    a.s.end().await;
}

/// A client that reads nothing keeps nothing: the node's side is freed as soon as the console is taken
/// away, long before a send to the client is given up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_that_is_not_read_ends_with_what_let_it_in() {
    let a = Served::new(SOON, LONG).await;
    a.s.e.grant(&web(), "editor", "ann").await;
    let ann = a.s.signed("ann").await;
    let mut open = a.console(Some(&ann)).await;
    // Until the sockets, and the way to them, are full.
    let full = Duration::from_secs(1);
    let piece = || vec![b'x'; 64 << 10];
    while open.guest.send_timeout(piece(), full).await.is_ok() {}
    assert!(!open.guest.is_closed(), "it ended before");
    a.s.e.delete(&key_of(&ann)).await;
    open.released().await;
    let why = async { a.ended.lock().await.recv().await };
    let why = tokio::time::timeout(Duration::from_secs(10), why).await;
    assert_eq!(why, Ok(Some(SIGNED_OUT)));
    a.s.end().await;
}

/// A client that closes its console is answered with its own close, code and text or neither, and then
/// the connection ends: with the node's side here, and over the local channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_closes_its_console_is_answered() {
    let leaves = CloseFrame {
        code: 1001.into(),
        reason: "leaving".into(),
    };
    for a in [
        Served::new(SOON, LONG).await,
        Served::by_channel(LONG).await,
    ] {
        for close in [Some(leaves.clone()), None] {
            let mut open = a.console(None).await;
            open.ws.send(Message::Close(close.clone())).await.unwrap();
            let rest = async { [open.ws.next().await, open.ws.next().await] };
            let rest = tokio::time::timeout(Duration::from_secs(10), rest).await;
            let Ok([Some(Ok(Message::Close(answer))), None]) = rest else {
                panic!("no answer to {close:?}: {rest:?}");
            };
            assert_eq!(answer, close);
            open.released().await;
        }
        a.s.end().await;
    }
}

/// A client that closes its console and reads nothing does not hold it: it ends once the time for the
/// answer is over, not that for a send (30 s).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_closes_and_does_not_read_holds_nothing() {
    let a = Served::new(SOON, LONG).await;
    let mut open = a.console(None).await;
    // Until the sockets, and the way to them, are full.
    let full = Duration::from_secs(1);
    let piece = || vec![b'x'; 64 << 10];
    while open.guest.send_timeout(piece(), full).await.is_ok() {}
    assert!(!open.guest.is_closed(), "it ended before");
    open.ws.send(Message::Close(None)).await.unwrap();
    open.released().await;
    let why = async { a.ended.lock().await.recv().await };
    let why = tokio::time::timeout(Duration::from_secs(10), why).await;
    assert_eq!(why, Ok(Some("closed by the client")));
    a.s.end().await;
}

/// The checks of open consoles are no guesses: however many end refused, their address is not held
/// back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_end_of_an_open_console_costs_its_address_nothing() {
    let a = Served::new(SOON, LONG).await;
    a.s.e.grant(&web(), "editor", "ann").await;
    let (ann, other) = (a.s.signed("ann").await, a.s.signed("ann").await);
    let mut open = Vec::new();
    for _ in 0..=crate::auth::MAX_REFUSALS {
        open.push(a.console(Some(&ann)).await);
    }
    a.s.e.delete(&key_of(&ann)).await;
    for mut console in open {
        assert_eq!(console.end().await, (1008, SIGNED_OUT.to_owned()));
    }
    let mut asks = request("GET", WHOAMI, &other, json!(null));
    asks.extensions_mut().insert(a.from.clone());
    assert_eq!(a.s.send(asks).await.0, 200);
    a.s.end().await;
}

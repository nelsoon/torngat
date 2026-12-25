//! An open console ends with what let it in (`crate::console`): its caller is checked again while it
//! is open.
#![allow(clippy::panic)]

use std::sync::atomic::AtomicBool;

use futures_util::StreamExt;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::{self, Message};

use super::session::key_of;
use super::*;
use crate::console::{ConsoleError, Consoles, NOT_ALLOWED, NOT_CHECKED, SIGNED_OUT, Session};

const CONSOLE: &str = "/v1/orgs/acme/projects/web/instances/vm-1/console";
/// Longer than any test here takes.
const LONG: Duration = Duration::from_secs(3600);
const SOON: Duration = Duration::from_millis(200);

/// The reads of a store, until they are cut off.
struct Cut(Store, AtomicBool);

impl ReadIndexed for Cut {
    fn apply_read_index(&self, _: Instant) -> Answer<'_, u64> {
        Box::pin(async { Err("not asked here".into()) })
    }

    fn read_set(&self, set: ReadSet, _: Instant) -> Answer<'_, SetRead> {
        Box::pin(async move {
            if self.1.load(Ordering::SeqCst) {
                return Err("no answer".into());
            }
            Ok(self.0.read_set(&set).await?)
        })
    }
}

/// The API with the instance `vm-1`, on a socket: the node's side of its consoles is given out as each
/// is opened.
struct Served {
    s: SignedIn,
    cut: Arc<Cut>,
    from: Limited,
    opened: tokio::sync::Mutex<mpsc::UnboundedReceiver<mpsc::Receiver<Vec<u8>>>>,
    /// Where people are served, and where the administrator's key is.
    at: [std::net::SocketAddr; 2],
}

/// An open console: the client's side, and what arrives at the node.
struct Open {
    ws: tokio_tungstenite::WebSocketStream<tokio::net::TcpStream>,
    typed: mpsc::Receiver<Vec<u8>>,
}

impl Served {
    async fn new(check: Duration, unchecked: Duration) -> Self {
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
        let consoles = Consoles::new(
            |_, _, _| async { Err(ConsoleError::Unreachable) },
            move |_, _, _| {
                let (input, typed) = mpsc::channel(16);
                let (guest, output) = mpsc::channel(16);
                open.send(typed).unwrap();
                // The guest writes nothing, and its side stays until the console is over.
                tokio::spawn(async move { guest.closed().await });
                async { Ok(Session { input, output }) }
            },
        );
        s.e.st.consoles = consoles.with_checks(check, unchecked);
        let cut = Arc::new(Cut(s.e.store.clone(), AtomicBool::new(false)));
        s.e.st.seam = s.e.st.seam.clone().with_read_index(cut.clone());
        // Not on the customers' own handle, which reads no node: a console does, until the node-facing
        // side does it (#571).
        s.app = crate::customers_router(s.e.st.clone(), s.keys.clone());
        let from = an_address();
        let mut at = Vec::new();
        for key in [testing::proved(None), testing::admin()] {
            let app = (s.app.clone())
                .layer(axum::Extension(Listener::Network))
                .layer(axum::Extension(from.clone()))
                .layer(axum::Extension(key));
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            at.push(listener.local_addr().unwrap());
            tokio::spawn(axum::serve(listener, app).into_future());
        }
        Self {
            s,
            cut,
            from,
            opened: tokio::sync::Mutex::new(opened),
            at: [at[0], at[1]],
        }
    }

    /// The console, opened with the session `text`, or with the administrator's key.
    async fn console(&self, text: Option<&str>) -> Open {
        let at = self.at[usize::from(text.is_none())];
        let mut req = format!("ws://{at}{CONSOLE}").into_client_request().unwrap();
        if let Some(text) = text {
            let bearer = format!("Bearer {text}").parse().unwrap();
            req.headers_mut().insert("authorization", bearer);
        }
        let tcp = tokio::net::TcpStream::connect(at).await.unwrap();
        let ws = match tokio_tungstenite::client_async(req, tcp).await {
            Ok((ws, _)) => ws,
            Err(tungstenite::Error::Http(r)) => panic!("{}", r.status()),
            Err(e) => panic!("{e}"),
        };
        let typed = self.opened.lock().await.recv().await.unwrap();
        Open { ws, typed }
    }
}

impl Open {
    /// The code and the text of its end, which the node is told too, within ten seconds.
    async fn end(&mut self) -> (u16, String) {
        let end = tokio::time::timeout(Duration::from_secs(10), self.ws.next()).await;
        let Ok(Some(Ok(Message::Close(Some(end))))) = end else {
            panic!("no close: {end:?}");
        };
        let released = tokio::time::timeout(Duration::from_secs(10), self.typed.recv()).await;
        assert_eq!(released, Ok(None));
        (end.code.into(), end.reason.to_string())
    }

    async fn stays_open(&mut self, time: Duration) {
        let end = tokio::time::timeout(time, self.ws.next()).await;
        assert!(end.is_err(), "{end:?}");
    }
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

/// The same path ends the console of an administrator's key that was taken off the list.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_open_console_ends_with_its_key() {
    let a = Served::new(SOON, LONG).await;
    let mut open = a.console(None).await;
    open.stays_open(SOON * 4).await;
    let another = torngat_pki::admin::AdminFingerprint([9; 32]);
    let keys = crate::admin_keys::AdminKeys::one(Name::new("other").unwrap(), another);
    testing::write_keys(&a.s.e.store, &keys).await;
    assert_eq!(open.end().await, (1008, SIGNED_OUT.to_owned()));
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
    let cut = |off| a.cut.1.store(off, Ordering::SeqCst);
    for _ in 0..2 {
        cut(true);
        open.stays_open(unchecked / 2).await;
        cut(false);
        open.stays_open(SOON * 4).await;
    }
    cut(true);
    let from = Instant::now();
    assert_eq!(open.end().await, (1013, NOT_CHECKED.to_owned()));
    let after = from.elapsed();
    assert!(after > unchecked - SOON * 4, "{after:?}");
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

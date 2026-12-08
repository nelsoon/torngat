//! The API on every controller (spec "follow the leader", PR 8a, edge cases of 5.6): three
//! controllers, voters of one store on the in-process Raft network, each serving the API over TLS
//! on its own loopback address at the same port, as `torngatd run` serves it. A controller that
//! does not lead authenticates the caller from its own copy, then sends the administrator to the
//! leader (`307`), or answers `503` when no leader is known; it never acts or writes for the
//! leader, and no other caller learns where a controller is. Waits are bounded and on conditions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, LazyLock};
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use torngat_apiserver::routes::{Group, Verb};
use torngat_apiserver::{Listener, serve_tls, testing};
use torngat_members::leader::{Leader, Records};
use torngat_pki::{Ca, ServerRole};
use torngat_store::testnet::TestNet;
use torngat_store::{Node, NodeId, Store};

const TOKENS: &str = "/v1/platform/joinTokens";

fn ip(id: NodeId) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(127, 0, 0, id as u8))
}

/// The peer address member `id`'s record holds.
fn peer(id: NodeId) -> SocketAddr {
    SocketAddr::new(ip(id), 7444)
}

/// Where member `id` is found: its name and peer address, as the peer roster gives them.
fn records() -> Records {
    Arc::new(|id| Some((torngat_api::Name::new(format!("m{id}")).unwrap(), peer(id))))
}

/// The administrator's key file.
fn admin() -> Option<&'static str> {
    Some(&testing::admin_key().0)
}

/// A key file of a key the store does not hold.
static OTHER: LazyLock<String> = LazyLock::new(|| {
    torngat_pki::admin::new_admin_key("other")
        .unwrap()
        .0
        .to_string()
});

fn other() -> Option<&'static str> {
    Some(&OTHER)
}

/// An answer, as read off the connection.
#[derive(Debug)]
struct Answer {
    status: u16,
    /// The status line and the headers, as sent.
    head: String,
    body: Vec<u8>,
}

impl Answer {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.split("\r\n").skip(1).find_map(|l| {
            let (n, v) = l.split_once(':')?;
            n.eq_ignore_ascii_case(name).then(|| v.trim())
        })
    }

    fn json(&self) -> Value {
        serde_json::from_slice(&self.body).unwrap_or_else(|_| {
            panic!(
                "not JSON: {} {}",
                self.head,
                String::from_utf8_lossy(&self.body)
            )
        })
    }

    /// The whole answer, as text.
    fn text(&self) -> String {
        format!(
            "{}\r\n\r\n{}",
            self.head,
            String::from_utf8_lossy(&self.body)
        )
    }
}

struct Member {
    store: Store,
    dir: TempDir,
}

/// Three controllers `m1..m3` (Raft ids 1..3), all voters, their API at `127.0.0.<id>:port`.
struct Three {
    net: TestNet,
    ca: Ca,
    port: u16,
    members: BTreeMap<NodeId, Member>,
}

/// Binds `127.0.0.1..3` at one port, free on all three.
async fn fronts() -> (u16, BTreeMap<NodeId, tokio::net::TcpListener>) {
    'again: loop {
        let first = tokio::net::TcpListener::bind(SocketAddr::new(ip(1), 0))
            .await
            .unwrap();
        let port = first.local_addr().unwrap().port();
        let mut all = BTreeMap::from([(1, first)]);
        for id in [2, 3] {
            match tokio::net::TcpListener::bind(SocketAddr::new(ip(id), port)).await {
                Ok(l) => {
                    all.insert(id, l);
                }
                Err(_) => continue 'again,
            }
        }
        return (port, all);
    }
}

impl Three {
    /// The cluster, each controller's API on `listener`, the administrator's key written.
    async fn form(listener: Listener) -> Self {
        let net = TestNet::default();
        let ca = Ca::generate().unwrap();
        let api = ca.issue_server(ServerRole::Api).unwrap();
        let config = testing::server_config(&api.chain_pem, &api.key_pem.unwrap());
        let (port, fronts) = fronts().await;
        let mut members = BTreeMap::new();
        for id in 1..=3 {
            let dir = TempDir::new().unwrap();
            let store = Store::open(
                dir.path(),
                id,
                torngat_store::default_config(),
                net.factory(id),
            )
            .await
            .unwrap();
            net.register(id, store.raft().clone());
            members.insert(id, Member { store, dir });
        }
        members[&1]
            .store
            .initialize((1..=3).map(|id| (id, Node::default())).collect())
            .await
            .unwrap();
        for (m, front) in members.values().zip(fronts.into_values()) {
            let mut state = testing::state(&m.store, m.dir.path());
            state.leader = Leader::new(m.store.clone(), records()).with_ports(7443, port);
            let acceptor = tokio_rustls::TlsAcceptor::from(config.clone());
            let incoming = futures_util::stream::unfold((front, acceptor), |(l, a)| async move {
                let (tcp, _) = l.accept().await.ok()?;
                let tls = a.accept(tcp).await;
                Some((tls, (l, a)))
            });
            tokio::spawn(serve_tls(incoming, state, listener));
        }
        let three = Self {
            net,
            ca,
            port,
            members,
        };
        // At the leader, again while leadership moves.
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let leader = three.leader().await;
            let written = leader
                .put(
                    torngat_apiserver::admin_keys::admin_keys_key().unwrap(),
                    torngat_apiserver::admin_keys::AdminKeys::one(
                        torngat_api::Name::new("test").unwrap(),
                        testing::admin_key().1,
                    )
                    .encode()
                    .unwrap(),
                    torngat_store::Precondition::None,
                )
                .await;
            match written {
                Ok(revision) => {
                    three.applied_everywhere(revision).await;
                    return three;
                }
                Err(e) => {
                    assert!(Instant::now() < deadline, "{e}");
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
            }
        }
    }

    /// Waits until every member has applied `revision`.
    async fn applied_everywhere(&self, revision: u64) {
        for m in self.members.values() {
            m.store
                .raft()
                .wait(Some(Duration::from_secs(20)))
                .applied_index_at_least(Some(revision), "applied")
                .await
                .unwrap();
        }
    }

    fn store(&self, id: NodeId) -> &Store {
        &self.members[&id].store
    }

    /// The API of member `id`.
    fn api(&self, id: NodeId) -> SocketAddr {
        SocketAddr::new(ip(id), self.port)
    }

    /// The id of the member that takes itself for the leader, once there is one (within 20 s),
    /// and that every other member names as such.
    async fn leader_id(&self) -> NodeId {
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            if let Some((id, _)) = self.members.iter().find(|(_, m)| m.store.believes_leader())
                && self
                    .members
                    .values()
                    .all(|m| m.store.known_leader() == Some(*id))
            {
                return *id;
            }
            assert!(Instant::now() < deadline, "no leader");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    async fn leader(&self) -> Store {
        let id = self.leader_id().await;
        self.store(id).clone()
    }

    /// The other members than `id`.
    fn others(&self, id: NodeId) -> Vec<NodeId> {
        self.members.keys().copied().filter(|m| *m != id).collect()
    }

    /// Sends `method path` with `body` to the API at `to`, on a new connection made with the key
    /// file `key` (none: no client certificate); the answer.
    async fn call(
        &self,
        to: SocketAddr,
        key: Option<&str>,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> Answer {
        let body = body.map(Value::to_string).unwrap_or_default();
        let head = format!(
            "{method} {path} HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let mut c = self.connect(to, key).await;
        c.write_all(head.as_bytes()).await.unwrap();
        c.write_all(body.as_bytes()).await.unwrap();
        read_answer(&mut c).await
    }

    async fn connect(
        &self,
        to: SocketAddr,
        key: Option<&str>,
    ) -> tokio_rustls::client::TlsStream<TcpStream> {
        let tcp = TcpStream::connect(to).await.unwrap();
        tokio_rustls::TlsConnector::from(testing::client_config(self.ca.cert_der(), key))
            .connect(ServerName::try_from(torngat_pki::API_NAME).unwrap(), tcp)
            .await
            .unwrap()
    }

    /// [`Three::call`] as the administrator from `first`, following redirects as the CLI does (at
    /// most 3, each to `https://` and the same path and query); the answer, and where it was sent.
    async fn follow(
        &self,
        first: SocketAddr,
        method: &str,
        path: &str,
        body: Option<&Value>,
    ) -> (Answer, Vec<SocketAddr>) {
        let mut at = first;
        let mut hops = Vec::new();
        for _ in 0..=3 {
            let a = self.call(at, admin(), method, path, body).await;
            if a.status != 307 {
                return (a, hops);
            }
            at = location(&a, path);
            hops.push(at);
        }
        panic!("redirected more than 3 times: {hops:?}");
    }

    /// The join tokens the store holds, read at the leader.
    async fn tokens(&self) -> usize {
        let (a, _) = self.follow(self.api(1), "GET", TOKENS, None).await;
        assert_eq!(a.status, 200, "{}", a.text());
        a.json()["items"].as_array().unwrap().len()
    }

    /// What tells a controller apart: its address, its API port, its node name.
    fn names(&self) -> Vec<String> {
        let mut names = vec![format!(":{}", self.port)];
        for id in self.members.keys() {
            names.push(ip(*id).to_string());
            names.push(format!("m{id}"));
        }
        names
    }

    async fn shutdown(self) {
        self.net.heal();
        for m in self.members.values() {
            m.store.shutdown().await.unwrap();
        }
    }
}

/// The answer read on `c` until it closes (within 10 s).
async fn read_answer(c: &mut (impl AsyncReadExt + Unpin)) -> Answer {
    let mut got = Vec::new();
    let mut b = [0u8; 4096];
    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match c.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(n) => got.extend_from_slice(&b[..n]),
            }
        }
    })
    .await
    .unwrap();
    let end = got
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .unwrap_or_else(|| panic!("no answer: {:?}", String::from_utf8_lossy(&got)));
    let head = String::from_utf8_lossy(&got[..end]).into_owned();
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| panic!("{head}"));
    Answer {
        status,
        head,
        body: got[end + 4..].to_vec(),
    }
}

/// The address a `307` sends to, checked to be `https://` and `path` again.
fn location(a: &Answer, path: &str) -> SocketAddr {
    let loc = a
        .header("location")
        .unwrap_or_else(|| panic!("a redirect without Location: {}", a.text()));
    let rest = loc
        .strip_prefix("https://")
        .unwrap_or_else(|| panic!("{loc}"));
    let at = rest.find('/').unwrap_or_else(|| panic!("{loc}"));
    assert_eq!(&rest[at..], path, "{loc}");
    rest[..at].parse().unwrap_or_else(|_| panic!("{loc}"))
}

fn token_request() -> Value {
    json!({"ttl_seconds": 3600, "description": "rack 4"})
}

/// Case 1: a write sent to a controller that does not lead is redirected before anything is done
/// there, made once by the leader, and answered as the leader answers it; the follower's store is
/// asked nothing, neither read nor written (no controller writes for another).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_write_sent_to_a_follower_is_made_by_the_leader() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    let before = three.store(follower).op_counts();

    let first = three
        .call(
            three.api(follower),
            admin(),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!(first.status, 307, "{}", first.text());
    assert_eq!(location(&first, TOKENS), three.api(leader));
    assert!(first.body.is_empty(), "{}", first.text());
    assert_eq!(
        three.store(follower).op_counts(),
        before,
        "the follower read or wrote"
    );
    assert_eq!(three.tokens().await, 0, "nothing made by the redirect");

    let (via, hops) = three
        .follow(three.api(follower), "POST", TOKENS, Some(&token_request()))
        .await;
    assert_eq!(hops, [three.api(leader)]);
    let direct = three
        .call(
            three.api(leader),
            admin(),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!((via.status, direct.status), (200, 200), "{}", via.text());
    let keys = |v: Value| v.as_object().unwrap().keys().cloned().collect::<Vec<_>>();
    assert_eq!(keys(via.json()), keys(direct.json()), "the same answer");
    assert_eq!(three.tokens().await, 2, "each request made once");
    assert_eq!(three.store(follower).op_counts().1, before.1);
    three.shutdown().await;
}

/// Case 2: a read on a follower just after a write goes to the leader and sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_on_a_follower_sees_the_write_just_made() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let [a, b] = three.others(leader)[..] else {
        panic!()
    };
    let (made, _) = three
        .follow(three.api(a), "POST", TOKENS, Some(&token_request()))
        .await;
    assert_eq!(made.status, 200, "{}", made.text());
    let name = made.json()["name"].as_str().unwrap().to_owned();
    let before = three.store(b).op_counts();
    let one = format!("{TOKENS}/{name}");
    let (read, hops) = three.follow(three.api(b), "GET", &one, None).await;
    assert_eq!(hops, [three.api(leader)]);
    assert_eq!(read.status, 200, "{}", read.text());
    assert_eq!(read.json()["name"], name.as_str());
    assert_eq!(three.store(b).op_counts(), before, "read by the leader");
    three.shutdown().await;
}

/// Case 3: the leader changes between the redirect and the request: the former leader sends the
/// administrator on to the new one, or answers `503`; the request is made at most once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_to_a_former_leader_goes_on_or_stops() {
    let three = Three::form(Listener::Network).await;
    let old = three.leader_id().await;
    let follower = three.others(old)[0];
    let first = three
        .call(
            three.api(follower),
            admin(),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!(location(&first, TOKENS), three.api(old));
    // Leadership moves before the client reaches the leader it was sent to.
    let next = three.others(old)[1];
    three
        .store(old)
        .transfer_leader(next, Duration::from_secs(10))
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while three.store(old).known_leader() == Some(old) {
        assert!(Instant::now() < deadline, "leadership did not move");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    let (a, hops) = three
        .follow(three.api(old), "POST", TOKENS, Some(&token_request()))
        .await;
    match a.status {
        200 => assert_eq!(hops.last(), Some(&three.api(three.leader_id().await))),
        503 => assert!(hops.is_empty(), "{hops:?}"),
        s => panic!("{s}: {}", a.text()),
    }
    let made = usize::from(a.status == 200);
    assert_eq!(three.tokens().await, made, "made at most once");
    three.shutdown().await;
}

/// Case 6: in an election (here a controller cut off that started one, and so knows no leader),
/// a controller answers the administrator `503` with `Retry-After: 1`, after it has checked the
/// key (any other caller is refused first); the next address of the client's list then answers.
/// The CLI's side: `crates/cli` `the_cli_moves_on_at_a_503_or_an_unreachable_address`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_leader_is_a_503_and_the_cli_moves_on() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let cut = three.others(leader)[0];
    three.net.isolate(cut);
    three
        .store(cut)
        .raft()
        .trigger()
        .elect(false)
        .await
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    while three.store(cut).known_leader().is_some() {
        assert!(Instant::now() < deadline, "still names a leader");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    for (method, path) in [("GET", "/v1/platform/nodes"), ("POST", TOKENS)] {
        let a = three
            .call(
                three.api(cut),
                admin(),
                method,
                path,
                Some(&token_request()),
            )
            .await;
        assert_eq!(a.status, 503, "{}", a.text());
        assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        assert_eq!(a.json()["error"]["status"], "UNAVAILABLE");
        assert!(a.header("location").is_none());
        for name in three.names() {
            assert!(!a.text().contains(&name), "{name}: {}", a.text());
        }
        let refused = three
            .call(three.api(cut), other(), method, path, None)
            .await;
        assert_eq!(refused.status, 401, "{}", refused.text());
    }
    // The version is this server's own: answered.
    let v = three
        .call(three.api(cut), admin(), "GET", "/v1/version", None)
        .await;
    assert_eq!(v.status, 200, "{}", v.text());
    // The client's next address.
    let (a, _) = three
        .follow(
            three.api(three.others(cut)[0]),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!(a.status, 200, "{}", a.text());
    assert_eq!(three.tokens().await, 1);
    three.shutdown().await;
}

/// Case 8: at a controller that does not lead, a caller without a certificate, or with one that is
/// not an administrator key, gets `401`: no `Location`, no controller named; past the refusal limit
/// `429`, the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_caller_that_is_not_the_administrator_learns_no_address() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    let mut statuses = Vec::new();
    for i in 0..2 * torngat_apiserver::auth::MAX_REFUSALS {
        let key = if i % 2 == 0 { None } else { other() };
        let a = three
            .call(
                three.api(follower),
                key,
                "POST",
                TOKENS,
                Some(&token_request()),
            )
            .await;
        assert!(a.header("location").is_none(), "{}", a.text());
        for name in three.names() {
            assert!(!a.text().contains(&name), "{name}: {}", a.text());
        }
        statuses.push(a.status);
    }
    let refusals = torngat_apiserver::auth::MAX_REFUSALS as usize;
    assert!(
        statuses[..refusals].iter().all(|s| *s == 401),
        "{statuses:?}"
    );
    assert!(
        statuses[refusals..].iter().all(|s| *s == 429),
        "{statuses:?}"
    );
    assert_eq!(three.tokens().await, 0);
    three.shutdown().await;
}

/// Case 9: a large body sent to a controller that does not lead (an upload's part) is answered
/// `307` before it is read: the head alone gets the answer, and nothing was asked of the store
/// there. The client sends the body again, to the leader only (case 1 for a request with a body).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_is_not_read_before_the_redirect() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    let before = three.store(follower).op_counts();
    let path = "/v1/platform/images/big/upload/parts/1";
    let mut c = three.connect(three.api(follower), admin()).await;
    // 64 MiB announced, none of it sent.
    c.write_all(
        format!(
            "PUT {path} HTTP/1.1\r\nHost: api\r\nContent-Length: {}\r\n\r\n",
            64 << 20
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let a = read_answer(&mut c).await;
    assert_eq!(a.status, 307, "{}", a.text());
    assert_eq!(location(&a, path), three.api(leader));
    assert_eq!(three.store(follower).op_counts(), before);
    three.shutdown().await;
}

/// Case 11: a controller cut off from the others sends the administrator to the leader it last
/// knew, or answers `503`; never anything else, and it does nothing itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_follower_answers_503_or_its_last_leader() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let cut = three.others(leader)[0];
    three.net.isolate(cut);
    let before = three.store(cut).op_counts();
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        let a = three
            .call(
                three.api(cut),
                admin(),
                "POST",
                TOKENS,
                Some(&token_request()),
            )
            .await;
        match a.status {
            307 => assert_eq!(location(&a, TOKENS), three.api(leader)),
            503 => assert_eq!(a.header("retry-after"), Some("1")),
            s => panic!("{s}: {}", a.text()),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(three.store(cut).op_counts(), before);
    three.shutdown().await;
}

/// A path for `route`, its segments filled in.
fn sample(path: &str) -> String {
    path.split('/')
        .map(|s| if s.starts_with('{') { "x1" } else { s })
        .collect::<Vec<_>>()
        .join("/")
}

/// Case 17: no answer to a caller that is not the administrator names a controller (its address,
/// port or node), on any route of the table, an unknown path, the leader or a follower: each is
/// refused, `401`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_answer_to_another_caller_names_a_controller() {
    // The loopback listener: no refusal limit, so that every route is answered `401`.
    let three = Three::form(Listener::Loopback).await;
    let names = three.names();
    let table = torngat_apiserver::routes::table();
    let mut requests: Vec<(String, String)> = table
        .routes()
        .iter()
        .map(|r| (r.verb.method().to_string(), sample(r.path)))
        .collect();
    requests.push(("GET".into(), "/v1/nope".into()));
    requests.push(("PUT".into(), "/v1/version".into()));
    for id in three.members.keys() {
        for (method, path) in &requests {
            for key in [None, other()] {
                let a = three.call(three.api(*id), key, method, path, None).await;
                assert_eq!(a.status, 401, "m{id} {method} {path}: {}", a.text());
                for name in &names {
                    assert!(
                        !a.text().contains(name.as_str()),
                        "m{id} {method} {path} names {name}: {}",
                        a.text()
                    );
                }
            }
        }
    }
    // The table is the router: each route there is served (the administrator, at the leader,
    // never gets "method not allowed" for one).
    let leader = three.api(three.leader_id().await);
    for r in table.routes() {
        if matches!(r.group, Group::Console | Group::Backup) {
            continue;
        }
        let a = three
            .call(
                leader,
                admin(),
                r.verb.method().as_str(),
                &sample(r.path),
                None,
            )
            .await;
        assert_ne!(a.status, 405, "{r:?}: {}", a.text());
        if r.verb == Verb::Get && r.group == Group::Version {
            assert_eq!(a.status, 200);
        }
    }
    three.shutdown().await;
}

//! The API on every controller (spec "follow the leader", PR 8a, edge cases of 5.6): three
//! controllers, voters of one store on the in-process Raft network, each serving the API over TLS
//! on its own loopback address at the same port, as `torngatd run` serves it. A controller that
//! does not lead authenticates the caller from its own copy, then sends the administrator to the
//! leader (`307`), or answers `503` when no leader is known; it never acts or writes for the
//! leader, and no other caller learns where a controller is. Waits are bounded and on conditions.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::SocketAddr;
use std::sync::LazyLock;
use std::time::Duration;

use rustls::pki_types::ServerName;
use serde_json::{Value, json};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use torngat_apiserver::routes::{Group, Side, Verb};
use torngat_apiserver::{Listener, admin_keys, testing};
use torngat_pki::admin::AdminFingerprint;

const TOKENS: &str = "/v1/platform/joinTokens";

/// The administrator's key file.
fn admin() -> Option<&'static str> {
    Some(&testing::admin_key().0)
}

/// A key file of a key the store does not hold, and its fingerprint.
static OTHER: LazyLock<(String, AdminFingerprint)> = LazyLock::new(|| {
    let (file, fp) = torngat_pki::admin::new_admin_key("other").unwrap();
    (file.to_string(), fp)
});

fn other() -> Option<&'static str> {
    Some(&OTHER.0)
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

/// Three controllers ([`testing::Three`]) and the directory of their state, with calls to their
/// APIs made on the socket.
struct Three {
    cluster: testing::Three,
    _dir: TempDir,
}

impl std::ops::Deref for Three {
    type Target = testing::Three;

    fn deref(&self) -> &testing::Three {
        &self.cluster
    }
}

impl Three {
    /// The cluster, each controller's API on `listener`, the administrator's key written.
    async fn form(listener: Listener) -> Self {
        let dir = TempDir::new().unwrap();
        Self {
            cluster: testing::Three::form(dir.path(), listener).await,
            _dir: dir,
        }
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
        // The side that listens there: a standby has the operators' alone.
        let name = if to.port() == self.port {
            torngat_pki::API_NAME
        } else {
            torngat_pki::PLATFORM_NAME
        };
        tokio_rustls::TlsConnector::from(testing::client_config(self.ca.cert_der(), key))
            .connect(ServerName::try_from(name).unwrap(), tcp)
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
        let (a, _) = self.follow(self.platform(1), "GET", TOKENS, None).await;
        assert_eq!(a.status, 200, "{}", a.text());
        a.json()["items"].as_array().unwrap().len()
    }

    /// What tells a controller apart: its address, its APIs' ports, its node name.
    fn names(&self) -> Vec<String> {
        let mut names = vec![
            format!(":{}", self.port),
            format!(":{}", self.platform_port),
        ];
        for id in self.ids() {
            names.push(testing::ip(id).to_string());
            names.push(format!("m{id}"));
        }
        names
    }

    async fn shutdown(self) {
        self.cluster.shutdown().await;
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
    // Its copy fresh, as the recorder keeps it in `torngatd run`: a copy behind catches up first
    // with a read index of the leader, which counts as a read (Q112 a).
    three.current(follower).catch_up().await.unwrap();
    let before = three.store(follower).op_counts();

    let first = three
        .call(
            three.platform(follower),
            admin(),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!(first.status, 307, "{}", first.text());
    assert_eq!(location(&first, TOKENS), three.platform(leader));
    assert!(first.body.is_empty(), "{}", first.text());
    assert_eq!(
        three.store(follower).op_counts(),
        before,
        "the follower read or wrote"
    );
    assert_eq!(three.tokens().await, 0, "nothing made by the redirect");

    let (via, hops) = three
        .follow(
            three.platform(follower),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!(hops, [three.platform(leader)]);
    let direct = three
        .call(
            three.platform(leader),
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
        .follow(three.platform(a), "POST", TOKENS, Some(&token_request()))
        .await;
    assert_eq!(made.status, 200, "{}", made.text());
    let name = made.json()["name"].as_str().unwrap().to_owned();
    // Its copy fresh, as the recorder keeps it in `torngatd run`: a copy behind catches up first
    // with a read index of the leader, which counts as a read (Q112 a).
    three.current(b).catch_up().await.unwrap();
    let before = three.store(b).op_counts();
    let one = format!("{TOKENS}/{name}");
    let (read, hops) = three.follow(three.platform(b), "GET", &one, None).await;
    assert_eq!(hops, [three.platform(leader)]);
    assert_eq!(read.status, 200, "{}", read.text());
    assert_eq!(read.json()["name"], name.as_str());
    assert_eq!(three.store(b).op_counts(), before, "read by the leader");
    // The query goes with the path.
    let page = "/v1/platform/nodes?page_size=2";
    let sent = three
        .call(three.platform(b), admin(), "GET", page, None)
        .await;
    assert_eq!(sent.status, 307, "{}", sent.text());
    assert_eq!(
        sent.header("location"),
        Some(format!("https://{}{page}", three.platform(leader)).as_str())
    );
    let (read, _) = three.follow(three.platform(b), "GET", page, None).await;
    assert_eq!(read.status, 200, "{}", read.text());
    three.shutdown().await;
}

/// #571: a controller that does not lead sends a request on to the side it came to, whatever its
/// path: the address is chosen by the listener that answers. So a path of the other side ends at
/// the leader as the unknown path it is there, on each side; a standby, which has the operators'
/// side alone, does the same. The version, the operators', each of them serves itself.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_that_does_not_lead_sends_on_to_the_same_side() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    let dir = three._dir.path().join("m4");
    let (standby, standby_at) = three
        .standby(4, &dir, testing::ip(4), Listener::Network)
        .await;
    joined(&three, &standby).await;
    let (orgs, nodes) = ("/v1/orgs/acme/projects", "/v1/platform/nodes");
    let customers = (three.api(follower), three.api(leader), orgs, nodes);
    let operators = (
        three.platform(follower),
        three.platform(leader),
        nodes,
        orgs,
    );
    let on_standby = (standby_at, three.platform(leader), nodes, orgs);
    for (at, led, own, other) in [customers, operators, on_standby] {
        let operation = "/v1/orgs/acme/projects/web/operations/x1";
        for path in [own, other, "/v1/nothing", operation] {
            let (a, hops) = three.follow(at, "GET", path, None).await;
            assert_eq!(hops, [led], "{at} {path}");
            let nobody = three.call(at, None, "GET", path, None).await;
            assert_eq!(nobody.status, 401, "{at} {path}: {}", nobody.text());
            assert!(nobody.header("location").is_none(), "{at} {path}");
            if path == other {
                let unknown = three.call(led, admin(), "GET", "/v1/nothing", None).await;
                assert_eq!((a.status, &a.body), (404, &unknown.body), "{at} {path}");
            }
        }
        let version = three.call(at, admin(), "GET", "/v1/version", None).await;
        let want = if own == orgs { 307 } else { 200 };
        assert_eq!(version.status, want, "{at}: {}", version.text());
    }
    let read = three.call(three.platform(leader), admin(), "GET", nodes, None);
    assert_eq!(read.await.status, 200, "the operators' own path is served");
    standby.shutdown().await.unwrap();
    three.shutdown().await;
}

/// Case 3: the leader changes between the redirect and the request. Until the former leader
/// knows the new one, it answers `503` with `Retry-After: 1` (nothing done; or already the
/// redirect, if it learned it meanwhile); once it knows it, it sends the administrator on to the
/// new leader, which makes the request: once, the client having sent it once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_redirect_to_a_former_leader_goes_on_or_stops() {
    let three = Three::form(Listener::Network).await;
    let old = three.leader_id().await;
    let follower = three.others(old)[0];
    let first = three
        .call(
            three.platform(follower),
            admin(),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!(location(&first, TOKENS), three.platform(old));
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
    // Before the former leader knows the new one: no leader known there, nothing done.
    while three.store(old).known_leader() != Some(next) {
        assert!(
            Instant::now() < deadline,
            "the former leader never names the new one"
        );
        let a = three
            .call(
                three.platform(old),
                admin(),
                "POST",
                TOKENS,
                Some(&token_request()),
            )
            .await;
        match a.status {
            503 => assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text()),
            // It learned the new leader between the check and the call.
            307 => assert_eq!(location(&a, TOKENS), three.platform(next)),
            s => panic!("{s}: {}", a.text()),
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(three.leader_id().await, next);
    // It knows it: sent on there, and made there.
    let (a, hops) = three
        .follow(three.platform(old), "POST", TOKENS, Some(&token_request()))
        .await;
    assert_eq!(hops, [three.platform(next)]);
    assert_eq!(a.status, 200, "{}", a.text());
    assert_eq!(three.tokens().await, 1, "made once");
    three.shutdown().await;
}

/// Case 6: in an election (here a controller cut off that started one, and so knows no leader),
/// a controller answers the administrator `503` with `Retry-After: 1`; the next address of the
/// client's list then answers. Its copy cannot catch up with a leader, so it checks no key and
/// answers every caller the same, its version and a caller without a certificate included (Q102
/// a, Q114, and the first review's fix): a member out of the quorum answers nothing.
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
                three.platform(cut),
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
            .call(three.platform(cut), other(), method, path, None)
            .await;
        assert_eq!(refused.status, 503, "{}", refused.text());
        assert_eq!(
            refused.header("retry-after"),
            Some("1"),
            "{}",
            refused.text()
        );
        assert!(refused.header("location").is_none());
        let refused = three
            .call(three.platform(cut), None, method, path, None)
            .await;
        assert_eq!(refused.status, 503, "{}", refused.text());
        assert_eq!(
            refused.header("retry-after"),
            Some("1"),
            "{}",
            refused.text()
        );
    }
    // The version too: a member cut off from the leader answers nothing (Q102 a).
    let v = three
        .call(three.platform(cut), admin(), "GET", "/v1/version", None)
        .await;
    assert_eq!(v.status, 503, "{}", v.text());
    assert_eq!(v.header("retry-after"), Some("1"), "{}", v.text());
    assert!(v.header("location").is_none(), "{}", v.text());
    // The client's next address.
    let (a, _) = three
        .follow(
            three.platform(three.others(cut)[0]),
            "POST",
            TOKENS,
            Some(&token_request()),
        )
        .await;
    assert_eq!(a.status, 200, "{}", a.text());
    assert_eq!(three.tokens().await, 1);
    three.shutdown().await;
}

/// Bounds of `Current` under which a copy made fresh stays fresh for the whole test.
const LASTING: (Duration, Duration) = (Duration::from_secs(60), Duration::from_secs(120));

impl Three {
    /// [`Three::form`], whether each controller's copy is fresh kept with [`LASTING`]'s bounds.
    async fn form_lasting(listener: Listener) -> Self {
        let dir = TempDir::new().unwrap();
        let unreachable = |_| {
            use torngat_apiserver::{ConsoleError, Consoles};
            Consoles::new(
                |_, _, _| async { Err(ConsoleError::Unreachable) },
                |_, _, _| async { Err(ConsoleError::Unreachable) },
            )
        };
        Self {
            cluster: testing::Three::form_with(dir.path(), listener, unreachable, LASTING).await,
            _dir: dir,
        }
    }
}

/// Makes the copy of `cut` (a follower) fresh, then cuts it off and makes it know no leader: it
/// starts an election it cannot win, and no other after it. Its copy is still fresh then.
async fn fresh_and_no_leader(three: &Three, cut: torngat_store::NodeId) {
    three.current(cut).catch_up().await.unwrap();
    three.net.isolate(cut);
    three
        .store(cut)
        .raft()
        .trigger()
        .elect(false)
        .await
        .unwrap();
    three.store(cut).raft().runtime_config().elect(false);
    let deadline = Instant::now() + Duration::from_secs(20);
    while three.store(cut).known_leader().is_some() {
        assert!(Instant::now() < deadline, "still names a leader");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert_eq!(
        three.current(cut).follow(),
        torngat_members::leader::Follow::Fresh
    );
}

/// Q121 (owner, 2026-12-12): a controller that knows no leader looks at no key on a route that
/// does not accept a slightly-old read (every route of this version, and an unknown path), however
/// fresh its copy: the administrator, another key and a caller without a certificate are all
/// answered `503` with `Retry-After: 1` at once (`KeyUnchecked`), its version included; no
/// `Location`, no controller named. Before, its fresh copy checked the key: `200` for the
/// version, `401` for the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_knows_no_leader_checks_no_key_however_fresh_its_copy() {
    // The loopback listener: no refusal limit, so that no answer is a `429`.
    let three = Three::form_lasting(Listener::Loopback).await;
    let leader = three.leader_id().await;
    let cut = three.others(leader)[0];
    fresh_and_no_leader(&three, cut).await;
    let names = three.names();
    let table = torngat_apiserver::routes::table();
    let mut requests: Vec<(String, String)> = [
        Group::Version,
        Group::Writes,
        Group::Reads,
        Group::Operations,
        Group::Console,
        Group::Upload,
        Group::Nodes,
        Group::Security,
        Group::Backup,
    ]
    .into_iter()
    .map(|g| {
        let r = table.routes().iter().find(|r| r.group == g).unwrap();
        (r.verb.method().to_string(), sample(r.path))
    })
    .collect();
    requests.push(("GET".into(), "/v1/nope".into()));
    requests.push(("PUT".into(), "/v1/version".into()));
    // Whichever side has the path, on both.
    let on_both = requests
        .iter()
        .flat_map(|r| [three.api(cut), three.platform(cut)].map(|at| (at, r)));
    for (at, (method, path)) in on_both {
        for key in [admin(), other(), None] {
            let a = three.call(at, key, method, path, None).await;
            let case = format!("{method} {path} {}: {}", key.is_some(), a.text());
            assert_eq!(a.status, 503, "{case}");
            assert_eq!(a.header("retry-after"), Some("1"), "{case}");
            assert_eq!(a.json()["error"]["status"], "UNAVAILABLE", "{case}");
            assert!(
                a.json()["error"]["message"]
                    .as_str()
                    .unwrap()
                    .contains("key cannot be checked"),
                "{case}"
            );
            assert!(a.header("location").is_none(), "{case}");
            for name in &names {
                assert!(!a.text().contains(name.as_str()), "{name}: {case}");
            }
        }
    }
    assert_eq!(
        three.current(cut).follow(),
        torngat_members::leader::Follow::Fresh,
        "the answers were not those of a copy behind"
    );
    three.shutdown().await;
}

/// Q121: a controller that knows no leader counts no refusal (it looked at no key): past the
/// refusal limit, another key and a caller without a certificate are still `503`, never `429`,
/// and it asks its store no read index and no write (the store's op counts, which do not count
/// reads of the copy: that no key was checked is what the `503`s, never a `401` or `429`, prove).
/// Before, its fresh copy refused them `401`, then `429`. Once a
/// leader is known again, the administrator is sent on at once, without a new read index: the
/// rule is the leader's absence, not a state that sticks.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_knows_no_leader_counts_no_refusal() {
    let three = Three::form_lasting(Listener::Network).await;
    let leader = three.leader_id().await;
    let cut = three.others(leader)[0];
    fresh_and_no_leader(&three, cut).await;
    let before = three.store(cut).op_counts();
    let limit = torngat_apiserver::auth::MAX_REFUSALS as usize;
    for key in [other(), None, admin()] {
        for i in 0..limit + 5 {
            let a = three
                .call(three.platform(cut), key, "GET", TOKENS, None)
                .await;
            assert_eq!(a.status, 503, "{} call {i}: {}", key.is_some(), a.text());
            assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        }
    }
    assert_eq!(
        three.store(cut).op_counts(),
        before,
        "no read index asked, no write"
    );
    // A leader again (not the member cut off: it starts no election).
    three.net.heal();
    let leader = three.leader_id().await;
    assert_ne!(leader, cut);
    let before = three.store(cut).op_counts();
    let a = three
        .call(three.platform(cut), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 307, "{}", a.text());
    assert_eq!(location(&a, TOKENS), three.platform(leader));
    assert_eq!(
        three.store(cut).op_counts(),
        before,
        "its copy fresh: no read index asked"
    );
    three.shutdown().await;
}

/// Q121: a full refusal count is still `429` on a controller that knows no leader: it is checked
/// first, before anything else (the same before and after the rule).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_full_refusal_count_is_429_also_with_no_leader_known() {
    let three = Three::form_lasting(Listener::Network).await;
    let leader = three.leader_id().await;
    let cut = three.others(leader)[0];
    three.current(cut).catch_up().await.unwrap();
    let limit = torngat_apiserver::auth::MAX_REFUSALS as usize;
    for i in 0..limit {
        let a = three
            .call(three.platform(cut), other(), "GET", TOKENS, None)
            .await;
        assert_eq!(a.status, 401, "call {i}: {}", a.text());
    }
    fresh_and_no_leader(&three, cut).await;
    for key in [other(), None, admin()] {
        for path in [TOKENS, "/v1/version"] {
            let a = three
                .call(three.platform(cut), key, "GET", path, None)
                .await;
            assert_eq!(a.status, 429, "{} {path}: {}", key.is_some(), a.text());
        }
    }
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
                three.platform(follower),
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

/// A key removed that a controller which does not lead has not applied, because it is cut off
/// from the leader, does not pass there: its copy cannot catch up, so it checks no key and answers
/// `503` with `Retry-After`, no address (Q102 a, Q114; before 8d it sent the administrator on with
/// `307`). The leader, which checks against the store now, refuses it, `401`. Once the removal is
/// applied there, it is refused there too.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_removed_is_not_passed_by_a_member_cut_off_from_the_leader() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let behind = three.others(leader)[0];
    // Cut off, it keeps the leader it knows (it starts no election) and applies nothing more.
    three.store(behind).raft().runtime_config().elect(false);
    three.net.isolate(behind);
    let revision = three
        .store(leader)
        .put(
            admin_keys::admin_keys_key().unwrap(),
            admin_keys::AdminKeys::one(torngat_api::Name::new("other").unwrap(), OTHER.1)
                .encode()
                .unwrap(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
    // Not applied there: its copy still holds the key, but cannot catch up, so it answers nothing.
    let a = three
        .call(three.platform(behind), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 503, "{}", a.text());
    assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
    assert!(a.header("location").is_none(), "{}", a.text());
    let a = three
        .call(three.platform(leader), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 401, "{}", a.text());
    // Applied there: refused there.
    three.net.heal();
    // Its last failure answers for a second after it ended (FOLLOW_EVERY): then it asks again.
    tokio::time::sleep(torngat_members::leader::FOLLOW_EVERY).await;
    three.applied_everywhere(revision).await;
    let a = three
        .call(three.platform(behind), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 401, "{}", a.text());
    assert!(a.header("location").is_none(), "{}", a.text());
    three.shutdown().await;
}

/// A controller cut off as a removed one is, still running, keeps its API listener but serves
/// nothing: once its copy is not fresh it answers every request `503` with `Retry-After`, the
/// version and a caller without a certificate included, with no address and no refusal counted;
/// it never serves a handler, as it does not lead. The two controllers left serve as before.
///
/// Stand-ins: the voter change keeps it in the group as a learner (`change_voters_if`), and the
/// peer transport's gate, which refuses a removed member, is stood in for by `net.isolate`. So
/// the test shows what a controller does once the leader no longer answers it, not that a
/// removal makes the leader stop answering.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_controller_cut_off_as_a_removed_one_serves_nothing() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let removed = three.others(leader)[0];
    let kept = three.others(leader).into_iter().find(|id| *id != removed);
    let store = three.store(leader);
    store
        .change_voters_if(
            [leader].into_iter().chain(kept).collect(),
            store.membership().id,
        )
        .await
        .unwrap();
    three.net.isolate(removed);
    // Its copy is fresh for a while after its last read index of the leader, then it answers 503.
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let a = three
            .call(three.platform(removed), admin(), "GET", TOKENS, None)
            .await;
        if a.status == 503 {
            break;
        }
        assert!(
            Instant::now() < deadline,
            "still {}: {}",
            a.status,
            a.text()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    for (key, method, path) in [
        (admin(), "GET", TOKENS),
        (admin(), "POST", TOKENS),
        (admin(), "GET", "/v1/version"),
        (other(), "GET", TOKENS),
        (None, "GET", "/v1/version"),
    ] {
        let body = (method == "POST").then(token_request);
        let a = three
            .call(three.platform(removed), key, method, path, body.as_ref())
            .await;
        assert_eq!(a.status, 503, "{method} {path}: {}", a.text());
        assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        assert!(a.header("location").is_none(), "{}", a.text());
    }
    assert_eq!(three.tokens().await, 0, "nothing was done there");
    let a = three
        .call(three.platform(leader), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 200, "{}", a.text());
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
    // Its copy fresh, as the recorder keeps it in `torngatd run`: a copy behind catches up first
    // with a read index of the leader, which counts as a read (Q112 a).
    three.current(follower).catch_up().await.unwrap();
    let before = three.store(follower).op_counts();
    let path = "/v1/platform/images/big/upload/parts/1";
    let mut c = three.connect(three.platform(follower), admin()).await;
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
    assert_eq!(location(&a, path), three.platform(leader));
    assert_eq!(three.store(follower).op_counts(), before);
    three.shutdown().await;
}

/// Case 11: a controller cut off from the others sends the administrator to the leader it last
/// knew while its copy is still fresh (up to 3 s after its last read index of the leader), then
/// answers `503`, as it cannot catch up (Q102 a); never anything else, and it does nothing itself.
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
                three.platform(cut),
                admin(),
                "POST",
                TOKENS,
                Some(&token_request()),
            )
            .await;
        match a.status {
            307 => assert_eq!(location(&a, TOKENS), three.platform(leader)),
            503 => assert_eq!(a.header("retry-after"), Some("1")),
            s => panic!("{s}: {}", a.text()),
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    assert_eq!(three.store(cut).op_counts(), before);
    three.shutdown().await;
}

/// #144 8d, entry 62's allowance (Q112 a): a controller that does not lead and whose copy is not
/// fresh asks its store one read index, and nothing else, for a request it sends on; a second
/// request, its copy fresh now, asks nothing. A caller without a certificate is refused `401` there
/// while it follows the leader (the `503` of a member that cannot catch up is for one that does
/// not).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_copy_behind_asks_its_store_one_read_index_to_send_on() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    assert_ne!(
        three.current(follower).follow(),
        torngat_members::leader::Follow::Fresh,
        "nothing records it here"
    );
    let before = three.store(follower).op_counts();
    let a = three
        .call(three.platform(follower), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 307, "{}", a.text());
    let after = three.store(follower).op_counts();
    assert_eq!((after.0 - before.0, after.1 - before.1), (1, 0));
    let a = three
        .call(three.platform(follower), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 307, "{}", a.text());
    assert_eq!(
        three.store(follower).op_counts(),
        after,
        "fresh: nothing asked"
    );
    let a = three
        .call(three.platform(follower), None, "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 401, "{}", a.text());
    three.shutdown().await;
}

/// #144 8d, Q113 a: a member that cannot catch up with the leader looks at no key, and takes
/// nothing from its refusal count: past the limit of refusals it still answers `503`,
/// never `429`, to the administrator and to callers without a certificate, and once it follows
/// the leader again the administrator is sent on at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_member_that_cannot_catch_up_counts_no_refusal() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let cut = three.others(leader)[0];
    // Cut off, it keeps the leader it knows (it starts no election).
    three.store(cut).raft().runtime_config().elect(false);
    three.net.isolate(cut);
    let limit = torngat_apiserver::auth::MAX_REFUSALS as usize;
    // The administrator, and callers without a certificate from the same address.
    for key in [admin(), None] {
        for i in 0..limit + 5 {
            let a = three
                .call(three.platform(cut), key, "GET", TOKENS, None)
                .await;
            assert_eq!(a.status, 503, "{key:?} call {i}: {}", a.text());
            assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        }
    }
    three.net.heal();
    // Its last failure answers for a second after it ended (FOLLOW_EVERY): then it asks again.
    tokio::time::sleep(torngat_members::leader::FOLLOW_EVERY).await;
    three.current(cut).catch_up().await.unwrap();
    let a = three
        .call(three.platform(cut), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 307, "{}", a.text());
    assert_eq!(location(&a, TOKENS), three.platform(leader));
    three.shutdown().await;
}

/// #442 (Q370 a), as the lab found it: a leader cut off from the others cannot read its store, so
/// it answers the administrator `503` (`UNAVAILABLE`, "the caller's key cannot be checked now:
/// retry", with `Retry-After`), and that is no failed authentication: past the refusal limit the
/// administrator retrying still gets `503`, never `429` (before, the eleventh request was `429`
/// for a minute). A real refusal from the same address still counts as before: a caller without
/// a certificate is refused `401` up to the limit, then the address gets `429`, the
/// administrator included.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_cut_off_leader_counts_no_refusal_for_a_key_it_cannot_check() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    // Cut off, it starts no election.
    three.store(leader).raft().runtime_config().elect(false);
    three.net.isolate(leader);
    let limit = torngat_apiserver::auth::MAX_REFUSALS as usize;
    for i in 0..limit + 2 {
        let a = three
            .call(three.platform(leader), admin(), "GET", TOKENS, None)
            .await;
        assert_eq!(a.status, 503, "call {i}: {}", a.text());
        assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        assert!(
            a.json()["error"]["message"]
                .as_str()
                .unwrap()
                .contains("key cannot be checked"),
            "call {i}: {}",
            a.text()
        );
    }
    for i in 0..limit {
        let a = three
            .call(three.platform(leader), None, "GET", TOKENS, None)
            .await;
        assert_eq!(a.status, 401, "refusal {i}: {}", a.text());
    }
    let a = three
        .call(three.platform(leader), admin(), "GET", TOKENS, None)
        .await;
    assert_eq!(a.status, 429, "{}", a.text());
    three.shutdown().await;
}

/// #144 8d, Q102 a: a standby cut off from the leader it knows answers the administrator `503` with
/// `Retry-After`, never the redirect it gives while it follows the leader: its copy cannot catch
/// up, so it checks no key. Healed, it sends the administrator on again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_cut_off_from_the_leader_answers_503() {
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let dir = three._dir.path().join("m4");
    let (standby, at) = three
        .standby(4, &dir, testing::ip(4), Listener::Network)
        .await;
    joined(&three, &standby).await;
    tokio::time::sleep(admin_keys::CACHE_MAX_AGE).await;
    let current = three.standby_current(standby.id());
    current.catch_up().await.unwrap();
    let a = three.call(at, admin(), "GET", TOKENS, None).await;
    assert_eq!(a.status, 307, "{}", a.text());
    three.net.isolate(standby.id());
    // Its copy no longer fresh.
    tokio::time::sleep(torngat_members::leader::CONFIRMED_FOR).await;
    for path in [TOKENS, "/v1/version"] {
        let a = three.call(at, admin(), "GET", path, None).await;
        assert_eq!(a.status, 503, "{path}: {}", a.text());
        assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        assert!(a.header("location").is_none(), "{}", a.text());
    }
    three.net.heal();
    // Its last failure answers for a second after it ended (FOLLOW_EVERY): then it asks again.
    tokio::time::sleep(torngat_members::leader::FOLLOW_EVERY).await;
    current.catch_up().await.unwrap();
    let a = three.call(at, admin(), "GET", TOKENS, None).await;
    assert_eq!(a.status, 307, "{}", a.text());
    assert_eq!(location(&a, TOKENS), three.platform(leader));
    standby.shutdown().await.unwrap();
    three.shutdown().await;
}

/// `standby` added to the store's group as a learner, as the leader makes a standby one, and its
/// copy caught up with what the leader had applied (the administrator's key with it).
async fn joined(three: &Three, standby: &torngat_store::Store) {
    let leader = three.leader().await;
    leader
        .raft()
        .add_learner(standby.id(), torngat_store::Node::default(), true)
        .await
        .unwrap();
    let (_, applied, _) = leader.progress();
    standby
        .raft()
        .wait(Some(Duration::from_secs(20)))
        .applied_index_at_least(Some(applied), "caught up")
        .await
        .unwrap();
}

/// #144 8c, cases 8, 9, 10 and 21: a member without the controller's services (a standby: a
/// learner of the store, serving the same router with `Runs::NoServices`). Before its copy holds
/// the administrator's key, the version and anything else are `503` with `Retry-After` (nothing
/// was done). Once it caught up: a write is answered `307` to the leader, before anything is done
/// there, and made by the leader; the standby's store is asked nothing; its version is answered
/// there; no key or another key is `401` with no `Location`. A member whose replica takes itself
/// for the leader serves nothing but its version either: `503` with `Retry-After`, nothing
/// written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_standby_sends_the_administrator_to_the_leader() {
    // The standby's copy, made fresh once below, stays fresh to the test's end: with the production
    // bound (3 s) a loaded machine took longer, and the copy caught up again, which counts as a
    // read (#139).
    let three = Three::form_lasting(Listener::Network).await;
    let leader = three.leader_id().await;
    let dir = three._dir.path().join("m4");
    let (standby, at) = three
        .standby(4, &dir, testing::ip(4), Listener::Network)
        .await;
    // Not caught up: its copy holds no administrator key yet.
    for (method, path) in [("GET", "/v1/version"), ("POST", TOKENS)] {
        let a = three.call(at, admin(), method, path, None).await;
        assert_eq!(a.status, 503, "{method} {path}: {}", a.text());
        assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        assert!(a.header("location").is_none(), "{}", a.text());
    }

    joined(&three, &standby).await;
    // Its copy read without keys is kept up to `CACHE_MAX_AGE` (a 503 counts as a refusal on the
    // network listener: no polling).
    tokio::time::sleep(admin_keys::CACHE_MAX_AGE).await;
    // Its copy fresh, as the recorder keeps it in `torngatd run`: a copy behind catches up first
    // with a read index of the leader, which counts as a read (Q112 a).
    three
        .standby_current(standby.id())
        .catch_up()
        .await
        .unwrap();
    let before = standby.op_counts();
    let first = three
        .call(at, admin(), "POST", TOKENS, Some(&token_request()))
        .await;
    assert_eq!(first.status, 307, "{}", first.text());
    assert_eq!(location(&first, TOKENS), three.platform(leader));
    assert!(first.body.is_empty(), "{}", first.text());
    assert_eq!(standby.op_counts(), before, "the standby read or wrote");
    assert_eq!(three.tokens().await, 0, "nothing made by the redirect");
    let (made, hops) = three
        .follow(at, "POST", TOKENS, Some(&token_request()))
        .await;
    assert_eq!(made.status, 200, "{}", made.text());
    assert_eq!(hops, [three.platform(leader)]);
    assert_eq!(three.tokens().await, 1, "made once, by the leader");
    let v = three.call(at, admin(), "GET", "/v1/version", None).await;
    assert_eq!(v.status, 200, "{}", v.text());
    assert!(v.header("location").is_none());
    for key in [None, other()] {
        let a = three
            .call(at, key, "POST", TOKENS, Some(&token_request()))
            .await;
        assert_eq!(a.status, 401, "{}", a.text());
        assert!(a.header("location").is_none(), "{}", a.text());
    }
    assert_eq!(standby.op_counts(), before, "the standby read or wrote");

    // A member whose replica takes itself for the leader (a store that leads alone, with the
    // administrator's key) and runs no services: only its version.
    let alone_dir = three._dir.path().join("alone");
    std::fs::create_dir_all(&alone_dir).unwrap();
    let alone = testing::open_store(&alone_dir).await;
    assert!(alone.believes_leader());
    let alone_at = three
        .serve_without_services(&alone, &alone_dir, testing::ip(5), Listener::Network)
        .await;
    let before = alone.op_counts();
    for (method, path) in [("POST", TOKENS), ("GET", TOKENS), ("GET", "/v1/nope")] {
        let a = three
            .call(alone_at, admin(), method, path, Some(&token_request()))
            .await;
        assert_eq!(a.status, 503, "{method} {path}: {}", a.text());
        assert_eq!(a.header("retry-after"), Some("1"), "{}", a.text());
        assert!(a.header("location").is_none(), "{}", a.text());
    }
    assert_eq!(alone.op_counts().1, before.1, "written");
    let v = three
        .call(alone_at, admin(), "GET", "/v1/version", None)
        .await;
    assert_eq!(v.status, 200, "{}", v.text());
    alone.shutdown().await.unwrap();
    standby.shutdown().await.unwrap();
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
    // Whichever side has the path, on both.
    for (id, on) in three
        .ids()
        .into_iter()
        .flat_map(|id| [(id, three.api(id)), (id, three.platform(id))])
    {
        for (method, path) in &requests {
            for key in [None, other()] {
                let a = three.call(on, key, method, path, None).await;
                assert_eq!(a.status, 401, "m{id} {method} {path}: {}", a.text());
                assert!(
                    a.header("location").is_none(),
                    "m{id} {method} {path}: {}",
                    a.text()
                );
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
    // A console session (PR 8b, case 24): the WebSocket handshake itself, at the leader and at a
    // controller that does not lead, is refused the same way, before any upgrade.
    for id in three.ids() {
        for key in [None, other()] {
            let mut c = three.connect(three.api(id), key).await;
            let head = format!(
                "GET {} HTTP/1.1\r\nHost: api\r\nConnection: Upgrade, close\r\n\
                 Upgrade: websocket\r\nSec-WebSocket-Version: 13\r\n\
                 Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n",
                "/v1/orgs/acme/projects/web/instances/vm-1/console?mode=watch"
            );
            c.write_all(head.as_bytes()).await.unwrap();
            let a = read_answer(&mut c).await;
            assert_eq!(a.status, 401, "m{id} upgrade: {}", a.text());
            assert!(a.header("location").is_none(), "{}", a.text());
            assert!(a.header("upgrade").is_none(), "{}", a.text());
            for name in &names {
                assert!(
                    !a.text().contains(name.as_str()),
                    "m{id} upgrade names {name}: {}",
                    a.text()
                );
            }
        }
    }
    // #144 8c: a member without the controller's services (a standby, a learner of the store)
    // refuses the same way, on every route and an unknown one.
    let (standby, at) = three
        .standby(
            4,
            &three._dir.path().join("m4"),
            testing::ip(4),
            Listener::Loopback,
        )
        .await;
    joined(&three, &standby).await;
    for (method, path) in &requests {
        for key in [None, other()] {
            let a = three.call(at, key, method, path, None).await;
            assert_eq!(a.status, 401, "standby {method} {path}: {}", a.text());
            assert!(a.header("location").is_none(), "{}", a.text());
            for name in &names {
                assert!(
                    !a.text().contains(name.as_str()),
                    "standby {method} {path} names {name}: {}",
                    a.text()
                );
            }
        }
    }
    standby.shutdown().await.unwrap();
    // The table is the router: each route there is served (the administrator, at the leader,
    // never gets "method not allowed" for one).
    let leader = three.leader_id().await;
    let on = |side: &Side| match side {
        Side::Tenant => three.api(leader),
        Side::Platform => three.platform(leader),
    };
    for (r, side) in table.routes().iter().flat_map(|r| {
        let sides = r.sides();
        sides.iter().map(move |side| (r, side))
    }) {
        if matches!(r.group, Group::Console | Group::Backup) {
            continue;
        }
        let a = three
            .call(
                on(side),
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
/// What a node does with console sessions, for one controller: whether it is reachable, how many
/// sessions were opened, and the node's ends of each (what the client typed; where the guest
/// writes); and why that controller's sessions ended, as it logs it.
#[derive(Default)]
struct Node {
    unreachable: std::sync::atomic::AtomicBool,
    opened: std::sync::atomic::AtomicUsize,
    ends: std::sync::Mutex<Vec<Ends>>,
    ended: std::sync::Mutex<Vec<&'static str>>,
}

/// The node's ends of a session: what the client typed, and where the guest writes.
type Ends = (
    tokio::sync::mpsc::Receiver<Vec<u8>>,
    tokio::sync::mpsc::Sender<Vec<u8>>,
);

impl Node {
    fn opened(&self) -> usize {
        self.opened.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// The node's ends of the last session opened.
    fn last(&self) -> Ends {
        self.ends.lock().unwrap().pop().unwrap()
    }
}

type Nodes = std::collections::BTreeMap<torngat_store::NodeId, std::sync::Arc<Node>>;

/// The consoles of member `id`: sessions opened on `nodes[id]`.
fn consoles(nodes: &Nodes) -> impl Fn(torngat_store::NodeId) -> torngat_apiserver::Consoles {
    use std::sync::atomic::Ordering;
    use torngat_apiserver::{ConsoleError, ConsoleSession, Consoles};
    let nodes = nodes.clone();
    move |id| {
        let node = nodes[&id].clone();
        let of = node.clone();
        Consoles::new(
            |_, _, _| async { Ok(b"console of vm-1".to_vec()) },
            move |_, _, _| {
                let node = node.clone();
                async move {
                    if node.unreachable.load(Ordering::SeqCst) {
                        return Err(ConsoleError::Unreachable);
                    }
                    node.opened.fetch_add(1, Ordering::SeqCst);
                    let (input, typed) = tokio::sync::mpsc::channel(16);
                    let (guest, output) = tokio::sync::mpsc::channel(16);
                    node.ends.lock().unwrap().push((typed, guest));
                    let cut = torngat_seam::channel::consoles::Cut::default();
                    Ok(ConsoleSession { input, output, cut })
                }
            },
        )
        .with_ended(move |why| of.ended.lock().unwrap().push(why))
    }
}

const CONSOLE: &str = "/v1/orgs/acme/projects/web/instances/vm-1/console";

/// Bounds of `Current` under which nothing ends a session that the test does not end.
const LONG: (Duration, Duration) = (Duration::from_secs(3), Duration::from_secs(10));

impl Three {
    /// The cluster, with a fake node per controller ([`consoles`]), and a `Current` with the
    /// bounds `bounds` that the test records; instance `vm-1` placed on a node.
    async fn with_consoles(bounds: (Duration, Duration)) -> (Self, Nodes) {
        Self::with_consoles_closing(bounds, None, None).await
    }

    /// As [`Self::with_consoles`], with the time a session's close frame may take set to
    /// `close_within` and the time one send to the client may take set to `send_within`, if given.
    async fn with_consoles_closing(
        bounds: (Duration, Duration),
        close_within: Option<Duration>,
        send_within: Option<Duration>,
    ) -> (Self, Nodes) {
        let nodes: Nodes = (1..=3).map(|id| (id, Default::default())).collect();
        let dir = TempDir::new().unwrap();
        let of = consoles(&nodes);
        let consoles = move |id| {
            let c = of(id);
            let c = match close_within {
                Some(d) => c.with_close_within(d),
                None => c,
            };
            match send_within {
                Some(d) => c.with_send_within(d),
                None => c,
            }
        };
        let cluster =
            testing::Three::form_with(dir.path(), Listener::Network, consoles, bounds).await;
        let three = Self { cluster, _dir: dir };
        three.instance().await;
        (three, nodes)
    }

    /// Instance `vm-1` of `acme/web`, running on node `n1`, written at the leader.
    async fn instance(&self) {
        let vm = json!({
            "metadata": {"name": "vm-1",
                "scope": {"kind": "project", "org": "acme", "project": "web"},
                "uid": uuid::Uuid::now_v7(), "generation": 1},
            "spec": {"vcpus": 1, "memory_mib": 64},
            "status": {"node": "n1", "node_uid": uid_of("n1"), "phase": "running"},
        });
        // Its node's record (#181: the console goes to the node of that id).
        let n1 = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": uid_of("n1")},
            "spec": {"roles": ["compute"]}, "status": {"phase": "active"}});
        self.leader()
            .await
            .put(
                torngat_store::Key::new("platform", ["nodes", "n1"]).unwrap(),
                serde_json::to_vec(&n1).unwrap(),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
        let key = torngat_store::Key::new(
            "compute",
            ["orgs", "acme", "projects", "web", "instances", "vm-1"],
        )
        .unwrap();
        let revision = self
            .leader()
            .await
            .put(
                key,
                serde_json::to_vec(&vm).unwrap(),
                torngat_store::Precondition::None,
            )
            .await
            .unwrap();
        self.applied_everywhere(revision).await;
    }

    /// A console session asked of `to` as the administrator: the WebSocket, or the HTTP answer
    /// that refused it.
    async fn session(&self, to: SocketAddr, path: &str) -> Result<Ws, Refused> {
        use tokio_tungstenite::tungstenite::{self, client::IntoClientRequest};
        let tls = self.connect(to, admin()).await;
        let req = format!("wss://{}{path}", torngat_pki::API_NAME)
            .into_client_request()
            .unwrap();
        match tokio_tungstenite::client_async(req, tls).await {
            Ok((ws, _)) => Ok(ws),
            Err(tungstenite::Error::Http(r)) => Err(Refused {
                status: r.status().as_u16(),
                location: r
                    .headers()
                    .get("location")
                    .map(|v| v.to_str().unwrap().to_owned()),
            }),
            Err(e) => panic!("{e}"),
        }
    }

    /// A session asked of `first` and followed as a client must (at most 3 redirects, each to
    /// `https://` and the same path and query); the WebSocket, and where it was sent.
    async fn follow_session(&self, first: SocketAddr, path: &str) -> (Ws, Vec<SocketAddr>) {
        let mut at = first;
        let mut hops = Vec::new();
        for _ in 0..=3 {
            match self.session(at, path).await {
                Ok(ws) => return (ws, hops),
                Err(Refused {
                    status: 307,
                    location: Some(loc),
                }) => {
                    let sent = Answer {
                        status: 307,
                        head: format!("HTTP/1.1 307 Temporary Redirect\r\nLocation: {loc}"),
                        body: Vec::new(),
                    };
                    at = location(&sent, path);
                    hops.push(at);
                }
                Err(r) => panic!("{r:?}"),
            }
        }
        panic!("redirected more than 3 times: {hops:?}");
    }
}

type Ws = tokio_tungstenite::WebSocketStream<tokio_rustls::client::TlsStream<TcpStream>>;

#[derive(Debug, PartialEq, Eq)]
struct Refused {
    status: u16,
    location: Option<String>,
}

/// The close frame `ws` gets within `within`, other messages skipped.
async fn close_of(
    ws: &mut Ws,
    within: Duration,
) -> tokio_tungstenite::tungstenite::protocol::CloseFrame {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let deadline = Instant::now() + within;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => panic!("no close within {within:?}"),
            Ok(Some(Ok(Message::Close(Some(f))))) => return f,
            Ok(Some(Ok(_))) => {}
            Ok(other) => panic!("closed without a frame: {other:?}"),
        }
    }
}

/// Whether `ws` stays open, nothing closing it, for `d`.
async fn stays_open(ws: &mut Ws, d: Duration) -> bool {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    let deadline = Instant::now() + d;
    loop {
        match tokio::time::timeout_at(deadline, ws.next()).await {
            Err(_) => return true,
            Ok(Some(Ok(Message::Close(_))) | None | Some(Err(_))) => return false,
            Ok(Some(Ok(_))) => {}
        }
    }
}

/// Waits until the session whose node's ends are `ends` is released on the node's side: what the
/// client typed ends, and nothing reads what the guest writes.
async fn released(ends: Ends) {
    let (mut typed, guest) = ends;
    tokio::time::timeout(Duration::from_secs(5), async {
        while typed.recv().await.is_some() {}
        guest.closed().await;
    })
    .await
    .expect("the node's side of the session is still held");
}

/// PR 8b, case 20: a console session asked of a controller that does not lead is answered `307`
/// to the same path and query at the leader, before any upgrade: that controller opens no session
/// on a node and asks its store nothing; the same handshake at `Location` is upgraded (`101`), and
/// the session works.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_at_a_follower_is_sent_to_the_leader_before_the_upgrade() {
    use futures_util::SinkExt;
    let (three, nodes) = Three::with_consoles(LONG).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    let path = format!("{CONSOLE}?mode=interactive");
    // Its copy fresh, as the recorder keeps it in `torngatd run`: a copy behind catches up first
    // with a read index of the leader, which counts as a read (Q112 a).
    three.current(follower).catch_up().await.unwrap();
    let (reads, writes) = three.store(follower).op_counts();
    let refused = three.session(three.api(follower), &path).await.unwrap_err();
    assert_eq!(
        refused,
        Refused {
            status: 307,
            location: Some(format!("https://{}{path}", three.api(leader))),
        }
    );
    assert_eq!(
        nodes[&follower].opened(),
        0,
        "a session opened by the follower"
    );
    // One read, the decision's: whoever is sent on may make the request.
    assert_eq!(three.store(follower).op_counts(), (reads + 1, writes));
    let mut ws = three.session(three.api(leader), &path).await.unwrap();
    assert_eq!(nodes[&leader].opened(), 1);
    let (mut typed, _guest) = nodes[&leader].last();
    ws.send(tokio_tungstenite::tungstenite::Message::binary(
        b"hello".to_vec(),
    ))
    .await
    .unwrap();
    assert_eq!(typed.recv().await.unwrap(), b"hello");
    three.shutdown().await;
}

/// PR 8b, case 21: a session opened through a follower ends when its controller stops leading: a
/// close frame with code 1012 and the reason, within 2 s of the change; the node's side is
/// released; a new session, asked of any controller, opens at the new leader.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_through_a_follower_ends_with_its_leader() {
    let (three, nodes) = Three::with_consoles(LONG).await;
    let old = three.leader_id().await;
    let follower = three.others(old)[0];
    let (mut ws, hops) = three.follow_session(three.api(follower), CONSOLE).await;
    assert_eq!(hops, [three.api(old)]);
    let ends = nodes[&old].last();
    assert!(
        stays_open(&mut ws, Duration::from_secs(1)).await,
        "while it leads"
    );
    let next = three.others(old)[1];
    three
        .store(old)
        .transfer_leader(next, Duration::from_secs(10))
        .await
        .unwrap();
    let moved = Instant::now();
    let close = close_of(&mut ws, Duration::from_secs(5)).await;
    assert!(
        moved.elapsed() < Duration::from_secs(2),
        "{:?}",
        moved.elapsed()
    );
    assert_eq!(u16::from(close.code), 1012);
    assert_eq!(close.reason.as_str(), torngat_apiserver::NO_LONGER_LEADS);
    released(ends).await;
    // Again, through the controller that led: at the new one.
    assert_eq!(three.leader_id().await, next);
    let (_ws, hops) = three.follow_session(three.api(old), CONSOLE).await;
    assert_eq!(hops, [three.api(next)]);
    assert_eq!(nodes[&next].opened(), 1);
    three.shutdown().await;
}

/// #139 (Q458): the node ends its sessions with its controller session, which can be before the
/// leader sees that it lost the lead. A session its node closed just before that is still closed
/// with code 1012, not 1000.
///
/// Just before: within the time a session waits for that (`JUST_BEFORE`). A change for which a busy
/// machine takes longer is another case, in which 1000 is right: the test then makes another change,
/// with a new session.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_session_its_node_closed_just_before_the_change_is_closed_with_1012() {
    /// `NODE_CLOSE_SETTLE` of `crates/apiserver/src/console.rs`.
    const JUST_BEFORE: Duration = Duration::from_secs(1);
    let (three, nodes) = Three::with_consoles(LONG).await;
    for changes in 1.. {
        let old = three.leader_id().await;
        let mut ws = three.session(three.api(old), CONSOLE).await.unwrap();
        let ends = nodes[&old].last();
        assert!(
            stays_open(&mut ws, Duration::from_millis(300)).await,
            "while it leads"
        );
        // The node's side goes first; the leader has not yet seen the change.
        let closed = Instant::now();
        drop(ends);
        let next = three.others(old)[0];
        three
            .store(old)
            .transfer_leader(next, Duration::from_secs(10))
            .await
            .unwrap();
        // The leader has seen the change by now.
        let seen = closed.elapsed();
        let close = close_of(&mut ws, Duration::from_secs(5)).await;
        if seen < JUST_BEFORE {
            assert_eq!(u16::from(close.code), 1012);
            assert_eq!(close.reason.as_str(), torngat_apiserver::NO_LONGER_LEADS);
            break;
        }
        assert!(changes < 10, "no change was seen in time: {seen:?}");
    }
    three.shutdown().await;
}

/// PR 8b, case 22: a session on a leader that is cut off ends within its grace: while its
/// confirmations are recorded it stays open, longer than the grace; once they stop (cut off), it
/// ends with code 1012 within the grace and one look.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_on_a_cut_off_leader_ends_within_its_grace() {
    let grace = Duration::from_secs(1);
    let (three, nodes) = Three::with_consoles((Duration::from_millis(300), grace)).await;
    let leader = three.leader_id().await;
    let current = three.current(leader).clone();
    let confirming = tokio::spawn(async move {
        loop {
            current.record(std::time::Instant::now(), &Ok(()));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let mut ws = three.session(three.api(leader), CONSOLE).await.unwrap();
    let ends = nodes[&leader].last();
    assert!(stays_open(&mut ws, 2 * grace).await, "while confirmed");
    // Cut off: no confirmation any more, and it starts no election.
    confirming.abort();
    three.store(leader).raft().runtime_config().elect(false);
    three.net.isolate(leader);
    let cut = Instant::now();
    let close = close_of(&mut ws, Duration::from_secs(5)).await;
    let bound = grace + torngat_apiserver::LEADS_EVERY + Duration::from_millis(500);
    assert!(cut.elapsed() < bound, "{:?}", cut.elapsed());
    assert_eq!(u16::from(close.code), 1012);
    released(ends).await;
    three.shutdown().await;
}

/// A client that does not read does not hold the end of a session: the node's side is released
/// first, and the close frame gets its bound (1 s in production, 5 s here) and is then given up.
/// The guest fills what the socket can hold, the leader is cut off, and the client reads nothing
/// until well after the bound: what it then reads ends by EOF or an error, soon, without a close
/// frame (a close frame with no bound would still be waiting, and be delivered, once the client
/// reads).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_does_not_read_does_not_hold_the_end_of_a_session() {
    use futures_util::StreamExt;
    use tokio_tungstenite::tungstenite::Message;
    // Longer than in production (1 s), so that the gap to the release is wide.
    const CLOSE_WITHIN: Duration = Duration::from_secs(5);
    let grace = Duration::from_secs(1);
    let (three, nodes) = Three::with_consoles_closing(
        (Duration::from_millis(300), grace),
        Some(CLOSE_WITHIN),
        None,
    )
    .await;
    let leader = three.leader_id().await;
    let current = three.current(leader).clone();
    let confirming = tokio::spawn(async move {
        loop {
            current.record(std::time::Instant::now(), &Ok(()));
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let mut ws = three.session(three.api(leader), CONSOLE).await.unwrap();
    let (typed, guest) = nodes[&leader].last();
    // The guest writes until a send is blocked for 2 s: the socket's buffers and the channel are
    // full and the relay is stuck in its send to the client.
    let mut sent = 0;
    loop {
        match guest
            .send_timeout(vec![b'x'; 64 * 1024], Duration::from_secs(2))
            .await
        {
            Ok(()) => {}
            Err(tokio::sync::mpsc::error::SendTimeoutError::Timeout(_)) => break,
            Err(e) => panic!("{e}"),
        }
        sent += 1;
        assert!(sent < 1_000, "the buffers never filled");
    }
    confirming.abort();
    three.store(leader).raft().runtime_config().elect(false);
    three.net.isolate(leader);
    let cut = Instant::now();
    // The node's side is released first, within the grace and one look, whatever the client does.
    released((typed, guest)).await;
    // The close bound is 5 s here, so a release after the close would be far over this bound.
    let bound = grace + torngat_apiserver::LEADS_EVERY + Duration::from_secs(1);
    assert!(cut.elapsed() < bound, "{:?}", cut.elapsed());
    // Past the close bound with margin; the client has read nothing.
    tokio::time::sleep(CLOSE_WITHIN + Duration::from_secs(1)).await;
    let (mut closed, mut ended) = (false, false);
    let reading = Instant::now();
    loop {
        match tokio::time::timeout(Duration::from_secs(10), ws.next()).await {
            Err(_) => break,
            Ok(None | Some(Err(_))) => {
                ended = true;
                break;
            }
            Ok(Some(Ok(m))) => closed |= matches!(m, Message::Close(_)),
        }
    }
    assert!(
        ended,
        "the session never ended: the client read to its timeout"
    );
    assert!(
        reading.elapsed() < Duration::from_secs(5),
        "{:?}",
        reading.elapsed()
    );
    assert!(
        !closed,
        "the close frame was still sent to a client that did not read"
    );
    three.shutdown().await;
}

/// #262: a client that sends pings but never reads does not keep a session. The guest fills what
/// the socket can hold and the relay is stuck in its send to the client; with the leader still in
/// place and the client still pinging, the send is given up after its bound (1 s here, 30 s in
/// production) and the node's side is released.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_pings_but_does_not_read_does_not_hold_a_session() {
    use futures_util::SinkExt;
    use tokio::sync::mpsc::error::SendTimeoutError;
    use tokio_tungstenite::tungstenite::Message;
    let (three, nodes) =
        Three::with_consoles_closing(LONG, None, Some(Duration::from_secs(1))).await;
    let leader = three.leader_id().await;
    let mut ws = three.session(three.api(leader), CONSOLE).await.unwrap();
    let (typed, guest) = nodes[&leader].last();
    let mut sent = 0;
    // The guest writes while the client pings and never reads: once the buffers and the channel
    // are full the relay's send is stuck, and it gives up after 1 s and drops the session, so
    // the channel closes within the guest's 2 s wait. A `Timeout` would mean the relay still holds
    // the session after 2 s.
    loop {
        // Once the relay has closed the socket, a ping may fail: the session ended.
        if ws.send(Message::Ping(Vec::new().into())).await.is_err() {
            break;
        }
        match guest
            .send_timeout(vec![b'x'; 64 * 1024], Duration::from_secs(2))
            .await
        {
            Ok(()) => {}
            Err(SendTimeoutError::Closed(_)) => break,
            Err(SendTimeoutError::Timeout(_)) => {
                panic!("the relay still held the session 2 s after its send was stuck")
            }
        }
        sent += 1;
        assert!(sent < 1_000, "the buffers never filled");
    }
    released((typed, guest)).await;
    three.shutdown().await;
}

/// #262: the memory of a session whose client pings and never reads is bounded. The pong owed to
/// a ping queues in the socket's write buffer once the sockets are full; past its bound (128 KiB)
/// a pong waits and the next piece of the guest's output cannot be queued: the session ends at
/// once ("client not reading", as the controller logs it) and the node's side is released, though
/// the send bound is 30 s. The client is not asked why: the close frame may not fit in the full
/// write buffer, and is then lost.
/// The client pings past what the sockets can hold (the kernel's largest TCP buffers, with a
/// margin), then types a byte: once the node has it, the relay has read every ping before it, so
/// the write buffer is full when the piece comes, whatever the machine's buffers. With no bound
/// the piece is queued after the pongs and its send waits for the 30 s: the session is still held
/// 15 s after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_client_that_pings_and_never_reads_does_not_grow_the_write_buffer_without_end() {
    use futures_util::SinkExt;
    use tokio_tungstenite::tungstenite::Message;
    // The most a TCP socket buffers (the third field), to send and to receive: what the pongs fill
    // before they wait in the write buffer. A pong is 127 bytes, more in TLS.
    let most = |f: &str| -> usize {
        let s = std::fs::read_to_string(format!("/proc/sys/net/ipv4/{f}")).unwrap();
        s.split_whitespace().nth(2).unwrap().parse().unwrap()
    };
    let held = most("tcp_rmem") + most("tcp_wmem");
    // A quarter more, and 1 MiB for TLS and the write buffer itself.
    let pings = (held + held / 4 + (1 << 20)) / 127;
    let (three, nodes) = Three::with_consoles(LONG).await;
    let leader = three.leader_id().await;
    let mut ws = three.session(three.api(leader), CONSOLE).await.unwrap();
    let (mut typed, guest) = nodes[&leader].last();
    for _ in 0..pings {
        // 125 bytes is the largest payload of a ping; each owes a pong of the same size.
        ws.send(Message::Ping(vec![0; 125].into())).await.unwrap();
    }
    ws.send(Message::Binary(b"x".to_vec().into()))
        .await
        .unwrap();
    let got = tokio::time::timeout(Duration::from_secs(60), typed.recv()).await;
    assert_eq!(
        got,
        Ok(Some(b"x".to_vec())),
        "the relay did not read the pings"
    );
    guest.send(vec![b'x'; 1024]).await.unwrap();
    let ended = tokio::time::timeout(Duration::from_secs(15), guest.closed()).await;
    assert!(
        ended.is_ok(),
        "the session was still held 15 s after the piece"
    );
    // Why it ended, recorded once the close frame went or was given up (`CLOSE_WITHIN`, 1 s).
    let deadline = Instant::now() + Duration::from_secs(5);
    let why = loop {
        let last = nodes[&leader].ended.lock().unwrap().last().copied();
        if let Some(why) = last {
            break why;
        }
        assert!(
            Instant::now() < deadline,
            "the session's end was not recorded"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    };
    assert_eq!(why, "client not reading");
    released((typed, guest)).await;
    three.shutdown().await;
}

/// PR 8b, case 23: just after a leader change the node is not served by the new leader yet: a
/// session asked there is `503`, nothing opened; once the node is served, it opens.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_just_after_a_leader_change_is_a_503_until_the_node_is_served() {
    use std::sync::atomic::Ordering;
    let (three, nodes) = Three::with_consoles(LONG).await;
    let old = three.leader_id().await;
    let next = three.others(old)[0];
    nodes[&next].unreachable.store(true, Ordering::SeqCst);
    three
        .store(old)
        .transfer_leader(next, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(three.leader_id().await, next);
    let refused = three.session(three.api(next), CONSOLE).await.unwrap_err();
    assert_eq!(refused.status, 503, "{refused:?}");
    assert_eq!(nodes[&next].opened(), 0);
    // The node reaches the new leader.
    nodes[&next].unreachable.store(false, Ordering::SeqCst);
    let (_ws, hops) = three.follow_session(three.api(old), CONSOLE).await;
    assert_eq!(hops, [three.api(next)]);
    assert_eq!(nodes[&next].opened(), 1);
    three.shutdown().await;
}

/// PR 8b fix round: a session opened just as this controller takes the lead back is not closed
/// at once for what its confirmations said before (a loss, or one grown old): it stays open until
/// a confirmation since it opened is recorded, and ends once its confirmations stop for the grace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_console_opened_as_the_lead_comes_back_is_not_closed_at_once() {
    let grace = Duration::from_secs(2);
    let (three, _nodes) = Three::with_consoles((Duration::from_millis(300), grace)).await;
    let leader = three.leader_id().await;
    let current = three.current(leader).clone();
    // What it recorded while it did not lead: a confirmation grown old, then a definite "not the
    // leader". Its replica leads now; no confirmation has run since.
    let up = std::time::Instant::now();
    let old = match up.checked_sub(3 * grace) {
        Some(old) => old,
        // A clock started less than that ago (a machine just booted): wait until there is such
        // an instant.
        None => {
            tokio::time::sleep(3 * grace).await;
            up
        }
    };
    current.record(old, &Ok(()));
    current.record(
        std::time::Instant::now(),
        &Err(torngat_store::Unconfirmed::NotLeader { leader: None }),
    );
    let mut ws = three.session(three.api(leader), CONSOLE).await.unwrap();
    assert!(
        stays_open(&mut ws, grace / 2).await,
        "closed for a loss recorded before it opened"
    );
    // Confirmed since it opened, then no more: it ends within the grace and one look.
    current.record(std::time::Instant::now(), &Ok(()));
    let confirmed = Instant::now();
    let close = close_of(&mut ws, 3 * grace).await;
    assert_eq!(u16::from(close.code), 1012);
    let bound = grace + torngat_apiserver::LEADS_EVERY + Duration::from_millis(500);
    assert!(confirmed.elapsed() < bound, "{:?}", confirmed.elapsed());
    assert!(
        confirmed.elapsed() >= grace - Duration::from_millis(100),
        "{:?}",
        confirmed.elapsed()
    );
    three.shutdown().await;
}

/// The head of the answer on `c`, read as far as its blank line.
async fn read_head(c: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut got = Vec::new();
    let mut b = [0u8; 1024];
    tokio::time::timeout(Duration::from_secs(10), async {
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = c.read(&mut b).await.unwrap();
            assert!(n > 0, "closed before an answer: {got:?}");
            got.extend_from_slice(&b[..n]);
        }
    })
    .await
    .unwrap();
    String::from_utf8_lossy(&got).into_owned()
}

/// The head of a request with a body of 1 GiB announced, to a follower that sends the
/// administrator on to the leader.
fn big_head() -> String {
    format!(
        "PUT /v1/platform/images/i/upload/parts/1 HTTP/1.1\r\nHost: api\r\n\
         Content-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
        1u64 << 30
    )
}

/// The body of a request sent on to the leader is read and dropped after the answer, within
/// bounds (`auth::drain`): a body that stops is let go after `DRAIN_IDLE`, and the connection
/// ends then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_stops_is_dropped_after_the_idle_bound() {
    use torngat_apiserver::auth::{DRAIN_IDLE, DRAIN_TIME};
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    three.current(follower).catch_up().await.unwrap();

    let mut c = three.connect(three.platform(follower), admin()).await;
    c.write_all(big_head().as_bytes()).await.unwrap();
    c.write_all(&[7u8; 1024]).await.unwrap();
    let sent = Instant::now();
    let head = read_head(&mut c).await;
    assert!(head.starts_with("HTTP/1.1 307"), "{head}");
    // The connection ends once the drain has waited `DRAIN_IDLE` in vain, and well before
    // `DRAIN_TIME`.
    let mut b = [0u8; 64];
    let end = tokio::time::timeout(DRAIN_TIME / 2, async {
        loop {
            match c.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    assert!(end.is_ok(), "the connection stays open past DRAIN_TIME / 2");
    let waited = sent.elapsed();
    assert!(
        waited >= DRAIN_IDLE - Duration::from_millis(500)
            && waited < DRAIN_IDLE + Duration::from_secs(5),
        "{waited:?}"
    );
    three.shutdown().await;
}

/// A body that keeps coming is read up to `DRAIN_MAX` and no further: the sender is cut off
/// soon after that many bytes, not allowed to send the whole 1 GiB.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_keeps_coming_is_dropped_after_the_byte_bound() {
    use torngat_apiserver::auth::{DRAIN_MAX, DRAIN_TIME};
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    three.current(follower).catch_up().await.unwrap();

    let c = three.connect(three.platform(follower), admin()).await;
    let (mut rd, mut wr) = tokio::io::split(c);
    wr.write_all(big_head().as_bytes()).await.unwrap();
    let reader = tokio::spawn(async move { read_head(&mut rd).await });
    let chunk = vec![7u8; 1 << 20];
    let mut sent: u64 = 0;
    // Sending ends in an error once the server has closed the connection; the cap only ends a
    // run that fails.
    let cap = DRAIN_MAX * 2 + (64 << 20);
    let started = Instant::now();
    let cut = tokio::time::timeout(Duration::from_secs(120), async {
        while sent < cap {
            if wr.write_all(&chunk).await.is_err() {
                return true;
            }
            sent += chunk.len() as u64;
        }
        false
    })
    .await
    .unwrap();
    assert!(cut, "the server read {sent} bytes and went on");
    assert!(sent >= DRAIN_MAX / 2, "cut off at {sent}: too soon");
    // The bound plus what the sockets' buffers hold: on loopback at most a few MiB at the
    // kernel's default `tcp_wmem`/`tcp_rmem` maxima (4 MiB and 6 MiB), well under 32 MiB. A host
    // tuned to far larger buffers would need this raised.
    assert!(
        sent <= DRAIN_MAX + (32 << 20),
        "cut off at {sent}: too late"
    );
    // Sending 64 MiB takes seconds: a cut at `DRAIN_TIME` (30 s) is not the byte bound.
    assert!(
        started.elapsed() < DRAIN_TIME / 2,
        "{:?}",
        started.elapsed()
    );
    let head = reader.await.unwrap();
    assert!(head.starts_with("HTTP/1.1 307"), "{head}");
    three.shutdown().await;
}

/// #256: a body that keeps coming slowly (never idle for `DRAIN_IDLE`, far below `DRAIN_MAX`) is
/// read for `DRAIN_TIME` and no longer: the connection ends then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_body_that_trickles_is_dropped_after_the_time_bound() {
    use torngat_apiserver::auth::{DRAIN_IDLE, DRAIN_TIME};
    let three = Three::form(Listener::Network).await;
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    three.current(follower).catch_up().await.unwrap();

    let c = three.connect(three.platform(follower), admin()).await;
    let (mut rd, mut wr) = tokio::io::split(c);
    wr.write_all(big_head().as_bytes()).await.unwrap();
    wr.write_all(&[7u8; 1024]).await.unwrap();
    let head = read_head(&mut rd).await;
    assert!(head.starts_with("HTTP/1.1 307"), "{head}");
    let answered = Instant::now();
    // 1 KiB every quarter of `DRAIN_IDLE`: never idle, about 60 KiB in all.
    let trickle = tokio::spawn(async move {
        loop {
            tokio::time::sleep(DRAIN_IDLE / 4).await;
            if wr.write_all(&[7u8; 1024]).await.is_err() {
                return;
            }
        }
    });
    let mut b = [0u8; 64];
    let end = tokio::time::timeout(DRAIN_TIME + Duration::from_secs(15), async {
        loop {
            match rd.read(&mut b).await {
                Ok(0) | Err(_) => return,
                Ok(_) => {}
            }
        }
    })
    .await;
    trickle.abort();
    assert!(end.is_ok(), "the connection stays open past DRAIN_TIME");
    let waited = answered.elapsed();
    assert!(
        waited >= DRAIN_TIME - Duration::from_secs(1)
            && waited < DRAIN_TIME + Duration::from_secs(10),
        "{waited:?}"
    );
    three.shutdown().await;
}

/// The unique id of test node `node`: its record holds it, and what is placed on it copies it
/// (#181).
fn uid_of(node: &str) -> uuid::Uuid {
    uuid::Uuid::new_v5(&uuid::Uuid::NAMESPACE_OID, node.as_bytes())
}

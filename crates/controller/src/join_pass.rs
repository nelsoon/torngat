//! Joins through any controller (PR 8b, decision 2 a): the join endpoint of a controller that does
//! not lead passes each connection on, whole and unread, to the leader's join endpoint.
//!
//! At each connection accepted on the join endpoint, before any TLS ([`crate::tls::Divert`]), the
//! controller looks at who leads ([`Leader::leading`], no store read):
//!
//! | It sees | It does |
//! |---|---|
//! | itself as the leader | serves the connection |
//! | another leader with a join address, the connection not from a member's address | passes it on |
//! | another leader, the connection from a current member's address | serves it (a connection is passed on once, never twice) |
//! | no leader, a leader without an address, or one it cannot connect to within [`PassBounds::connect`] | serves it |
//!
//! Served here off the leader, a join call is answered `UNAVAILABLE` by the join service, as
//! before: no controller is named to the caller, who is not authenticated.
//!
//! Passing on is a copy of bytes both ways until either side closes or a bound
//! ([`PASS_BOUNDS`]) is reached. This module does no TLS and reads no message: the joining
//! node's TLS session runs to the leader, and the token, inside it, never exists here (a source
//! test pins that this file names neither the TLS library nor the protocol's messages). The
//! address is the leader's member record's, at the join port ([`torngat_members::join_address`]),
//! never one the caller gives. The connection to the leader leaves from this controller's own
//! peer address when it is given ([`JoinPass::from`]), so that the leader, should it no longer
//! lead, sees a member's address and serves it rather than passing it on again.

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::leader::{Known, Leader, Leading};
use crate::tls::{Divert, Diverted};

/// Bounds on the connections a controller passes on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PassBounds {
    /// Connections passed on at once (two descriptors each); more are closed at once. Counted
    /// apart from the endpoint's handshakes.
    pub max: usize,
    /// To connect to the leader; past it the connection is served here.
    pub connect: Duration,
    /// Without a byte either way.
    pub idle: Duration,
    /// In all, from the connection to the leader (a TPM join's challenge lives 120 s).
    pub total: Duration,
    /// Bytes toward the leader (the largest join message is 1 MiB and 64 KiB,
    /// [`crate::join_service::MAX_JOIN_REQUEST`]).
    pub up: u64,
    /// Bytes back to the caller.
    pub down: u64,
}

/// The bounds of every join endpoint (owner's decision, PR 8b).
pub const PASS_BOUNDS: PassBounds = PassBounds {
    max: 64,
    connect: Duration::from_secs(3),
    idle: Duration::from_secs(60),
    total: Duration::from_secs(180),
    up: 2 << 20,
    down: 1 << 20,
};

/// How long a connection passed on stays once the leader has closed its side, for the caller to
/// close its own: what the caller sends meanwhile still goes to the leader.
pub const AFTER_THE_LEADER: Duration = Duration::from_secs(1);

/// Whether an IP address is a current member's peer address.
pub type Members = Arc<dyn Fn(IpAddr) -> bool + Send + Sync>;

/// This controller's own peer address, while it is known.
type Own = Arc<dyn Fn() -> Option<IpAddr> + Send + Sync>;

/// Passes the join endpoint's connections on to the leader while this controller does not lead.
#[derive(Clone)]
pub struct JoinPass {
    leader: Leader,
    members: Members,
    from: Own,
    bounds: PassBounds,
    permits: Arc<tokio::sync::Semaphore>,
}

impl std::fmt::Debug for JoinPass {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinPass")
            .field("from", &(self.from)())
            .field("bounds", &self.bounds)
            .finish_non_exhaustive()
    }
}

/// Why a connection passed on ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum End {
    Closed,
    Idle,
    Total,
    Up,
    Down,
    Failed,
}

impl End {
    fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::Idle => "idle",
            Self::Total => "total time",
            Self::Up => "too many bytes toward the leader",
            Self::Down => "too many bytes back",
            Self::Failed => "connection failed",
        }
    }
}

impl JoinPass {
    /// Passes on to the leader `leader` names, unless the connection comes from an address
    /// `members` holds; with [`PASS_BOUNDS`].
    pub fn new(leader: Leader, members: Members) -> Self {
        Self::with_bounds(leader, members, PASS_BOUNDS)
    }

    /// The same with other bounds (tests).
    pub fn with_bounds(leader: Leader, members: Members, bounds: PassBounds) -> Self {
        Self {
            leader,
            members,
            from: Arc::new(|| None),
            bounds,
            permits: Arc::new(tokio::sync::Semaphore::new(bounds.max)),
        }
    }

    /// Connects to the leader from the address `own` gives (this controller's peer address, asked
    /// at each connection, since it may be learnt late), so that the leader sees a member's
    /// address. A connection that cannot be made from it is served here.
    pub fn from(mut self, own: impl Fn() -> Option<IpAddr> + Send + Sync + 'static) -> Self {
        self.from = Arc::new(own);
        self
    }

    /// Where a connection from `peer` goes: the leader's join endpoint, and its node, or `None`
    /// to serve it here.
    fn target(&self, peer: IpAddr) -> Option<(SocketAddr, Option<torngat_api::Name>)> {
        let Leading::Other(Known {
            join: Some(to),
            node,
            ..
        }) = self.leader.leading()
        else {
            return None;
        };
        // Passed on once, never twice: a member's connection is served here.
        (!(self.members)(peer.to_canonical())).then_some((to, node))
    }

    /// A connection to `to`, from [`JoinPass::from`] when given, within the connect bound.
    async fn connect(&self, to: SocketAddr) -> std::io::Result<TcpStream> {
        let socket = if to.is_ipv4() {
            tokio::net::TcpSocket::new_v4()?
        } else {
            tokio::net::TcpSocket::new_v6()?
        };
        if let Some(ip) = (self.from)() {
            socket.bind(SocketAddr::new(ip, 0))?;
        }
        let tcp = tokio::time::timeout(self.bounds.connect, socket.connect(to))
            .await
            .map_err(|_| std::io::Error::from(std::io::ErrorKind::TimedOut))??;
        tcp.set_nodelay(true)?;
        Ok(tcp)
    }
}

impl Divert for JoinPass {
    fn divert(&self, tcp: TcpStream, peer: SocketAddr) -> Result<Diverted, TcpStream> {
        let Some((to, node)) = self.target(peer.ip()) else {
            return Err(tcp);
        };
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            tracing::debug!(%peer, "too many join connections passed on: connection closed");
            return Ok(Box::pin(std::future::ready(None)));
        };
        let pass = self.clone();
        Ok(Box::pin(async move {
            let up = match pass.connect(to).await {
                Ok(up) => up,
                Err(e) => {
                    tracing::debug!(%peer, %to, error = %e,
                        "cannot reach the leader's join endpoint: served here");
                    return Some(tcp);
                }
            };
            let started = Instant::now();
            let (end, sent, got) = copy(tcp, up, pass.bounds).await;
            drop(permit);
            let leader = node.as_ref().map(torngat_api::Name::as_str);
            let seconds = started.elapsed().as_secs();
            // A connection that sent the leader nothing (a probe, a scan) is not worth an info line.
            if sent == 0 {
                tracing::debug!(%peer, ?leader, %to, seconds, to_leader = sent, back = got,
                    end = end.as_str(), "join connection passed on to the leader");
            } else {
                tracing::info!(%peer, ?leader, %to, seconds, to_leader = sent, back = got,
                    end = end.as_str(), "join connection passed on to the leader");
            }
            None
        }))
    }
}

/// Copies `client` to `leader` and back until both have closed their side, the leader has closed
/// its side and the client sent nothing for [`AFTER_THE_LEADER`], or a bound is reached; why it
/// ended, and the bytes copied each way.
async fn copy(mut client: TcpStream, mut leader: TcpStream, bounds: PassBounds) -> (End, u64, u64) {
    let (mut cr, mut cw) = client.split();
    let (mut lr, mut lw) = leader.split();
    let (mut up, mut down) = ([0u8; 16 << 10], [0u8; 16 << 10]);
    let (mut sent, mut got) = (0u64, 0u64);
    let (mut client_done, mut leader_done) = (false, false);
    let deadline = Instant::now() + bounds.total;
    let copied = tokio::time::timeout_at(deadline, async {
        while !(client_done && leader_done) {
            // Idle: no byte either way, a write that does not go included. Once the leader has
            // closed, only the client's last bytes and its close are waited for.
            let wait = if leader_done {
                AFTER_THE_LEADER.min(bounds.idle)
            } else {
                bounds.idle
            };
            let step = tokio::time::timeout(wait, async {
                tokio::select! {
                    r = cr.read(&mut up), if !client_done => match r {
                        Ok(0) => {
                            client_done = true;
                            lw.shutdown().await.map(|()| None)
                        }
                        Ok(n) => {
                            sent += n as u64;
                            if sent > bounds.up {
                                return Ok(Some(End::Up));
                            }
                            lw.write_all(&up[..n]).await.map(|()| None)
                        }
                        Err(e) => Err(e),
                    },
                    r = lr.read(&mut down), if !leader_done => match r {
                        Ok(0) => {
                            leader_done = true;
                            cw.shutdown().await.map(|()| None)
                        }
                        Ok(n) => {
                            got += n as u64;
                            if got > bounds.down {
                                return Ok(Some(End::Down));
                            }
                            cw.write_all(&down[..n]).await.map(|()| None)
                        }
                        Err(e) => Err(e),
                    },
                }
            })
            .await;
            match step {
                Err(_) if leader_done => return End::Closed,
                Err(_) => return End::Idle,
                Ok(Err(_)) => return End::Failed,
                Ok(Ok(Some(end))) => return end,
                Ok(Ok(None)) => {}
            }
        }
        End::Closed
    })
    .await;
    (copied.unwrap_or(End::Total), sent, got)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    /// The bounds the owner decided (PR 8b), and the room they leave for the largest join
    /// message and a TPM join's challenge.
    #[test]
    fn the_join_pass_bounds_are_pinned() {
        assert_eq!(AFTER_THE_LEADER, Duration::from_secs(1));
        assert_eq!(
            PASS_BOUNDS,
            PassBounds {
                max: 64,
                connect: Duration::from_secs(3),
                idle: Duration::from_secs(60),
                total: Duration::from_secs(180),
                up: 2 * 1024 * 1024,
                down: 1024 * 1024,
            }
        );
        assert!(PASS_BOUNDS.up > crate::join_service::MAX_JOIN_REQUEST as u64);
        assert!(PASS_BOUNDS.total > crate::join::CHALLENGE_TTL);
    }

    /// This module passes bytes and nothing else: it names neither the TLS library nor the
    /// protocol's messages or server, so the token a joining node sends, inside TLS, cannot be
    /// read, kept or logged here.
    #[test]
    fn the_join_pass_does_no_tls_and_reads_no_message() {
        let source = include_str!("join_pass.rs");
        // The code before the tests, its comments left out.
        let code: String = source
            .split("#[cfg(test)]")
            .next()
            .unwrap_or_default()
            .lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n");
        assert!(code.contains("fn copy("), "the code was not found");
        for word in [
            "rustls",
            "tonic",
            "prost",
            "torngat_proto",
            "torngat_pki",
            "JoinRequest",
            "token",
            "Token",
            "secret",
        ] {
            assert!(
                !code.contains(word),
                "join_pass.rs (outside its tests) names {word}"
            );
        }
    }

    async fn pair() -> (TcpStream, TcpStream) {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let a = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (b, _) = l.accept().await.unwrap();
        (a, b)
    }

    /// #144 S2-6e, review round 1: this controller's own address is asked at each connection to the
    /// leader, so one learnt after the endpoint opened is used from then on.
    #[tokio::test]
    async fn a_pass_leaves_from_the_own_address_known_at_its_connection() {
        let dir = tempfile::tempdir().unwrap();
        let store = torngat_store::Store::open(
            dir.path(),
            1,
            torngat_store::default_config(),
            torngat_store::testnet::TestNet::default().factory(1),
        )
        .await
        .unwrap();
        let own: Arc<std::sync::Mutex<Option<IpAddr>>> = Arc::default();
        let known = own.clone();
        let pass = JoinPass::new(Leader::unnamed(store.clone()), Arc::new(|_| false))
            .from(move || *known.lock().unwrap());
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let to = l.local_addr().unwrap();
        let late: IpAddr = "127.0.0.9".parse().unwrap();
        for (known, from) in [(None, to.ip()), (Some(late), late)] {
            *own.lock().unwrap() = known;
            let _up = pass.connect(to).await.unwrap();
            assert_eq!(l.accept().await.unwrap().1.ip(), from);
        }
        store.shutdown().await.unwrap();
    }

    /// Once the leader has closed its side, a caller that sends nothing more holds no slot: the
    /// copy ends within [`AFTER_THE_LEADER`], not at the idle bound.
    #[tokio::test]
    async fn a_copy_ends_soon_after_the_leader_closed() {
        let bounds = PassBounds {
            idle: Duration::from_secs(30),
            total: Duration::from_secs(60),
            ..PASS_BOUNDS
        };
        let (mut client, client_end) = pair().await;
        let (leader_end, mut leader) = pair().await;
        let pass = tokio::spawn(copy(client_end, leader_end, bounds));
        client.write_all(b"hello").await.unwrap();
        let mut b = [0u8; 5];
        leader.read_exact(&mut b).await.unwrap();
        leader.write_all(b"back").await.unwrap();
        leader.shutdown().await.unwrap();
        let mut got = Vec::new();
        client.read_to_end(&mut got).await.unwrap();
        assert_eq!(got, b"back", "what the leader sent, then its close");
        // The caller stays silent, its side open.
        let started = Instant::now();
        let ended = tokio::time::timeout(Duration::from_secs(5), pass)
            .await
            .expect("the pass holds its slot after the leader closed")
            .unwrap();
        assert_eq!(ended, (End::Closed, 5, 4));
        assert!(started.elapsed() < AFTER_THE_LEADER + Duration::from_millis(500));
        drop(client);
    }

    /// Bytes go both ways and the pass ends once both sides have closed; a side past its byte
    /// bound, or idle past its bound, ends it.
    #[tokio::test]
    async fn a_copy_ends_at_the_close_or_at_a_bound() {
        let bounds = PassBounds {
            max: 1,
            connect: Duration::from_secs(1),
            idle: Duration::from_millis(300),
            total: Duration::from_secs(5),
            up: 10,
            down: 5,
        };
        // Both ways, then closed by both.
        let (mut client, client_end) = pair().await;
        let (leader_end, mut leader) = pair().await;
        let pass = tokio::spawn(copy(client_end, leader_end, bounds));
        client.write_all(b"hello").await.unwrap();
        let mut b = [0u8; 5];
        leader.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"hello");
        leader.write_all(b"back").await.unwrap();
        let mut b = [0u8; 4];
        client.read_exact(&mut b).await.unwrap();
        assert_eq!(&b, b"back");
        client.shutdown().await.unwrap();
        leader.shutdown().await.unwrap();
        assert_eq!(pass.await.unwrap(), (End::Closed, 5, 4));

        // Past the bytes toward the leader.
        let (mut client, client_end) = pair().await;
        let (leader_end, _leader) = pair().await;
        let pass = tokio::spawn(copy(client_end, leader_end, bounds));
        client.write_all(&[0u8; 11]).await.unwrap();
        assert_eq!(pass.await.unwrap().0, End::Up);

        // Past the bytes back.
        let (_client, client_end) = pair().await;
        let (leader_end, mut leader) = pair().await;
        let pass = tokio::spawn(copy(client_end, leader_end, bounds));
        leader.write_all(&[0u8; 6]).await.unwrap();
        assert_eq!(pass.await.unwrap().0, End::Down);

        // Idle.
        let (_client, client_end) = pair().await;
        let (leader_end, _leader) = pair().await;
        let started = Instant::now();
        assert_eq!(copy(client_end, leader_end, bounds).await.0, End::Idle);
        assert!(started.elapsed() >= bounds.idle);

        // In all: bytes keep coming, slower than the idle bound, past the total.
        let (mut client, client_end) = pair().await;
        let (leader_end, mut leader) = pair().await;
        let total = PassBounds {
            up: 1 << 20,
            total: Duration::from_secs(1),
            ..bounds
        };
        let pass = tokio::spawn(copy(client_end, leader_end, total));
        let feed = tokio::spawn(async move {
            for _ in 0..20 {
                if client.write_all(b"x").await.is_err() {
                    return;
                }
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        });
        let drain = tokio::spawn(async move {
            let mut b = [0u8; 64];
            while matches!(leader.read(&mut b).await, Ok(n) if n > 0) {}
        });
        assert_eq!(pass.await.unwrap().0, End::Total);
        feed.abort();
        drain.abort();
    }
}

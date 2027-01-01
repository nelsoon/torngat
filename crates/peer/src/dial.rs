//! The dialer: one HTTP/2 connection per member dialed (two for a leader that customers' calls are
//! passed on to: `Lane`), over TLS 1.3 with the pki crate's peer
//! client configuration, which accepts only that member's peer certificate with the key recorded
//! for it.
//!
//! One TLS configuration (and its sessions, resumed without a new check) per member and recorded
//! key: when the record changes (its key, its name or its address), the configuration and the
//! connection are made again. The connection leaves from this member's own recorded address, so
//! that the other members' listeners, which take connections only from members' addresses, see
//! that one. A connection kept past its age ([`DIAL_CONNECTION_AGE`] ±10%) is replaced: a new one
//! is made in the background, eagerly, and taken in its place once it is up, so that no call waits
//! for a handshake; the new one presents the certificate held then (a renewed one).

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tonic::transport::{Channel, Endpoint};
use torngat_api::Name;
use torngat_pki::PeerCert;
use torngat_proto::peer::v1::Envelope;
use torngat_store::{ClusterUid, NodeId};

use crate::members::{Member, Records, Roster};
use crate::trust::HandOvers;
use crate::{
    CONNECT_TIMEOUT, DIAL_CONNECTION_AGE, HANDSHAKE_TIMEOUT, KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT,
    Limits, LogLimit, MAX_CALLS_QUEUED, MAX_IN_FLIGHT_PER_MEMBER, Protocol, RENEW_RETRY, Who,
};

/// Why a call to a member was not made or not answered. Its text names no secret, and nothing a
/// peer sent but a status code and a bounded message.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CallError {
    #[error("member {0} has no record here")]
    NotMember(NodeId),
    #[error("member {0} is removed: not dialed")]
    Removed(NodeId),
    #[error("the member records cannot be read now")]
    Unavailable,
    #[error("tls configuration for member {0}: {1}")]
    Tls(NodeId, String),
    #[error("a message of {0} bytes, over the limit of {1}")]
    TooLarge(usize, usize),
    #[error("member {id} answered {code:?}: {message}")]
    Status {
        id: NodeId,
        code: tonic::Code,
        message: String,
    },
    #[error("member {0} did not answer in time")]
    Timeout(NodeId),
    #[error("member {0} answered with {1}")]
    Answer(NodeId, &'static str),
}

impl CallError {
    pub(crate) fn status(id: NodeId, s: &tonic::Status) -> Self {
        Self::Status {
            id,
            code: s.code(),
            message: crate::shown(s.message()),
        }
    }
}

/// A connection made for a member's record as it was, when its replacement is due (at its age,
/// jittered; after a failed replacement, [`RENEW_RETRY`] later), and whether its replacement is
/// being made.
#[derive(Debug)]
struct Dialed {
    member: Member,
    source: Option<IpAddr>,
    channel: Channel,
    renew_at: Instant,
    renewing: bool,
}

/// What a kept connection carries: each member has one for each, so that customers' calls, of up to
/// 1 MiB, never stand before one of Raft's in a queue or in a connection's window.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum Lane {
    /// Raft's calls and what members ask of each other beside it.
    Members,
    /// Customers' calls passed on ([`crate::customers`]).
    Customers,
}

type DialedMap = Arc<Mutex<HashMap<(NodeId, Lane), Dialed>>>;

/// A source of samples for the jitter of a connection's age ([`crate::jittered`]).
pub(crate) type Jitter = Arc<dyn Fn() -> u64 + Send + Sync>;

/// Dials the other members, as this member (`own`), presenting its peer certificate.
pub struct Dialer {
    own: NodeId,
    cluster: ClusterUid,
    protocol: Protocol,
    ca_der: Vec<u8>,
    cert: Arc<PeerCert>,
    roster: Arc<dyn Roster>,
    dialed: DialedMap,
    log: LogLimit,
    connection_age: Duration,
    jitter: Jitter,
    renew_retry: Duration,
    /// How long a replacement waits before it connects (tests: a slow replacement).
    #[cfg(test)]
    renew_delay: Duration,
    term_jump: u64,
    /// The replica's noted hand-overs, shared with its listeners ([`Dialer::hand_overs`]).
    hand_overs: Arc<HandOvers>,
}

impl std::fmt::Debug for Dialer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Dialer")
            .field("own", &self.own)
            .finish_non_exhaustive()
    }
}

impl Dialer {
    pub fn new(
        own: NodeId,
        cluster: ClusterUid,
        ca_der: &[u8],
        cert: Arc<PeerCert>,
        roster: Arc<dyn Roster>,
    ) -> Self {
        Self {
            own,
            cluster,
            protocol: Protocol::current(),
            ca_der: ca_der.to_vec(),
            cert,
            roster,
            dialed: Arc::default(),
            log: LogLimit::default(),
            connection_age: DIAL_CONNECTION_AGE,
            jitter: Arc::new(crate::jitter_sample),
            renew_retry: RENEW_RETRY,
            #[cfg(test)]
            renew_delay: Duration::ZERO,
            term_jump: Limits::DEFAULT.term_jump,
            hand_overs: Arc::default(),
        }
    }

    /// Replaces a connection at `age` ±10% (by default [`DIAL_CONNECTION_AGE`]; tests shorten it).
    #[cfg(test)]
    pub(crate) fn with_connection_age(mut self, age: Duration) -> Self {
        self.connection_age = age;
        self
    }

    /// Draws the jitter of each connection's age from `jitter` (tests).
    #[cfg(test)]
    pub(crate) fn with_jitter(mut self, jitter: Jitter) -> Self {
        self.jitter = jitter;
        self
    }

    /// Tries a failed replacement again after `retry` (by default [`RENEW_RETRY`]; tests shorten
    /// it).
    #[cfg(test)]
    pub(crate) fn with_renew_retry(mut self, retry: Duration) -> Self {
        self.renew_retry = retry;
        self
    }

    /// Waits `delay` before each replacement connects (tests).
    #[cfg(test)]
    pub(crate) fn with_renew_delay(mut self, delay: Duration) -> Self {
        self.renew_delay = delay;
        self
    }

    /// The bounds `limits` the listener of this member also uses: here how far above the term of
    /// a request the vote of its answer may be ([`Limits::term_jump`]; tests shorten it).
    #[cfg(test)]
    pub(crate) fn with_limits(mut self, limits: &Limits) -> Self {
        self.term_jump = limits.term_jump;
        self
    }

    pub(crate) fn term_jump(&self) -> u64 {
        self.term_jump
    }

    /// The age of a connection made now.
    pub(crate) fn age(&self) -> Duration {
        crate::jittered(self.connection_age, (self.jitter)())
    }

    /// The member's protocol numbers (by default [`Protocol::current`]): requests go in its
    /// active number, which the cluster's decision changes through [`Protocol::set_active`] on
    /// this value or a clone of it (the listener's [`crate::Authority`] takes the same).
    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = protocol;
        self
    }

    /// The replica's noted hand-overs (#205 205-A): its own, noted as they are sent, and those its
    /// listeners take ([`crate::Authority::with_hand_overs`]).
    pub fn hand_overs(&self) -> &Arc<HandOvers> {
        &self.hand_overs
    }

    pub fn protocol(&self) -> &Protocol {
        &self.protocol
    }

    pub fn own(&self) -> NodeId {
        self.own
    }

    /// The envelope of a request to `to`, in the active protocol number of now (the answer is
    /// checked against the number this envelope carries).
    pub(crate) fn envelope(&self, to: NodeId) -> Envelope {
        Envelope {
            protocol: self.protocol.active(),
            cluster_uid: self.cluster.as_bytes().to_vec(),
            from_id: self.own,
            to_id: to,
        }
    }

    /// Checks an answer's envelope from `from`: this cluster, from that member, to this one, in
    /// the protocol `sent` of the request.
    pub(crate) fn check_answer(
        &self,
        from: NodeId,
        sent: u32,
        envelope: Option<&Envelope>,
    ) -> Result<(), CallError> {
        let e = envelope.ok_or(CallError::Answer(from, "no envelope"))?;
        if e.protocol != sent {
            return Err(CallError::Answer(from, "another protocol number"));
        }
        if e.cluster_uid.as_slice() != self.cluster.as_bytes() {
            return Err(CallError::Answer(from, "another cluster's uid"));
        }
        if e.from_id != from || e.to_id != self.own {
            return Err(CallError::Answer(from, "another sender or receiver"));
        }
        Ok(())
    }

    /// The connection to `target`, made again when its record has changed since.
    pub(crate) fn channel(&self, target: NodeId) -> Result<Channel, CallError> {
        self.channel_of(target, Lane::Members)
    }

    /// [`Dialer::channel`], the one of `lane`.
    pub(crate) fn channel_of(&self, target: NodeId, lane: Lane) -> Result<Channel, CallError> {
        let records = self.roster.members().ok_or(CallError::Unavailable)?;
        let mut dialed = self.dialed.lock().unwrap_or_else(PoisonError::into_inner);
        // Connections to members removed or gone since go.
        dialed.retain(|(id, _), _| records.by_id(*id).is_some_and(|m| !m.removed));
        let member = match records.by_id(target) {
            Some(m) if !m.removed => m.clone(),
            // Its connection, if any, goes.
            found => {
                dialed.remove(&(target, lane));
                return Err(match found {
                    Some(_) => CallError::Removed(target),
                    None => CallError::NotMember(target),
                });
            }
        };
        let source = records
            .by_id(self.own)
            .filter(|m| !m.removed)
            .map(|m| m.address.ip());
        if let Some(d) = dialed.get_mut(&(target, lane))
            && d.member == member
            && d.source == source
        {
            if !d.renewing && Instant::now() >= d.renew_at {
                d.renewing = self.renew((target, lane), &member, source);
            }
            return Ok(d.channel.clone());
        }
        let channel = self.connect(&member, source, lane)?;
        dialed.insert(
            (target, lane),
            Dialed {
                member,
                source,
                channel: channel.clone(),
                renew_at: Instant::now() + self.age(),
                renewing: false,
            },
        );
        Ok(channel)
    }

    /// Starts the replacement of the connection `kept` to a member (kept for `member` from `source`): a
    /// new connection made at once in the background, within [`CONNECT_TIMEOUT`] and
    /// [`HANDSHAKE_TIMEOUT`], put in the old one's place once it is up if the record there is
    /// still the same; the old one serves meanwhile, and its calls in progress end on it. On a
    /// failure the old one stays and a call tries again [`RENEW_RETRY`] later. Whether it was started (not
    /// without a runtime, nor without a TLS configuration).
    fn renew(&self, kept: (NodeId, Lane), member: &Member, source: Option<IpAddr>) -> bool {
        let target = kept.0;
        let Ok(handle) = tokio::runtime::Handle::try_current() else {
            return false;
        };
        let Ok((endpoint, connector)) = self.endpoint(member, source, kept.1) else {
            return false;
        };
        let dialed = self.dialed.clone();
        let member = member.clone();
        let age = self.age();
        let retry = self.renew_retry;
        #[cfg(test)]
        let delay = self.renew_delay;
        handle.spawn(async move {
            #[cfg(test)]
            tokio::time::sleep(delay).await;
            let made = tokio::time::timeout(
                CONNECT_TIMEOUT + HANDSHAKE_TIMEOUT,
                endpoint.connect_with_connector(connector),
            )
            .await;
            let mut dialed = dialed.lock().unwrap_or_else(PoisonError::into_inner);
            let Some(d) = dialed
                .get_mut(&kept)
                .filter(|d| d.member == member && d.source == source)
            else {
                return;
            };
            d.renewing = false;
            let wait = match made {
                Ok(Ok(channel)) => {
                    d.channel = channel;
                    age
                }
                Ok(Err(e)) => {
                    tracing::debug!(member = target, error = %e, "a connection's replacement failed");
                    retry
                }
                Err(_) => {
                    tracing::debug!(member = target, "a connection's replacement timed out");
                    retry
                }
            };
            d.renew_at = Instant::now() + wait;
        });
        true
    }

    /// The record of `target` here, if it has one that is not removed.
    pub(crate) fn current(&self, target: NodeId) -> Result<Member, CallError> {
        match self
            .roster
            .members()
            .ok_or(CallError::Unavailable)?
            .by_id(target)
        {
            Some(m) if !m.removed => Ok(m.clone()),
            Some(_) => Err(CallError::Removed(target)),
            None => Err(CallError::NotMember(target)),
        }
    }

    /// A new connection to `member` as the caller names it, not as this replica's records hold
    /// it (the meeting rule's call to an old voter, whose record is removed here:
    /// [`crate::recovered::tell`]), verified for its name and pinned key, from this member's own
    /// recorded address. Not kept: one per call (also the probe's, [`crate::read`]).
    pub(crate) fn channel_to(&self, member: &Member) -> Result<Channel, CallError> {
        let source = self
            .roster
            .members()
            .ok_or(CallError::Unavailable)?
            .by_id(self.own)
            .filter(|m| !m.removed)
            .map(|m| m.address.ip());
        self.connect(member, source, Lane::Members)
    }

    /// A new connection to `member` as the caller names it, from `source` as the caller gives
    /// it: a joining replica's ask of its named leader (#404, [`crate::leader::ask_named`]),
    /// which holds no record of itself yet to take its address from. Verified for `member`'s name
    /// and key; not kept.
    pub(crate) fn channel_from(
        &self,
        member: &Member,
        source: IpAddr,
    ) -> Result<Channel, CallError> {
        self.connect(member, Some(source), Lane::Members)
    }

    /// Logs at error, once a minute per cause and member, a failure Raft sees only as
    /// "unreachable" but that no retry repairs ([`lasting`]).
    pub(crate) fn report(&self, e: &CallError) {
        let Some((cause, who)) = lasting(e) else {
            return;
        };
        let Some(held) = self.log.due(cause, who.clone()) else {
            return;
        };
        if cause == TERM {
            tracing::error!(
                error = %e,
                ?who,
                held,
                "a member's term is too far from this one's: if this member was away for long, \
                 take its role away and give it back"
            );
        } else {
            tracing::error!(error = %e, held, "a call to another member cannot succeed as it is");
        }
    }

    /// Whether the connection kept to `target` is being replaced (tests).
    #[cfg(test)]
    pub(crate) fn renewing(&self, target: NodeId) -> bool {
        self.dialed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&(target, Lane::Members))
            .is_some_and(|d| d.renewing)
    }

    /// The members with a connection kept (tests).
    #[cfg(test)]
    pub(crate) fn dialed(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self
            .dialed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// A new connection (made at its first call) to `member`, verified for its name and recorded
    /// key, with a TLS configuration of its own.
    fn connect(
        &self,
        member: &Member,
        source: Option<IpAddr>,
        lane: Lane,
    ) -> Result<Channel, CallError> {
        let (endpoint, connector) = self.endpoint(member, source, lane)?;
        Ok(endpoint.connect_with_connector_lazy(connector))
    }

    /// The endpoint and the connector of a new connection to `member` from `source`: its TCP
    /// connection within [`CONNECT_TIMEOUT`], then its handshake within [`HANDSHAKE_TIMEOUT`]. The
    /// calls that wait for it end at limits of their own, but a snapshot's, which has these alone.
    fn endpoint(
        &self,
        member: &Member,
        source: Option<IpAddr>,
        lane: Lane,
    ) -> Result<
        (
            Endpoint,
            impl tower::Service<http::Uri, Response = Io, Error = std::io::Error, Future: Send>
            + Send
            + 'static,
        ),
        CallError,
    > {
        let tls_err = |e: String| CallError::Tls(member.id, e);
        let mut config = torngat_pki::member::peer_client_config(
            &self.ca_der,
            self.cert.clone(),
            &member.node,
            &member.spki_sha256,
        )
        .map_err(|e| tls_err(e.to_string()))?;
        config.alpn_protocols = vec![b"h2".to_vec()];
        let tls = tokio_rustls::TlsConnector::from(Arc::new(config));
        let name = server_name(&member.node).map_err(tls_err)?;
        let address = member.address;
        let connector = tower::service_fn(move |_: http::Uri| {
            let (tls, name) = (tls.clone(), name.clone());
            async move {
                let tcp = tcp_connect(address, source).await?;
                let tls = tokio::time::timeout(HANDSHAKE_TIMEOUT, tls.connect(name, tcp))
                    .await
                    .map_err(|_| timed_out("TLS handshake with a member"))??;
                Ok::<_, std::io::Error>(hyper_util::rt::TokioIo::new(tls))
            }
        });
        // No `connect_timeout`: tonic's bounds the whole connector, the TLS handshake too.
        let endpoint = Endpoint::from_static("http://peer.invalid")
            .buffer_size(MAX_CALLS_QUEUED)
            .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
            .keep_alive_timeout(KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true);
        let endpoint = match lane {
            // As many as the listener's gate takes: one more waits here for an answer, and is not
            // refused there, as a connection may have more streams than that (`Limits::streams`).
            Lane::Members => endpoint.concurrency_limit(MAX_IN_FLIGHT_PER_MEMBER),
            Lane::Customers => endpoint,
        };
        Ok((endpoint, connector))
    }
}

/// A connection to a member as it is made: TCP from its source, then TLS.
type Io = hyper_util::rt::TokioIo<tokio_rustls::client::TlsStream<tokio::net::TcpStream>>;

fn server_name(node: &Name) -> Result<rustls::pki_types::ServerName<'static>, String> {
    rustls::pki_types::ServerName::try_from(torngat_pki::member::peer_dns_name(node))
        .map_err(|e| e.to_string())
}

fn timed_out(what: &str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::TimedOut, format!("{what} timed out"))
}

/// A TCP connection to `address`, from `source` when given, within [`CONNECT_TIMEOUT`].
pub(crate) async fn tcp_connect(
    address: SocketAddr,
    source: Option<IpAddr>,
) -> std::io::Result<tokio::net::TcpStream> {
    let socket = if address.is_ipv4() {
        tokio::net::TcpSocket::new_v4()?
    } else {
        tokio::net::TcpSocket::new_v6()?
    };
    if let Some(ip) = source {
        socket.bind(SocketAddr::new(ip, 0))?;
    }
    let tcp = tokio::time::timeout(CONNECT_TIMEOUT, socket.connect(address))
        .await
        .map_err(|_| timed_out("TCP connection to a member"))??;
    tcp.set_nodelay(true)?;
    Ok(tcp)
}

/// The cause [`Dialer::report`] logs for a term too far from the other member's.
const TERM: &str = "term";

/// Whether a failed call is one that no retry repairs, and its cause and member for
/// [`Dialer::report`]: a snapshot over the bound, this member refused as removed, a protocol
/// number the other member does not support, an answer whose vote is too far above the request's
/// term or a request refused for a term too far above the other member's ([`TERM`]: on a leader
/// whose member was away for long, or a standby's), or an append's answer that does not answer
/// its request ([`crate::trust`]).
pub(crate) fn lasting(e: &CallError) -> Option<(&'static str, Who)> {
    use crate::trust::{
        ACCEPTED_OUTSIDE, ANSWER_TERM_TOO_FAR, CONFLICT_ELSEWHERE, REQUEST_TERM_TOO_FAR,
        VOTE_NOT_HIGHER,
    };
    Some(match e {
        CallError::Answer(id, ANSWER_TERM_TOO_FAR) => (TERM, Who::Member(*id)),
        CallError::Status {
            id,
            code: tonic::Code::InvalidArgument,
            message,
        } if message == REQUEST_TERM_TOO_FAR => (TERM, Who::Member(*id)),
        CallError::Answer(id, ACCEPTED_OUTSIDE | CONFLICT_ELSEWHERE | VOTE_NOT_HIGHER) => {
            ("answer", Who::Member(*id))
        }
        CallError::TooLarge(..) => ("too large", Who::Unknown),
        CallError::Status { id, code, message } if crate::read::is_removed(*code, message) => {
            ("removed", Who::Member(*id))
        }
        CallError::Status { id, code, message }
            if *code == tonic::Code::FailedPrecondition && message.starts_with("peer protocol") =>
        {
            ("protocol", Who::Member(*id))
        }
        _ => return None,
    })
}

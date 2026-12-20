//! The dialer: one HTTP/2 connection per member dialed, over TLS 1.3 with the pki crate's peer
//! client configuration, which accepts only that member's peer certificate with the key recorded
//! for it.
//!
//! One TLS configuration (and its sessions, resumed without a new check) per member and recorded
//! key: when the record changes (its key, its name or its address), the configuration and the
//! connection are made again. The connection leaves from this member's own recorded address, so
//! that the other members' listeners, which take connections only from members' addresses, see
//! that one.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex, PoisonError};

use tonic::transport::{Channel, Endpoint};
use torngat_api::Name;
use torngat_pki::PeerCert;
use torngat_proto::peer::v1::Envelope;
use torngat_store::{ClusterUid, NodeId};

use crate::members::{Member, Records, Roster};
use crate::{
    CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, Limits, LogLimit,
    Protocol, Who,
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

/// A connection made for a member's record as it was.
#[derive(Debug)]
struct Dialed {
    member: Member,
    source: Option<IpAddr>,
    channel: Channel,
}

/// Dials the other members, as this member (`own`), presenting its peer certificate.
pub struct Dialer {
    own: NodeId,
    cluster: ClusterUid,
    protocol: Protocol,
    ca_der: Vec<u8>,
    cert: Arc<PeerCert>,
    roster: Arc<dyn Roster>,
    dialed: Mutex<HashMap<NodeId, Dialed>>,
    log: LogLimit,
    term_jump: u64,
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
            dialed: Mutex::default(),
            log: LogLimit::default(),
            term_jump: Limits::DEFAULT.term_jump,
        }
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

    /// The member's protocol numbers (by default [`Protocol::current`]): requests go in its
    /// active number, which the cluster's decision changes through [`Protocol::set_active`] on
    /// this value or a clone of it (the listener's [`crate::Authority`] takes the same).
    pub fn with_protocol(mut self, protocol: Protocol) -> Self {
        self.protocol = protocol;
        self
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
        let records = self.roster.members().ok_or(CallError::Unavailable)?;
        let mut dialed = self.dialed.lock().unwrap_or_else(PoisonError::into_inner);
        // Connections to members removed or gone since go.
        dialed.retain(|id, _| records.by_id(*id).is_some_and(|m| !m.removed));
        let member = match records.by_id(target) {
            Some(m) if !m.removed => m.clone(),
            // Its connection, if any, goes.
            found => {
                dialed.remove(&target);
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
        if let Some(d) = dialed.get(&target)
            && d.member == member
            && d.source == source
        {
            return Ok(d.channel.clone());
        }
        let channel = self.connect(&member, source)?;
        dialed.insert(
            target,
            Dialed {
                member,
                source,
                channel: channel.clone(),
            },
        );
        Ok(channel)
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
        self.connect(member, source)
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
        self.connect(member, Some(source))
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

    /// The members with a connection kept (tests).
    #[cfg(test)]
    pub(crate) fn dialed(&self) -> Vec<NodeId> {
        let mut ids: Vec<NodeId> = self
            .dialed
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .keys()
            .copied()
            .collect();
        ids.sort_unstable();
        ids
    }

    /// A new connection (made at its first call) to `member`, verified for its name and recorded
    /// key, with a TLS configuration of its own.
    fn connect(&self, member: &Member, source: Option<IpAddr>) -> Result<Channel, CallError> {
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
        Ok(Endpoint::from_static("http://peer.invalid")
            .connect_timeout(CONNECT_TIMEOUT)
            .http2_keep_alive_interval(KEEPALIVE_INTERVAL)
            .keep_alive_timeout(KEEPALIVE_TIMEOUT)
            .keep_alive_while_idle(true)
            .connect_with_connector_lazy(connector))
    }
}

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

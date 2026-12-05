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
    CONNECT_TIMEOUT, HANDSHAKE_TIMEOUT, KEEPALIVE_INTERVAL, KEEPALIVE_TIMEOUT, PEER_PROTOCOL,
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
    protocol: u32,
    ca_der: Vec<u8>,
    cert: Arc<PeerCert>,
    roster: Arc<dyn Roster>,
    dialed: Mutex<HashMap<NodeId, Dialed>>,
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
            protocol: PEER_PROTOCOL,
            ca_der: ca_der.to_vec(),
            cert,
            roster,
            dialed: Mutex::default(),
        }
    }

    /// Speaks another protocol number than [`PEER_PROTOCOL`] (tests of the acceptance rule).
    #[cfg(test)]
    pub(crate) fn with_protocol(mut self, protocol: u32) -> Self {
        self.protocol = protocol;
        self
    }

    pub fn own(&self) -> NodeId {
        self.own
    }

    /// The envelope of a request to `to`.
    pub(crate) fn envelope(&self, to: NodeId) -> Envelope {
        Envelope {
            protocol: self.protocol,
            cluster_uid: self.cluster.as_bytes().to_vec(),
            from_id: self.own,
            to_id: to,
        }
    }

    /// Checks an answer's envelope from `from`: this cluster, from that member, to this one, in
    /// the protocol of the request.
    pub(crate) fn check_answer(
        &self,
        from: NodeId,
        envelope: Option<&Envelope>,
    ) -> Result<(), CallError> {
        let e = envelope.ok_or(CallError::Answer(from, "no envelope"))?;
        if e.protocol != self.protocol {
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

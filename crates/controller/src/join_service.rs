//! The join endpoint, the serving program's half (#144 S2-3a-2, owner's decisions Q371 a,
//! Q372 a): it ends the joining node's TLS ([`serve_join`]), bounds the work any caller can
//! make, checks the request's version and the node's name, limits `RenewWithToken`'s attempts by
//! source, and asks the join's operations on its handle for the rest: `Join.FileKey` (`Join`),
//! `Join.Begin` (`BeginTpmJoin`), `Join.Finish` (`FinishTpmJoin`), `Join.Resume` (`ResumeJoin`)
//! and `Join.RenewWithToken` (`RenewWithToken`), the controller program's (`crate::join`). It
//! holds no CA, no record and no open challenge, and logs nothing: the operation writes the
//! join's log lines, with the caller's address this half gives it.
//!
//! The secrets a node sends are moved out of its request into erasing values before anything is
//! checked, and erased when the operation ends. The operations' refusals come back with the code
//! and the message the endpoint answered before the split ([`op_status`]).

use std::collections::{HashMap, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tonic::{Request, Response, Status};
use torngat_api::Name;
use torngat_proto::v1::join_server::Join;
use torngat_proto::v1::{
    JoinRequest, JoinResponse, RenewWithTokenRequest, ResumeJoinRequest, TpmChallenge,
    TpmJoinAnswer, TpmJoinRequest,
};
use torngat_seam::{BootQuote, Certificate, FileKeyJoin, Seam, Secret, TpmAnswer, TpmJoin};

use crate::service::{RENEWAL_INTERVAL, check_version, op_status};

/// Largest join message accepted by the transport: the answer of `FinishTpmJoin` carries the
/// node's boot event log, up to [`torngat_attest::boot::MAX_LOG_BYTES`] (1 MiB), with room for the
/// rest. Every other join message is refused over
/// [`torngat_proto::codec::MAX_JOIN_MESSAGE_BYTES`] (16 KiB) before it is decoded: a CSR is well
/// under 1 KiB, an EK certificate a few KiB.
pub const MAX_JOIN_REQUEST: usize = torngat_attest::boot::MAX_LOG_BYTES + 64 * 1024;
/// Join requests handled at once across all callers; more are shed.
pub const MAX_CONCURRENT_JOINS: usize = 16;
/// Pending connections on the join endpoint ([`crate::tls::listen`]): 128, what `TcpListener::bind`
/// gave before, now set rather than left to the library. Nodes join one by one or a rack at a time,
/// not as a fleet, and anyone can connect here: a longer queue would only let a flood hold more
/// connections for the accept loop to take and shed ([`JOIN_HANDSHAKES`]).
pub const JOIN_BACKLOG: u32 = 128;
/// TLS handshakes in progress on the join endpoint: at most 256 at once (more connections are
/// closed), 10 seconds each.
pub const JOIN_HANDSHAKES: crate::tls::Handshakes = crate::tls::Handshakes {
    max: 256,
    timeout: Duration::from_secs(10),
};

/// The join endpoint's service: the serving program's handle, whose operations enroll, and the
/// attempt limit of `RenewWithToken`.
#[derive(Clone)]
pub struct JoinService {
    seam: Seam,
    /// `RenewWithToken` attempts, by source.
    renewal_sources: Arc<SourceLimit>,
}

impl std::fmt::Debug for JoinService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinService").finish_non_exhaustive()
    }
}

impl JoinService {
    /// Joins through `seam`'s operations (a handle given none answers every call
    /// `UNIMPLEMENTED`).
    pub fn new(seam: Seam) -> Self {
        Self {
            seam,
            renewal_sources: Arc::default(),
        }
    }
}

/// Where a request comes from, for [`SourceLimit`]: an IPv4 address, or an IPv6 /64 (what one
/// host usually has to itself).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Source {
    V4(Ipv4Addr),
    V6([u8; 8]),
}

impl Source {
    fn of(ip: IpAddr) -> Self {
        match ip {
            IpAddr::V4(a) => Self::V4(a),
            IpAddr::V6(a) => match a.to_ipv4_mapped() {
                // An IPv4 client of a dual-stack socket.
                Some(v4) => Self::V4(v4),
                None => {
                    let mut net = [0; 8];
                    net.copy_from_slice(&a.octets()[..8]);
                    Self::V6(net)
                }
            },
        }
    }
}

/// Sources remembered at most: past it the oldest is forgotten (see [`SourceLimit::allow`]).
pub const MAX_RENEWAL_SOURCES: usize = 4096;

/// At most one `RenewWithToken` attempt per [`Source`] per [`RENEWAL_INTERVAL`], refused or not.
/// It bounds the work strangers can make; it guards no secret (256 random bits). Entries are kept
/// in the order they came, so that expired ones are dropped from the front without a scan. The
/// serving program's memory (spec 5.1): the operation has no limit of its own (S2-N7).
#[derive(Debug)]
struct SourceLimit {
    max: usize,
    seen: Mutex<Seen>,
}

/// The sources of a [`SourceLimit`]: when each last tried, and the same in the order they came.
#[derive(Debug, Default)]
struct Seen {
    last: HashMap<Source, Instant>,
    order: VecDeque<(Source, Instant)>,
}

impl Default for SourceLimit {
    fn default() -> Self {
        Self::with_max(MAX_RENEWAL_SOURCES)
    }
}

impl SourceLimit {
    fn with_max(max: usize) -> Self {
        Self {
            max: max.max(1),
            seen: Mutex::default(),
        }
    }

    /// Takes `source`'s attempt at `now`, unless it had one less than [`RENEWAL_INTERVAL`]
    /// before. Once it holds its maximum of sources, the oldest is forgotten rather than the
    /// newcomer refused: refusing would let whoever has that many addresses keep every node from
    /// renewing, while forgetting only lets such a caller try somewhat more often, which the
    /// endpoint's concurrency limit still bounds.
    fn allow(&self, source: Source, now: Instant) -> bool {
        let mut seen = self.seen.lock().unwrap_or_else(PoisonError::into_inner);
        let Seen { last, order } = &mut *seen;
        // Expired ones, from the front; then, only to make room for a newcomer, the oldest.
        while let Some(&(s, t)) = order.front() {
            let expired = now.saturating_duration_since(t) >= RENEWAL_INTERVAL;
            if !expired && (last.contains_key(&source) || last.len() < self.max) {
                break;
            }
            order.pop_front();
            if last.get(&s) == Some(&t) {
                last.remove(&s);
            }
        }
        if last.contains_key(&source) {
            return false;
        }
        last.insert(source, now);
        order.push_back((source, now));
        true
    }

    #[cfg(test)]
    fn len(&self) -> usize {
        self.seen
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .last
            .len()
    }
}

fn node_name(s: String) -> Result<Name, Status> {
    Name::new(s).map_err(|_| Status::invalid_argument("invalid node name"))
}

fn response(cert: Certificate) -> Response<JoinResponse> {
    Response::new(JoinResponse {
        cert_chain_pem: cert.chain_pem,
    })
}

/// Each RPC: the caller's address, the secrets moved into erasing values, the version (not for
/// `FinishTpmJoin`, which never checked one), the name where there is one, for `RenewWithToken`
/// the attempt limit; then the operation, whose refusal is answered as it was before the split.
#[tonic::async_trait]
impl Join for JoinService {
    async fn join(&self, req: Request<JoinRequest>) -> Result<Response<JoinResponse>, Status> {
        let peer = req.remote_addr();
        let JoinRequest {
            api_version,
            token_id,
            token_secret,
            node_name: name,
            csr_der,
        } = req.into_inner();
        let token_secret = Secret::new(token_secret);
        check_version(&api_version)?;
        let join = FileKeyJoin {
            node: node_name(name)?,
            token_id,
            token_secret,
            csr_der,
            peer,
        };
        let cert = self.seam.join_file_key(join).await.map_err(op_status)?;
        Ok(response(cert))
    }

    async fn resume_join(
        &self,
        req: Request<ResumeJoinRequest>,
    ) -> Result<Response<JoinResponse>, Status> {
        let peer = req.remote_addr();
        let r = req.into_inner();
        check_version(&r.api_version)?;
        let node = node_name(r.node_name)?;
        let cert = self
            .seam
            .join_resume(node, r.csr_der, peer)
            .await
            .map_err(op_status)?;
        Ok(response(cert))
    }

    async fn renew_with_token(
        &self,
        req: Request<RenewWithTokenRequest>,
    ) -> Result<Response<JoinResponse>, Status> {
        let peer = req.remote_addr();
        let RenewWithTokenRequest {
            api_version,
            token,
            csr_der,
        } = req.into_inner();
        let token = Secret::from(token);
        check_version(&api_version)?;
        // One attempt a minute per source, refused or not, before the token is looked at.
        // Without a peer address (never over TCP), one shared source.
        let source = Source::of(peer.map_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED), |a| a.ip()));
        if !self.renewal_sources.allow(source, Instant::now()) {
            return Err(Status::resource_exhausted(
                "too many renewal attempts from this address, retry in a minute",
            ));
        }
        let cert = self
            .seam
            .join_renew_with_token(token, csr_der, peer)
            .await
            .map_err(op_status)?;
        Ok(response(cert))
    }

    async fn begin_tpm_join(
        &self,
        req: Request<TpmJoinRequest>,
    ) -> Result<Response<TpmChallenge>, Status> {
        let TpmJoinRequest {
            api_version,
            token_id,
            token_secret,
            node_name: name,
            csr_der,
            ek_cert_der,
            ak_public,
            node_key_public,
            root_disk,
        } = req.into_inner();
        let token_secret = Secret::new(token_secret);
        check_version(&api_version)?;
        let join = TpmJoin {
            node: node_name(name)?,
            token_id,
            token_secret,
            csr_der,
            ek_cert_der,
            ak_public,
            node_key_public,
            root_disk,
        };
        let c = self.seam.join_begin(join).await.map_err(op_status)?;
        Ok(Response::new(TpmChallenge {
            challenge_id: c.challenge_id,
            id_object: c.id_object,
            encrypted_secret: c.encrypted_secret,
            nonce: c.nonce,
        }))
    }

    async fn finish_tpm_join(
        &self,
        req: Request<TpmJoinAnswer>,
    ) -> Result<Response<JoinResponse>, Status> {
        let peer = req.remote_addr();
        let TpmJoinAnswer {
            challenge_id,
            activated_secret,
            certify_attest,
            certify_signature,
            boot,
        } = req.into_inner();
        // The attestation key's public part is for a proof on request, not at join: left out.
        let boot = boot.map(|q| BootQuote {
            quote: q.quote,
            signature: q.signature,
            pcr7: q.pcr7,
            pcr11: q.pcr11,
            event_log: q.event_log,
        });
        let answer = TpmAnswer {
            challenge_id,
            activated_secret: Secret::new(activated_secret),
            certify_attest,
            certify_signature,
            boot,
            peer,
        };
        let cert = self.seam.join_finish(answer).await.map_err(op_status)?;
        Ok(response(cert))
    }
}

/// Serves enrollment on `listener` with server-only TLS, presenting the controller's certificate,
/// until `stop` ([`crate::Stop`]). With `pass`, a connection is first offered to it, before any
/// TLS: while this controller does not lead, it is passed on to the leader's join endpoint
/// ([`crate::join_pass`]). Without, every connection is served here, as by a controller of the
/// version before (off the leader, a call is answered `UNAVAILABLE`).
pub async fn serve_join(
    svc: JoinService,
    listener: tokio::net::TcpListener,
    cert: Arc<crate::tls::CertSlot>,
    pass: Option<crate::join_pass::JoinPass>,
    stop: crate::Stop,
) -> Result<(), crate::ServeError> {
    let config = crate::tls::server_config(cert, None)?;
    let divert = pass.map(|p| Arc::new(p) as Arc<dyn crate::tls::Divert>);
    let incoming =
        crate::tls::incoming_diverted(listener, config, JOIN_HANDSHAKES, divert, stop.clone());
    // Unauthenticated endpoint: bound the work any caller can create.
    let server = tonic::transport::Server::builder()
        .timeout(std::time::Duration::from_secs(30))
        .concurrency_limit_per_connection(2)
        .max_concurrent_streams(2)
        // Outermost first: shed what the concurrency limit cannot take right now.
        .layer(tower::load_shed::LoadShedLayer::new())
        .layer(tower::limit::GlobalConcurrencyLimitLayer::new(
            MAX_CONCURRENT_JOINS,
        ))
        .add_service(
            torngat_proto::v1::join_server::JoinServer::new(svc)
                .max_decoding_message_size(MAX_JOIN_REQUEST),
        )
        .serve_with_incoming_shutdown(incoming, stop.clone().handshakes_over());
    Ok(stop.bound(server).await?)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    fn ip(s: &str) -> Source {
        Source::of(s.parse().unwrap())
    }

    /// What this endpoint takes of `FinishTpmJoin` crosses the seam's socket as `Join.Finish`
    /// (#144) with room for what the serving program adds: the seam's bound holds it.
    #[test]
    fn the_seam_takes_the_largest_join_finish() {
        const { assert!(torngat_proto::seam::MAX_JOIN_FINISH_BYTES >= MAX_JOIN_REQUEST + 64 * 1024) };
    }

    #[test]
    fn sources_are_ipv4_addresses_or_ipv6_64s() {
        assert_ne!(ip("192.0.2.1"), ip("192.0.2.2"));
        assert_eq!(ip("2001:db8:1:2::1"), ip("2001:db8:1:2:ffff::9"), "one /64");
        assert_ne!(ip("2001:db8:1:2::1"), ip("2001:db8:1:3::1"));
        // An IPv4 client of a dual-stack socket is its IPv4 address.
        assert_eq!(ip("::ffff:192.0.2.1"), ip("192.0.2.1"));
    }

    #[test]
    fn one_attempt_a_minute_per_source() {
        let limit = SourceLimit::default();
        let t0 = Instant::now();
        assert!(limit.allow(ip("192.0.2.1"), t0));
        assert!(!limit.allow(
            ip("192.0.2.1"),
            t0 + RENEWAL_INTERVAL - Duration::from_secs(1)
        ));
        assert!(limit.allow(ip("2001:db8::1"), t0));
        assert!(
            !limit.allow(ip("2001:db8::2"), t0),
            "another address of the same /64 shares its minute"
        );
        assert!(limit.allow(ip("192.0.2.2"), t0), "per source");
        // Once the minute has passed, the next one goes through; the old entries are gone.
        let t1 = t0 + RENEWAL_INTERVAL;
        assert!(limit.allow(ip("192.0.2.1"), t1));
        assert_eq!(limit.len(), 1);
        assert!(!limit.allow(ip("192.0.2.1"), t1));
    }

    #[test]
    fn a_full_limit_forgets_its_oldest_source() {
        let limit = SourceLimit::with_max(3);
        let t0 = Instant::now();
        let at = |s| t0 + Duration::from_secs(s);
        for (i, a) in ["192.0.2.1", "192.0.2.2", "192.0.2.3"].iter().enumerate() {
            assert!(limit.allow(ip(a), at(i as u64)));
        }
        // A newcomer is let in; the oldest is forgotten, the others are not.
        assert!(limit.allow(ip("192.0.2.4"), at(4)));
        assert_eq!(limit.len(), 3);
        assert!(!limit.allow(ip("192.0.2.2"), at(5)));
        assert!(!limit.allow(ip("192.0.2.4"), at(5)));
        assert!(limit.allow(ip("192.0.2.1"), at(5)), "forgotten");
        assert_eq!(limit.len(), 3);
    }
}

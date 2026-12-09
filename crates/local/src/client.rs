//! The controller program's side. The agent is not trusted: every answer is checked when it is
//! read ([`crate::message::Answer::decode`]), and the cluster CA certificate the first `hello`
//! names is pinned and never replaced by a later answer.

use std::path::Path;
use std::time::Duration;

use tokio::net::UnixStream;
use tokio::time::timeout;

use crate::frame::{FrameError, read_body, read_kind, write_frame};
use crate::message::{
    Answer, Chain, Code, ControllerCertificate, Csr, Hello, Membership, MessageError,
    NodeCertificate, NodeCsr, Outcome, PeerCertificate, Refusal, Report, Request,
};

/// The time an answer has to come. The certificate relays wait for the leader.
pub const ANSWER_WITHIN: Duration = Duration::from_secs(120);

/// Why a request got no answer the program can use.
#[derive(Debug, thiserror::Error)]
pub enum ClientError {
    /// The agent speaks another protocol: the program is to exit, to be started again from the
    /// executable on disk.
    #[error("the agent refused this protocol: {0}")]
    Protocol(String),
    /// The agent named a cluster CA other than the one pinned.
    #[error("the agent named another cluster CA than the one pinned: refused")]
    CaChanged,
    #[error("refused by the agent ({:?}): {}", .0.code, .0.detail)]
    Refused(Refusal),
    #[error("an answer of the wrong kind")]
    Unexpected,
    #[error("the agent closed the connection")]
    Closed,
    #[error("no answer in time")]
    Timeout,
    #[error("{0}")]
    Message(#[from] MessageError),
    #[error("{0}")]
    Frame(#[from] FrameError),
}

/// A connection to the agent's socket.
#[derive(Debug)]
pub struct Client {
    stream: UnixStream,
    ca: Option<Chain>,
}

impl Client {
    /// Connects to the socket at `path`. `ca` is the CA certificate the program pinned for its
    /// membership, if it did: no answer naming another is taken.
    pub async fn connect(path: &Path, ca: Option<Chain>) -> Result<Self, ClientError> {
        let stream = UnixStream::connect(path)
            .await
            .map_err(|e| ClientError::Frame(e.into()))?;
        Ok(Self { stream, ca })
    }

    /// The CA certificate pinned: the one given, or the first a `hello` named. The program keeps
    /// it with its membership.
    pub fn pinned_ca(&self) -> Option<&Chain> {
        self.ca.as_ref()
    }

    async fn ask(&mut self, r: Request) -> Result<Answer, ClientError> {
        let (kind, body) = r.encode();
        write_frame(&mut self.stream, kind, &body).await?;
        let read = async {
            let kind = read_kind(&mut self.stream)
                .await?
                .ok_or(ClientError::Closed)?;
            let body = read_body(&mut self.stream).await?;
            Ok::<_, ClientError>(Answer::decode(kind, &body)?)
        };
        match timeout(ANSWER_WITHIN, read)
            .await
            .map_err(|_| ClientError::Timeout)??
        {
            Answer::Refused(r) if r.code == Code::Protocol => Err(ClientError::Protocol(r.detail)),
            Answer::Refused(r) => Err(ClientError::Refused(r)),
            a => Ok(a),
        }
    }

    /// `hello`: the node's membership now, or `None` if it has not joined. The first CA named is
    /// pinned; another one later is refused.
    pub async fn hello(&mut self, release: &str) -> Result<Option<Membership>, ClientError> {
        self.hello_as(crate::PROTOCOL, release).await
    }

    /// `hello` with another protocol number: for tests of the agent's refusal.
    #[doc(hidden)]
    pub async fn hello_as(
        &mut self,
        protocol: u32,
        release: &str,
    ) -> Result<Option<Membership>, ClientError> {
        let Answer::Hello(m) = self
            .ask(Request::Hello(Hello {
                protocol,
                release: release.to_owned(),
            }))
            .await?
        else {
            return Err(ClientError::Unexpected);
        };
        if let Some(m) = &m {
            match &self.ca {
                Some(pinned) if !pinned.same_as(&m.ca) => return Err(ClientError::CaChanged),
                Some(_) => {}
                None => self.ca = Some(m.ca.clone()),
            }
        }
        Ok(m)
    }

    /// `peer_certificate`: the chain the leader issued for member `id`'s request.
    pub async fn peer_certificate(&mut self, id: u64, csr: Csr) -> Result<Chain, ClientError> {
        match self
            .ask(Request::PeerCertificate(PeerCertificate { id, csr }))
            .await?
        {
            Answer::PeerCertificate(i) => Ok(i.chain),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// `controller_certificate`: the chain the leader issued for the request.
    pub async fn controller_certificate(&mut self, csr: Csr) -> Result<Chain, ClientError> {
        match self
            .ask(Request::ControllerCertificate(ControllerCertificate {
                csr,
            }))
            .await?
        {
            Answer::ControllerCertificate(i) => Ok(i.chain),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// `node_csr`: the node's certificate request and its current chain.
    pub async fn node_csr(&mut self) -> Result<NodeCsr, ClientError> {
        match self.ask(Request::NodeCsr).await? {
            Answer::NodeCsr(n) => Ok(n),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// `node_certificate`: hands the agent a certificate for the node.
    pub async fn node_certificate(&mut self, chain: Chain) -> Result<Outcome, ClientError> {
        match self
            .ask(Request::NodeCertificate(NodeCertificate { chain }))
            .await?
        {
            Answer::NodeCertificate(o) => Ok(o),
            _ => Err(ClientError::Unexpected),
        }
    }

    /// `report`: the program's word on what it runs and holds.
    pub async fn report(&mut self, report: Report) -> Result<(), ClientError> {
        match self.ask(Request::Report(report)).await? {
            Answer::Report => Ok(()),
            _ => Err(ClientError::Unexpected),
        }
    }
}

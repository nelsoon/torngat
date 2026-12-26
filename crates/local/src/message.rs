//! The messages of version 1, their frame kinds and their JSON bodies.
//!
//! The controller program sends only [`Request`]s, the agent only [`Answer`]s. Decoding a frame
//! also checks what it carries ([`Request::decode`], [`Answer::decode`]): neither side takes a
//! value of the wrong form from the other. Nothing here is secret: the PEM fields take
//! certificates or certificate requests only ([`Csr`], [`Chain`]).

use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_api::node::{ControllerKeys, MemberKind, MemberLeader};

/// Requests (from the controller program).
pub mod kind {
    pub const HELLO: u8 = b'H';
    pub const PEER_CERTIFICATE: u8 = b'P';
    pub const CONTROLLER_CERTIFICATE: u8 = b'C';
    pub const NODE_CSR: u8 = b'N';
    pub const NODE_CHAIN: u8 = b'K';
    pub const NODE_CERTIFICATE: u8 = b'T';
    pub const REPORT: u8 = b'R';
    /// Answers (from the agent): the request's kind in lower case, or [`REFUSED`].
    pub const HELLO_ANSWER: u8 = b'h';
    pub const PEER_CERTIFICATE_ANSWER: u8 = b'p';
    pub const CONTROLLER_CERTIFICATE_ANSWER: u8 = b'c';
    pub const NODE_CSR_ANSWER: u8 = b'n';
    pub const NODE_CHAIN_ANSWER: u8 = b'k';
    pub const NODE_CERTIFICATE_ANSWER: u8 = b't';
    pub const REPORT_ANSWER: u8 = b'r';
    pub const REFUSED: u8 = b'E';
}

/// Longest `release` a hello may name.
pub const MAX_RELEASE: usize = 64;
/// Longest detail of a refusal.
pub const MAX_DETAIL: usize = 256;
/// Most certificates in a chain.
pub const MAX_CHAIN: usize = 8;

/// A frame whose kind or body is not one of this version's.
#[derive(Debug, thiserror::Error)]
pub enum MessageError {
    #[error("unknown frame kind {0:#04x}")]
    Kind(u8),
    /// Only the class of the error and where it is, and no source: serde's own error can quote
    /// the input, in its text and in its `Debug` form.
    #[error("malformed body ({class:?} error at line {line}, column {column})")]
    Body {
        class: serde_json::error::Category,
        line: usize,
        column: usize,
    },
    #[error("{0}")]
    Invalid(&'static str),
}

impl From<serde_json::Error> for MessageError {
    fn from(e: serde_json::Error) -> Self {
        Self::Body {
            class: e.classify(),
            line: e.line(),
            column: e.column(),
        }
    }
}

/// The blocks of `s` (DER), read strictly: from one to `most` blocks of `tag`, each its
/// `-----BEGIN <tag>-----` line, one or more lines of base64 only, its `-----END <tag>-----`
/// line; only white space around and between blocks. Anything else is refused: another tag (a
/// key), headers, text outside a block, a blank line inside one, a block cut short.
fn blocks_of(s: &str, tag: &str, most: usize) -> Result<Vec<Vec<u8>>, MessageError> {
    use base64::Engine as _;
    const BAD: MessageError = MessageError::Invalid("not PEM of the expected kind");
    let begin = format!("-----BEGIN {tag}-----");
    let end = format!("-----END {tag}-----");
    let base64_line = |l: &str| {
        !l.is_empty()
            && l.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"+/=".contains(&b))
    };
    let mut blocks = Vec::new();
    let mut inside: Option<String> = None;
    for line in s.trim().lines() {
        match &mut inside {
            None if line.trim().is_empty() => {}
            None if line == begin => inside = Some(String::new()),
            Some(b64) if line == end && !b64.is_empty() => {
                let der = base64::engine::general_purpose::STANDARD
                    .decode(b64.as_bytes())
                    .map_err(|_| BAD)?;
                blocks.push(der);
                inside = None;
            }
            Some(b64) if base64_line(line) => b64.push_str(line),
            _ => return Err(BAD),
        }
    }
    if inside.is_some() || blocks.is_empty() || blocks.len() > most {
        return Err(BAD);
    }
    Ok(blocks)
}

/// A string-backed PEM type: checked by [`blocks_of`] whenever it is made or read.
macro_rules! pem_type {
    ($(#[$doc:meta])* $name:ident, $tag:literal, $most:expr) => {
        $(#[$doc])*
        #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
        #[serde(try_from = "String", into = "String")]
        pub struct $name(String);

        impl TryFrom<String> for $name {
            type Error = MessageError;
            fn try_from(s: String) -> Result<Self, MessageError> {
                blocks_of(&s, $tag, $most)?;
                Ok(Self(s))
            }
        }

        impl From<$name> for String {
            fn from(c: $name) -> String {
                c.0
            }
        }

        impl $name {
            pub fn as_str(&self) -> &str {
                &self.0
            }

            /// Its blocks (DER), in order.
            fn blocks(&self) -> Vec<Vec<u8>> {
                // Checked when made.
                blocks_of(&self.0, $tag, $most).unwrap_or_default()
            }
        }
    };
}

pem_type!(
    /// A certificate request, PEM: exactly one `CERTIFICATE REQUEST` block and nothing else.
    Csr,
    "CERTIFICATE REQUEST",
    1
);
pem_type!(
    /// A certificate chain, PEM: one to [`MAX_CHAIN`] `CERTIFICATE` blocks and nothing else.
    Chain,
    "CERTIFICATE",
    MAX_CHAIN
);
pem_type!(
    /// One certificate, PEM: exactly one `CERTIFICATE` block and nothing else.
    Certificate,
    "CERTIFICATE",
    1
);

impl Chain {
    /// The certificates (DER), in order.
    pub fn der(&self) -> Vec<Vec<u8>> {
        self.blocks()
    }

    /// The same certificates, however the PEM is laid out.
    pub fn same_as(&self, other: &Chain) -> bool {
        self.der() == other.der()
    }
}

impl Csr {
    /// The request (DER).
    pub fn der(&self) -> Vec<u8> {
        self.blocks().concat()
    }
}

impl Certificate {
    /// The certificate (DER).
    pub fn der(&self) -> Vec<u8> {
        self.blocks().concat()
    }

    /// The same certificate, however the PEM is laid out.
    pub fn same_as(&self, other: &Certificate) -> bool {
        self.der() == other.der()
    }
}

/// `hello`: the first request of a connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Hello {
    pub protocol: u32,
    /// The program's release (as `torngatd --version` names it): letters, digits, `.`, `-`, `+`,
    /// `_`, at most [`MAX_RELEASE`].
    pub release: String,
}

/// The agent's answer to `hello` when the node has joined: what `node.json` says now.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Membership {
    /// The node's name.
    pub node: Name,
    /// The cluster CA certificate the node holds. The program pins it from an answer with a
    /// member section whose membership has not ended, and refuses another one later
    /// ([`crate::client::Client`]).
    pub ca: Certificate,
    /// The node's member section; absent when it has none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member: Option<Member>,
    /// Whether the program is to run the controller's services.
    pub services: bool,
    /// Whether the membership is over on the node's side.
    pub end: bool,
}

/// The node's member section, as `node.json` holds it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Member {
    /// Its Raft id (not 0).
    pub id: u64,
    /// The cluster uid of its store (32 lowercase hex digits).
    pub cluster: String,
    pub kind: MemberKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<std::net::SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bootstrap: Option<MemberLeader>,
}

/// `peer_certificate`: the first peer certificate of member `id`, or one after expiry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerCertificate {
    pub id: u64,
    pub csr: Csr,
}

/// `controller_certificate`: the leader-issued controller certificate for the request's key.
/// The leader issues it only with a peer certificate for the member key (one call,
/// `IssueMemberCertificates`): `peer_csr` is that key's request, required (a request without
/// one does not decode); the peer certificate the leader issues with it is not passed back.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ControllerCertificate {
    pub csr: Csr,
    pub peer_csr: Csr,
}

/// `node_certificate`: a certificate for the node, which the agent takes under its own rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCertificate {
    pub chain: Chain,
}

/// `report`: the program's word on what it runs and holds. Each report is the whole state, not a
/// change: a field absent means not held or not running (no services, no peer protocol spoken,
/// no controller key held), never "as before".
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Report {
    /// It runs the controller's services.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub services: Option<bool>,
    /// The peer protocol number it speaks.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peer_protocol: Option<u32>,
    /// The ids of the keys a leader needs that it holds (never the keys).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub controller_keys: Option<ControllerKeys>,
    /// It holds the keys a leader needs, as its own check of their files says (the cluster CA's
    /// key beside its own CA's certificate, the platform key readable): the agent gives the node
    /// the controller's role only while a fresh report says so. Absent: false.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub keys_held: bool,
    /// The member id whose copy of the store has applied its own addition to the membership
    /// (its name is older: it used to be sent at the first voter known): the agent removes the
    /// first leader named (`bootstrap`) from that member's section.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub voters_known: Option<u64>,
    /// The member id whose end the program's leave guard allows now (its copy confirms it, or has
    /// had no working leader long enough): the agent acts on an instruction that ends that
    /// membership only while the last report says so.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub leave_allowed: Option<u64>,
    /// The member id of a controller that answered `left` to a controller recovered alone (the
    /// meeting rule): the agent writes the node's leave before it answers.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub left: Option<u64>,
    /// What is wrong with its copy of the store, as its replica says (#141), else that its customers'
    /// program does not serve (#571): a lowercase token,
    /// [`torngat_api::node::MEMBER_FAULT_CANNOT_CATCH_UP`] or
    /// [`torngat_api::node::MEMBER_FAULT_CUSTOMERS_API_NOT_RUNNING`] now. The agent relays it in the
    /// node's status (`status.member_fault`) while the report is fresh. Absent: none.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub member_fault: Option<String>,
}

/// An empty body, `{}`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Empty {}

/// A certificate chain the agent relays from the leader.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Issued {
    pub chain: Chain,
}

/// The node's certificate request and its current chain.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeCsr {
    pub csr: Csr,
    pub chain: Chain,
}

/// What the agent did with a node certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    /// Written.
    Taken,
    /// Not written: the node's own is as late or later.
    Kept,
}

/// Why the agent refused a request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Code {
    /// The hello's protocol number is not this agent's. The connection is closed.
    Protocol,
    /// A request before `hello`. The connection is closed.
    HelloFirst,
    /// A frame of an unknown kind or a body of the wrong form. The connection is closed.
    Malformed,
    /// A peer certificate for an id that is not the node's member section's.
    NotMember,
    /// A peer certificate asked again within a minute.
    TooSoon,
    /// The agent cannot do it now (no leader, no node certificate yet).
    Unavailable,
    /// The agent tried and failed.
    Failed,
    /// The leader or the agent refused it for good: do not ask again.
    Denied,
}

/// A refusal: its code and a short text for the logs (no secret: none passes here).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Refusal {
    pub code: Code,
    pub detail: String,
}

impl Refusal {
    /// A refusal, its detail cut to [`MAX_DETAIL`] bytes.
    pub fn new(code: Code, detail: impl Into<String>) -> Self {
        let mut detail = detail.into();
        if detail.len() > MAX_DETAIL {
            let mut end = MAX_DETAIL;
            while !detail.is_char_boundary(end) {
                end -= 1;
            }
            detail.truncate(end);
        }
        Self { code, detail }
    }

    /// Whether the agent closes the connection after it.
    pub fn closes(&self) -> bool {
        matches!(
            self.code,
            Code::Protocol | Code::HelloFirst | Code::Malformed
        )
    }
}

/// A request and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Request {
    Hello(Hello),
    PeerCertificate(PeerCertificate),
    ControllerCertificate(ControllerCertificate),
    NodeCsr,
    /// The node's current chain alone: what the program reads at each check, the request of the
    /// node's key (a TPM signature) asked only once the certificate is due.
    NodeChain,
    NodeCertificate(NodeCertificate),
    Report(Report),
}

/// An answer and its body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Answer {
    /// `null` when the node has not joined.
    Hello(Option<Membership>),
    PeerCertificate(Issued),
    ControllerCertificate(Issued),
    NodeCsr(NodeCsr),
    NodeChain(Issued),
    NodeCertificate(Outcome),
    Report,
    Refused(Refusal),
}

fn lower_hex(s: &str, n: usize) -> bool {
    s.len() == n && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

impl Hello {
    fn check(&self) -> Result<(), MessageError> {
        let ok = !self.release.is_empty()
            && self.release.len() <= MAX_RELEASE
            && self
                .release
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-+".contains(&b));
        ok.then_some(())
            .ok_or(MessageError::Invalid("release of the wrong form"))
    }
}

impl Membership {
    fn check(&self) -> Result<(), MessageError> {
        let Some(m) = &self.member else {
            return Ok(());
        };
        let leader = m
            .bootstrap
            .as_ref()
            .is_none_or(|l| l.id > 0 && l.id != m.id && lower_hex(&l.spki_sha256, 64));
        (m.id > 0 && lower_hex(&m.cluster, 32) && leader)
            .then_some(())
            .ok_or(MessageError::Invalid("member section of the wrong form"))
    }
}

impl Report {
    fn check_controller_keys(&self) -> Result<(), MessageError> {
        match &self.controller_keys {
            Some(k) => k
                .validate()
                .map_err(|_| MessageError::Invalid("controller key ids of the wrong form")),
            None => Ok(()),
        }
    }

    /// The member fault, if any, is a token as the node's status takes it.
    fn check_member_fault(&self) -> Result<(), MessageError> {
        self.member_fault
            .as_deref()
            .is_none_or(torngat_api::node::reason_text)
            .then_some(())
            .ok_or(MessageError::Invalid("member fault of the wrong form"))
    }

    /// Every member id it names is not 0.
    fn check_ids(&self) -> Result<(), MessageError> {
        [self.voters_known, self.leave_allowed, self.left]
            .iter()
            .all(|id| *id != Some(0))
            .then_some(())
            .ok_or(MessageError::Invalid("member id 0"))
    }
}

impl PeerCertificate {
    fn check(&self) -> Result<(), MessageError> {
        (self.id > 0)
            .then_some(())
            .ok_or(MessageError::Invalid("member id 0"))
    }
}

impl Refusal {
    fn check(&self) -> Result<(), MessageError> {
        (self.detail.len() <= MAX_DETAIL)
            .then_some(())
            .ok_or(MessageError::Invalid("refusal detail too long"))
    }
}

fn body<T: Serialize>(v: &T) -> Vec<u8> {
    // The types here serialize to JSON without failing (strings, numbers, maps with string keys).
    serde_json::to_vec(v).unwrap_or_default()
}

impl Request {
    /// Its frame: kind and body.
    pub fn encode(&self) -> (u8, Vec<u8>) {
        use kind::*;
        match self {
            Self::Hello(b) => (HELLO, body(b)),
            Self::PeerCertificate(b) => (PEER_CERTIFICATE, body(b)),
            Self::ControllerCertificate(b) => (CONTROLLER_CERTIFICATE, body(b)),
            Self::NodeCsr => (NODE_CSR, body(&Empty {})),
            Self::NodeChain => (NODE_CHAIN, body(&Empty {})),
            Self::NodeCertificate(b) => (NODE_CERTIFICATE, body(b)),
            Self::Report(b) => (REPORT, body(b)),
        }
    }

    /// A request from its frame, checked.
    pub fn decode(kind: u8, b: &[u8]) -> Result<Self, MessageError> {
        let r = match kind {
            kind::HELLO => {
                let h: Hello = serde_json::from_slice(b)?;
                h.check()?;
                Self::Hello(h)
            }
            kind::PEER_CERTIFICATE => {
                let p: PeerCertificate = serde_json::from_slice(b)?;
                p.check()?;
                Self::PeerCertificate(p)
            }
            kind::CONTROLLER_CERTIFICATE => Self::ControllerCertificate(serde_json::from_slice(b)?),
            kind::NODE_CSR => {
                let Empty {} = serde_json::from_slice(b)?;
                Self::NodeCsr
            }
            kind::NODE_CHAIN => {
                let Empty {} = serde_json::from_slice(b)?;
                Self::NodeChain
            }
            kind::NODE_CERTIFICATE => Self::NodeCertificate(serde_json::from_slice(b)?),
            kind::REPORT => {
                let r: Report = serde_json::from_slice(b)?;
                r.check_controller_keys()?;
                r.check_ids()?;
                r.check_member_fault()?;
                Self::Report(r)
            }
            k => return Err(MessageError::Kind(k)),
        };
        Ok(r)
    }
}

impl Answer {
    /// Its frame: kind and body.
    pub fn encode(&self) -> (u8, Vec<u8>) {
        use kind::*;
        match self {
            Self::Hello(b) => (HELLO_ANSWER, body(b)),
            Self::PeerCertificate(b) => (PEER_CERTIFICATE_ANSWER, body(b)),
            Self::ControllerCertificate(b) => (CONTROLLER_CERTIFICATE_ANSWER, body(b)),
            Self::NodeCsr(b) => (NODE_CSR_ANSWER, body(b)),
            Self::NodeChain(b) => (NODE_CHAIN_ANSWER, body(b)),
            Self::NodeCertificate(b) => (NODE_CERTIFICATE_ANSWER, body(b)),
            Self::Report => (REPORT_ANSWER, body(&Empty {})),
            Self::Refused(b) => (REFUSED, body(b)),
        }
    }

    /// An answer from its frame, checked.
    pub fn decode(kind: u8, b: &[u8]) -> Result<Self, MessageError> {
        let a = match kind {
            kind::HELLO_ANSWER => {
                let m: Option<Membership> = serde_json::from_slice(b)?;
                if let Some(m) = &m {
                    m.check()?;
                }
                Self::Hello(m)
            }
            kind::PEER_CERTIFICATE_ANSWER => Self::PeerCertificate(serde_json::from_slice(b)?),
            kind::CONTROLLER_CERTIFICATE_ANSWER => {
                Self::ControllerCertificate(serde_json::from_slice(b)?)
            }
            kind::NODE_CSR_ANSWER => Self::NodeCsr(serde_json::from_slice(b)?),
            kind::NODE_CHAIN_ANSWER => Self::NodeChain(serde_json::from_slice(b)?),
            kind::NODE_CERTIFICATE_ANSWER => Self::NodeCertificate(serde_json::from_slice(b)?),
            kind::REPORT_ANSWER => {
                let Empty {} = serde_json::from_slice(b)?;
                Self::Report
            }
            kind::REFUSED => {
                let r: Refusal = serde_json::from_slice(b)?;
                r.check()?;
                Self::Refused(r)
            }
            k => return Err(MessageError::Kind(k)),
        };
        Ok(a)
    }
}

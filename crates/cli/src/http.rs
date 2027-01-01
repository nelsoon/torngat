//! A small HTTP/1.1 client for the API, over TLS only, verified against the cluster CA whatever the
//! address, in which the client proves the administrator's key (its
//! certificate in the handshake), or sends the token of a session ([`crate::session`]) and no
//! certificate, or both for a session made with a service account's key. The API has no plain HTTP.
//!
//! The API has two sides, each with addresses and a name of its own (#571, [`Side`]): a request for a
//! customer's organization (`/v1/orgs/...`) goes to the customers' (`api.torngat`), any other to the
//! operators' (`platform.torngat`), the platform's own organization with them (`/v1/orgs/system`, #553).
//! Neither name is taken on the other side's address, so that whoever holds one side's key cannot answer
//! for the other. An administrator's key does nothing at the customers' (Q839): with the one of the default
//! place, a request for a customer's organization is made with the session there is ([`Client::or_session`]).
//!
//! It takes the API addresses of several controllers and tries them in order: the next one only
//! when nothing was done at one: nothing could be sent (no connection, no verified handshake, also
//! at the leader it was sent to), or it answered `503` with `Retry-After` (no leader known, said
//! before any handler) or `429` (its address held back after refused requests, or with too many
//! key checks in flight; its key, or the controller, with too many requests served at once: all
//! before any handler; not one that names a reason and no time, a bound of the organization's: that
//! is the answer), or `503` to a `GET` or `HEAD` (a read changes nothing). Any other answer, a
//! `503` to a write included (its outcome may be unknown), is the answer; so is a write sent whose
//! answer is lost, with a note that it may have been made. What does no harm when it is made twice
//! counts as a read in this ([`can_repeat`]): among it a part of an image's upload and the upload's
//! finish, which [`crate::upload`] also sends again after the answer, for a bounded time. After a
//! round of every address in which nothing was done and one said `Retry-After`, it waits that long
//! (at most [`MAX_RETRY_WAIT`]) and makes one more round. A controller that does not lead sends the
//! administrator to the leader with a `307`: followed at most [`MAX_REDIRECTS`] times (past them,
//! nothing was done: the next address), only to `https://` at an IP address and the same path
//! and query, under the same checks as any address of its side (the cluster CA, the side's name,
//! the same key proved again). A request with a token is never sent on after a `307`, and one that
//! can be repeated goes to the next address also when its connection ends before an answer: a
//! controller that does not lead refuses a token without reading the request.

use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::Duration;

use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, LOCATION, RETRY_AFTER};
use http::{HeaderMap, HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::{Body as _, Bytes, Incoming};
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::Value;
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::client::TlsStream;

use torngat_api::Name;
use torngat_api::session::SESSION_ENDED;

use crate::output::{self, FileArg};
use crate::session::{Place, Secret};

/// Largest response that is read into memory.
const MAX_BODY: usize = 64 << 20;
/// Time for a request once it is sent, its answer included.
pub const TIMEOUT: Duration = Duration::from_secs(60);
/// Time to connect and verify the server, before anything is sent: past it, the next address.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Redirects followed for one request, at most: a leader is reached in one; more means that the
/// controllers do not agree on one (an election).
pub const MAX_REDIRECTS: usize = 3;
/// The longest wait before the second round of the addresses, whatever `Retry-After` says.
const MAX_RETRY_WAIT: Duration = Duration::from_secs(2);

/// A failed call: the API's error, or a failure before there was an answer (`status` 0).
#[derive(Debug)]
pub struct ApiError {
    /// The HTTP status, 0 if there was none.
    pub status: u16,
    pub text: String,
    /// Not a matter of waiting: a `429` that names a reason and no time to come back (a bound that is
    /// full), a `401` that says that the session is over, or a session that gives no token until the
    /// person does something.
    pub settled: bool,
    /// How long the API said to wait before asking again, if it did.
    pub retry_after: Option<Duration>,
}

impl ApiError {
    /// Whether the change asked for may have been made all the same ([`UNKNOWN_OUTCOME`]).
    pub fn is_unknown(&self) -> bool {
        self.text.contains(UNKNOWN_OUTCOME)
    }

    /// Whether what was asked for, a code for one, may be made all the same and is lost: besides that, the API
    /// failed, or its answer said that it is made and could not be kept.
    pub fn may_be_made(&self) -> bool {
        self.is_unknown() || self.status == 200 || self.status >= 500
    }

    /// Whether the API may answer otherwise a little later: it is busy, fails, or was not reached.
    pub fn may_pass(&self) -> bool {
        !self.settled && matches!(self.status, 0 | 429 | 500..)
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.text)
    }
}

impl From<ApiError> for String {
    fn from(e: ApiError) -> String {
        e.text
    }
}

pub(crate) fn local(text: String) -> ApiError {
    ApiError {
        status: 0,
        text,
        settled: false,
        retry_after: None,
    }
}

/// [`local`], of what asking again does not change.
pub(crate) fn settled(text: String) -> ApiError {
    ApiError {
        settled: true,
        ..local(text)
    }
}

/// A side of the API: which addresses a request goes to, and the name they must have.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Side {
    Customers,
    Operators,
}

/// The customer's organization that `path` is of, with or without a query; `None`: it is the
/// operators' to answer.
pub(crate) fn customer_in(path: &str) -> Option<&str> {
    let below = path.split('?').next()?.strip_prefix("/v1/orgs/")?;
    // Without the suffix of a custom method.
    let org = below.split(['/', ':']).next()?;
    (!torngat_api::tenancy::is_on_operators_side(org)).then_some(org)
}

impl Side {
    /// The side that has `path`.
    fn of(path: &str) -> Self {
        customer_in(path).map_or(Self::Operators, |_| Self::Customers)
    }

    /// The name its servers prove.
    fn name(self) -> &'static str {
        match self {
            Self::Customers => torngat_pki::API_NAME,
            Self::Operators => torngat_pki::PLATFORM_NAME,
        }
    }

    /// Its port on every controller.
    fn port(self) -> u16 {
        match self {
            Self::Customers => 8443,
            Self::Operators => 8444,
        }
    }

    /// The option its addresses are given with.
    fn option(self) -> &'static str {
        match self {
            Self::Customers => "--api",
            Self::Operators => "--platform-api",
        }
    }
}

/// The operators' port of a controller's own loopback listener, derived from a loopback `--api`.
const LOOPBACK_PLATFORM_PORT: u16 = 8081;

/// The addresses given: `--api`, and `--platform-api` (none: derived, [`operators`]).
pub type Given<'a> = (&'a [String], &'a [String]);

/// The operators' addresses: those of `--platform-api`, or without it each of `customers` at the
/// operators' port, 8444, or 8081 for a loopback address, whatever the port of `--api`.
fn operators(given: &[String], customers: &[Api]) -> Result<Vec<Api>, String> {
    if !given.is_empty() {
        return addresses(given, Side::Operators);
    }
    let derived = customers.iter().map(|a| {
        let ip = a.host.parse::<std::net::IpAddr>();
        let port = if a.host == "localhost" || ip.is_ok_and(|ip| ip.is_loopback()) {
            LOOPBACK_PLATFORM_PORT
        } else {
            Side::Operators.port()
        };
        Api {
            derived: true,
            ..Api::new(a.host.clone(), port, Side::Operators)
        }
    });
    Ok(derived.collect())
}

/// The addresses `given` of `side`, in that order.
fn addresses(given: &[String], side: Side) -> Result<Vec<Api>, String> {
    given.iter().map(|a| Api::parse(a, side)).collect()
}

#[derive(Debug)]
pub struct Client {
    /// The customers' API addresses, tried in this order.
    customers: Vec<Api>,
    /// The operators', likewise.
    operators: Vec<Api>,
    /// TLS that trusts only the cluster CA and presents the key there is; with a person's session, nothing.
    tls: Arc<rustls::ClientConfig>,
    ca: ClusterCa,
    /// The fingerprint of the key that it proves.
    key: Option<String>,
    /// The session whose token is sent.
    session: Option<Place>,
    /// Who asks the customers' API instead, or why nobody does: found when it is asked first.
    customer: Option<Customer>,
    /// With the current session: who asks in another organization than its own.
    linked: Option<Linked>,
    /// What it acts with, as a person reads it: a session, or the file of a key.
    acts_with: Option<String>,
    /// The person was told in which organization it changes something.
    is_said: AtomicBool,
}

/// Who asks in another organization than `home`, found when it is asked first.
struct Linked {
    home: Name,
    find: Box<FindLinked>,
    found: Mutex<HashMap<Name, Arc<Client>>>,
}

type FindLinked = dyn Fn(&Name) -> Result<Client, String> + Send + Sync;

impl std::fmt::Debug for Linked {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Linked")
            .field("home", &self.home)
            .finish_non_exhaustive()
    }
}

type Customer = LazyLock<Result<Box<Client>, String>, FindCustomer>;
type FindCustomer = Box<dyn FnOnce() -> Result<Box<Client>, String> + Send>;

/// `url`, an address of the customers' API, in the one way that it is kept in a file: with its port.
pub fn address(url: &str) -> Result<String, String> {
    Api::parse(url, Side::Customers).map(|api| api.url())
}

/// Where a side of the API is: its host and port, and both as the `Host` header writes them.
#[derive(Clone, PartialEq, Eq)]
struct Api {
    side: Side,
    /// Not given: made of an address of `--api` ([`operators`]).
    derived: bool,
    host: String,
    port: u16,
    authority: String,
}

impl Api {
    fn new(host: String, port: u16, side: Side) -> Self {
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Self {
            side,
            derived: false,
            host,
            port,
            authority,
        }
    }

    fn url(&self) -> String {
        format!("https://{}", self.authority)
    }

    fn parse(url: &str, side: Side) -> Result<Self, String> {
        let (host, port) = parse_api_url(url)?;
        Ok(Self::new(host, port, side))
    }

    /// Whether messages may show this address: its host is an IP address or a DNS name in
    /// lowercase (letters, digits and `-`, labels of 1 to 63). Anything else could be key text
    /// pasted after `https://` by mistake, which is never printed.
    fn is_shown(&self) -> bool {
        self.host.parse::<std::net::IpAddr>().is_ok()
            || self.host.split('.').all(|l| {
                (1..=63).contains(&l.len())
                    && l.bytes()
                        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            })
    }

    /// Where a `307` of the API sends a request for `path`: `https://` to an IP address and a
    /// port, with `path` again (its query included), nothing else. `None` for anything else,
    /// which is not followed: a name above all, which would be looked up and reached at an
    /// address a controller chose (the API sends only its leader's IP address). It is on the same
    /// side: the server must prove that side's name again.
    fn redirect(&self, location: &str, path: &str) -> Option<Self> {
        let uri: Uri = location.parse().ok()?;
        let authority = uri.authority()?;
        if uri.scheme_str() != Some("https")
            || authority.as_str().contains('@')
            || uri.path_and_query()?.as_str() != path
        {
            return None;
        }
        // IPv6 in brackets, IPv4 without (RFC 3986 section 3.2.2).
        let host = uri.host()?;
        let ip: std::net::IpAddr = match host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
            Some(v6) => v6.parse::<std::net::Ipv6Addr>().ok()?.into(),
            None => host.parse::<std::net::Ipv4Addr>().ok()?.into(),
        };
        let port = uri.port_u16().unwrap_or(443);
        Some(Self::new(ip.to_string(), port, self.side))
    }
}

/// The port only: a host given could be key text pasted by mistake (#257). `Client`'s derived
/// `Debug` shows its addresses through this one.
impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

/// An address as messages name it: as it is ([`Api::is_shown`]), or as one of those given.
impl std::fmt::Display for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        if self.is_shown() {
            f.write_str(&self.authority)
        } else {
            let side = if self.derived {
                Side::Customers
            } else {
                self.side
            };
            let option = side.option();
            write!(
                f,
                "an address given to {option} (not shown: it does not look like one)"
            )
        }
    }
}

/// How one try of a request ended, when it gave no answer to keep.
enum Failed {
    /// Nothing was done: nothing was sent (no connection, or no verified handshake), or the
    /// caller's address is held back after refused requests (`429` without `Retry-After`, answered
    /// before any handler).
    NothingDone(ApiError),
    /// `503` with `Retry-After` (no leader known, or a controller that has not caught up) or `429`
    /// with it (too many key checks in flight, or requests served, at once): said before any
    /// handler, so nothing was done. Or `503` with it from the create or the delete of a project or
    /// an organization, while what a deleted one left is still being removed: a part of that was
    /// removed, nothing else was done, and the request sent again goes on. Its wait is the error's
    /// `retry_after`.
    ComeBack(ApiError),
    /// The request was sent and refused, or its outcome is not known: never sent again, but a
    /// read answered `503` to the next address.
    Sent(ApiError),
}

/// An answer of the API: its status and headers, and its body, not read yet.
pub struct Answer {
    status: u16,
    headers: HeaderMap,
    body: Incoming,
    /// Until when [`Answer::bytes`] reads.
    deadline: Instant,
    /// Whether the request can be repeated ([`can_repeat`]): its answer lost is no harm.
    read: bool,
}

impl Answer {
    /// The header `name`, if it is there and is text.
    pub fn header(&self, name: impl http::header::AsHeaderName) -> Option<&str> {
        self.headers.get(name)?.to_str().ok()
    }

    /// Whether it has no body.
    pub fn is_empty(&self) -> bool {
        self.body.is_end_stream()
    }

    /// `Retry-After`, in seconds; a value that is not a number of seconds is taken as 1.
    fn retry_after(&self) -> Option<Duration> {
        let after = self.headers.get(RETRY_AFTER)?;
        let secs = after.to_str().ok().and_then(|v| v.trim().parse().ok());
        Some(Duration::from_secs(secs.unwrap_or(1)))
    }

    /// The whole body, at most [`MAX_BODY`].
    pub async fn bytes(self) -> Result<Bytes, ApiError> {
        let read = self.read;
        let body = Limited::new(self.body, MAX_BODY).collect();
        match tokio::time::timeout_at(self.deadline, body).await {
            Ok(Ok(body)) => Ok(body.to_bytes()),
            Ok(Err(e)) => Err(unanswered(read, format!("cannot read the answer: {e}"))),
            Err(_) => Err(unanswered(read, TIMED_OUT.into())),
        }
    }

    /// The next part of the body, whatever the whole takes, but each within [`TIMEOUT`]; `None`
    /// at its end. A body cut short is an error.
    pub async fn chunk(&mut self) -> Result<Option<Bytes>, ApiError> {
        loop {
            let frame = tokio::time::timeout(TIMEOUT, self.body.frame())
                .await
                .map_err(|_| unanswered(self.read, TIMED_OUT.into()))?;
            match frame {
                None => return Ok(None),
                Some(Ok(frame)) => {
                    // Anything else is trailers.
                    if let Ok(part) = frame.into_data() {
                        return Ok(Some(part));
                    }
                }
                Some(Err(e)) => {
                    return Err(unanswered(
                        self.read,
                        format!("cannot read the answer: {e}"),
                    ));
                }
            }
        }
    }
}

const TIMED_OUT: &str = "the request timed out";

/// The error of a request that was sent and whose answer was not read: a change may have been
/// made.
fn unanswered(read: bool, text: String) -> ApiError {
    local(if read { text } else { text + UNKNOWN_OUTCOME })
}

/// The host and port of an API URL: `https://` to any host.
pub fn parse_api_url(url: &str) -> Result<(String, u16), String> {
    let uri: Uri = url
        .parse()
        .map_err(|_| "the API URL is not valid".to_string())?;
    if uri.scheme_str() != Some("https") {
        return Err("the API URL must start with https:// (the API has no plain HTTP)".into());
    }
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("the API URL must not hold a user name".into());
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
        return Err("the API URL must be only a host and a port".into());
    }
    let host = uri.host().ok_or("the API URL has no host")?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    Ok((bare.to_string(), uri.port_u16().unwrap_or(443)))
}

/// Where the node keeps its copy of the cluster CA: the default of `--ca-file`.
pub const DEFAULT_CA_FILE: &str = "/var/lib/torngat/identity/ca.pem";

/// The message for a CA file that cannot be read.
fn read_error(ca_file: &FileArg, e: &std::io::Error) -> String {
    let hint = if e.kind() == std::io::ErrorKind::PermissionDenied
        && ca_file.path() == Path::new(DEFAULT_CA_FILE)
    {
        "this file is readable by root only on a node: run as root there, or give a copy with --ca-file"
    } else {
        "the cluster CA: give it with --ca-file or TORNGAT_CA_FILE"
    };
    format!("cannot read the CA file ({ca_file}): {e} ({hint})")
}

/// The administrator's key file: exactly one certificate and one private key (PEM), as `torngat
/// admin-key new` writes it, the key a P-256 one and the certificate's. The file is read into
/// memory that is erased when dropped; the key is handed to the crypto provider at once (it keeps
/// it until dropped); an error never shows the file's content.
pub struct KeyFile(Arc<rustls::sign::CertifiedKey>);

impl std::fmt::Debug for KeyFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("KeyFile(<redacted>)")
    }
}

impl KeyFile {
    pub fn read(file: &FileArg) -> Result<Self, String> {
        let advice = "make one with `torngat admin-key new`; give it with --key-file or \
                      TORNGAT_KEY_FILE; people sign in with `torngat login`";
        Self::read_or(file, advice)
    }

    /// The same, with what the person is told to do when there is no such file.
    pub fn read_or(file: &FileArg, advice: &str) -> Result<Self, String> {
        let text = std::fs::read(file.path());
        let text = text.map_err(|e| format!("cannot read the key file ({file}): {e} ({advice})"));
        let text = zeroize::Zeroizing::new(text?);
        Self::parse(&text).map_err(|e| format!("{file}: {e}"))
    }

    fn parse(text: &[u8]) -> Result<Self, String> {
        let bad = "expected one certificate and one private key (PEM), as `torngat admin-key new` \
                   writes them";
        let certs = CertificateDer::pem_slice_iter(text)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| bad.to_string())?;
        let [cert] = <[CertificateDer<'static>; 1]>::try_from(certs).map_err(|_| bad)?;
        // One key block: counted on the text, so that no other key is decoded or copied.
        let keys = text
            .split(|b| *b == b'\n')
            .filter(|l| {
                l.starts_with(b"-----BEGIN ") && l.trim_ascii_end().ends_with(b"PRIVATE KEY-----")
            })
            .count();
        if keys != 1 {
            return Err(bad.into());
        }
        // The certificate's key: P-256, or refused.
        torngat_pki::admin::AdminFingerprint::of_cert(&cert)
            .map_err(|e| format!("the key file's certificate: {e}"))?;
        let key = PrivateKeyDer::from_pem_slice(text).map_err(|_| bad.to_string())?;
        let key = torngat_pki::tls::provider()
            .key_provider
            .load_private_key(key)
            .map_err(|_| "the key file's private key cannot be read: not a P-256 key")?;
        let certified = rustls::sign::CertifiedKey::new(vec![cert], key);
        // An unknown answer (a key whose public half cannot be told) is a refusal too.
        certified.keys_match().map_err(|_| {
            "the key file's private key is not the key of its certificate: make the file again \
             with `torngat admin-key new`"
        })?;
        Ok(Self(Arc::new(certified)))
    }

    /// The fingerprint of its key, as the cluster keeps it.
    pub fn fingerprint(&self) -> Result<torngat_pki::admin::AdminFingerprint, String> {
        let cert = self.0.end_entity_cert().map_err(|e| e.to_string())?;
        torngat_pki::admin::AdminFingerprint::of_cert(cert)
            .map_err(|e| format!("the key file's certificate: {e}"))
    }
}

/// A cluster's CA certificate: exactly one, as the operator checks the fingerprint of one, and a
/// second one beside it would be trusted unchecked.
#[derive(Debug)]
pub struct ClusterCa {
    pem: String,
    roots: rustls::RootCertStore,
    /// Its fingerprint, which names the cluster.
    cluster: torngat_pki::CaHash,
    /// Where it was read, for messages.
    from: FileArg,
}

impl ClusterCa {
    /// The one in the file `from`.
    pub fn read(from: &FileArg) -> Result<Self, String> {
        let pem = std::fs::read(from.path()).map_err(|e| read_error(from, &e))?;
        Self::of(&pem, from.clone())
    }

    /// `pem`, which came `from` there.
    pub fn of(pem: &[u8], from: FileArg) -> Result<Self, String> {
        let bad = || format!("{from}: expected the cluster CA certificate (PEM)");
        let certs = torngat_pki::pem_certs(pem).map_err(|_| bad())?;
        let [ca] = <[Vec<u8>; 1]>::try_from(certs).map_err(|certs| {
            format!(
                "{from}: holds {} certificates; it must hold only the cluster CA's",
                certs.len()
            )
        })?;
        let (pem, cluster) = (torngat_pki::cert_pem(&ca), torngat_pki::CaHash::of(&ca));
        let mut roots = rustls::RootCertStore::empty();
        roots.add(CertificateDer::from(ca)).map_err(|_| bad())?;
        Ok(Self {
            pem,
            roots,
            cluster,
            from,
        })
    }

    pub fn pem(&self) -> &str {
        &self.pem
    }

    pub fn cluster(&self) -> &torngat_pki::CaHash {
        &self.cluster
    }
}

/// TLS that trusts only `ca` and takes only a server certificate for the name asked at
/// each connection ([`Side::name`]) with server authentication: never a node's or the
/// controller's.
/// With `key`, it presents the administrator's certificate and proves its key.
fn tls_config(ca: &ClusterCa, key: Option<KeyFile>) -> Result<rustls::ClientConfig, String> {
    let builder = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(ca.roots.clone());
    let mut config = match key {
        Some(k) => {
            builder.with_client_cert_resolver(Arc::new(rustls::sign::SingleCertAndKey::from(k.0)))
        }
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

impl Client {
    /// For the API at the addresses `given` (each side's tried in that order), verified against the
    /// CA in `ca_file`, as the administrator whose key is in `key_file`.
    pub fn new(given: Given<'_>, key_file: &FileArg, ca_file: &FileArg) -> Result<Self, String> {
        let c = Self::with_key(given, KeyFile::read(key_file)?, ca_file)?;
        Ok(Self {
            acts_with: Some(format!("key in {key_file}")),
            ..c
        })
    }

    /// [`Client::new`] with a key file already read.
    pub fn with_key(given: Given<'_>, key: KeyFile, ca_file: &FileArg) -> Result<Self, String> {
        Self::with(given, Some(key), None, ClusterCa::read(ca_file)?)
    }

    /// For the API at the addresses `given`, with `session`: its token is sent, and no certificate but
    /// that of the `key` it is used beside, if it is a service account's.
    pub fn signed_in(
        given: Given<'_>,
        session: Place,
        key: Option<KeyFile>,
        ca: ClusterCa,
    ) -> Result<Self, String> {
        Self::with(given, key, Some(session), ca)
    }

    /// For the customers' API at `apis`, without a session, and with the `key` of the token that it is
    /// given ([`Client::rounds`]), if that has one.
    pub fn anonymous(apis: &[String], key: Option<KeyFile>, ca: ClusterCa) -> Result<Self, String> {
        Self::with((apis, &[]), key, None, ca)
    }

    /// The fingerprint of the key that it proves, if it proves one.
    pub fn key(&self) -> Option<&str> {
        self.key.as_deref()
    }

    pub fn session(&self) -> Option<&Place> {
        self.session.as_ref()
    }

    /// The customers' API's addresses.
    pub fn addresses(&self) -> Vec<String> {
        self.customers.iter().map(Api::url).collect()
    }

    /// The CA of the cluster that the API is verified to be of.
    pub fn ca(&self) -> &ClusterCa {
        &self.ca
    }

    fn with(
        (api, platform_api): Given<'_>,
        key: Option<KeyFile>,
        session: Option<Place>,
        ca: ClusterCa,
    ) -> Result<Self, String> {
        let customers = addresses(api, Side::Customers)?;
        if customers.is_empty() {
            return Err("no API address: give one with --api or TORNGAT_API".into());
        }
        let operators = operators(platform_api, &customers)?;
        let proved = key.as_ref().map(KeyFile::fingerprint).transpose()?;
        let tls = tls_config(&ca, key)?;
        let acts_with = session.as_ref().map(|s| format!("session {}", s.name()));
        Ok(Self {
            customers,
            operators,
            tls: Arc::new(tls),
            ca,
            key: proved.map(|key| key.to_string()),
            session,
            customer: None,
            linked: None,
            acts_with,
            is_said: AtomicBool::new(false),
        })
    }

    /// The same, but whoever `find` gives asks the customers' API, on which its own key does nothing.
    pub fn or_session(self, find: impl FnOnce() -> Result<Self, String> + Send + 'static) -> Self {
        let find: FindCustomer = Box::new(|| find().map(Box::new));
        Self {
            customer: Some(LazyLock::new(find)),
            ..self
        }
    }

    /// The same, whose session is of `home`; in another organization whoever `find` gives for it asks.
    pub fn or_linked(
        self,
        home: Name,
        find: impl Fn(&Name) -> Result<Self, String> + Send + Sync + 'static,
    ) -> Self {
        let linked = Linked {
            home,
            find: Box::new(find),
            found: Mutex::default(),
        };
        Self {
            linked: Some(linked),
            ..self
        }
    }

    /// Who asks for `path` in this one's place, if it is of another organization.
    fn linked(&self, path: &str) -> Result<Option<Arc<Self>>, String> {
        let org = customer_in(path).and_then(|org| Name::new(org).ok());
        let (Some(linked), Some(org)) = (&self.linked, org) else {
            return Ok(None);
        };
        if org == linked.home {
            return Ok(None);
        }
        let mut found = linked.found.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(c) = found.get(&org) {
            return Ok(Some(c.clone()));
        }
        let c = Arc::new((linked.find)(&org)?);
        found.insert(org, c.clone());
        Ok(Some(c))
    }

    /// Says once, before it is sent, in which organization a request changes something, and with what. The
    /// path's, as that is where it is done.
    fn say_organization(&self, method: &Method, path: &str) {
        // An upload is a change, though its requests can be sent again.
        if can_repeat(method, path) && !is_upload(method, path) {
            return;
        }
        if let (Some(org), Some(with)) = (customer_in(path), &self.acts_with)
            && !self.is_said.swap(true, Ordering::Relaxed)
        {
            eprintln!("organization: {} ({with})", output::one_line(org));
        }
    }

    /// Who asks the customers' API: this client, or the one of [`Client::or_session`].
    pub fn customer(&self) -> Result<&Self, String> {
        match &self.customer {
            None => Ok(self),
            Some(customer) => customer.as_deref().map_err(Clone::clone),
        }
    }

    /// Sends a request ([`Client::fetch`]) and reads the answer's body, all within [`TIMEOUT`].
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ApiError> {
        let answer = self.fetch(method, path, body, TIMEOUT).await?;
        Ok(answer.bytes().await?.to_vec())
    }

    /// Sends a request to the side that has its path ([`Client::rounds`]). With a session, its token
    /// goes with it: renewed first when it is about to end, and when the API refuses it, as a `401`
    /// means that nothing was done (one such renewal in a command).
    pub async fn fetch(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
        within: Duration,
    ) -> Result<Answer, ApiError> {
        self.fetch_bytes(method, path, body.map(Bytes::from), within)
            .await
    }

    /// [`Client::fetch`] of a body that is not copied, for one that is large or sent again, and the
    /// answer's body.
    pub async fn send_bytes(
        &self,
        method: &str,
        path: &str,
        body: Option<Bytes>,
        within: Duration,
    ) -> Result<Bytes, ApiError> {
        let answer = self.fetch_bytes(method, path, body, within).await?;
        answer.bytes().await
    }

    async fn fetch_bytes(
        &self,
        method: &str,
        path: &str,
        body: Option<Bytes>,
        within: Duration,
    ) -> Result<Answer, ApiError> {
        if Side::of(path) == Side::Customers {
            let customer = self.customer().map_err(settled)?;
            if let Some(linked) = customer.linked(path).map_err(settled)? {
                return linked.as_itself(method, path, body, within).await;
            }
            return customer.as_itself(method, path, body, within).await;
        }
        self.as_itself(method, path, body, within).await
    }

    /// [`Client::fetch`] as this client, whoever it is.
    async fn as_itself(
        &self,
        method: &str,
        path: &str,
        body: Option<Bytes>,
        within: Duration,
    ) -> Result<Answer, ApiError> {
        let method = METHODS
            .into_iter()
            .find(|m| m.as_str().eq_ignore_ascii_case(method))
            // The method given is not repeated, nor sent: it could be key text pasted by mistake.
            .ok_or_else(|| {
                local("not an HTTP method: GET, HEAD, POST, PATCH, PUT or DELETE".into())
            })?;
        let body = body.as_ref();
        let Some(session) = &self.session else {
            self.say_organization(&method, path);
            return self.rounds(&method, path, body, within, None).await;
        };
        let shown = session.token(self, path, None).await?;
        let sent = Some(&shown.token);
        self.say_organization(&method, path);
        let answer = self.rounds(&method, path, body, within, sent).await;
        let refused = match answer {
            Err(e) if e.status == 401 => e,
            answer => return answer,
        };
        let shown = session.token(self, path, Some(&shown)).await;
        let shown = shown.map_err(|why| ApiError {
            // A `401` never passes; a renewal that failed may.
            status: if why.may_pass() {
                why.status
            } else {
                refused.status
            },
            text: format!("{refused}; {why}"),
            settled: why.settled,
            retry_after: why.retry_after,
        })?;
        let sent = Some(&shown.token);
        self.rounds(&method, path, body, within, sent).await
    }

    /// [`Client::rounds_at`] the addresses of the side that has `path`.
    pub(crate) async fn rounds(
        &self,
        method: &Method,
        path: &str,
        body: Option<&Bytes>,
        within: Duration,
        token: Option<&Secret>,
    ) -> Result<Answer, ApiError> {
        self.rounds_at(self.of(path), method, path, body, within, token)
            .await
    }

    /// The addresses of the side that has `path`.
    fn of(&self, path: &str) -> &[Api] {
        match Side::of(path) {
            Side::Customers => &self.customers,
            Side::Operators => &self.operators,
        }
    }

    /// Sends a request; the 2xx answer, begun `within` that time, or the error. To each address of
    /// `apis`, one side's, in turn while nothing was done at one, following its redirects to the
    /// leader; one more round, after `Retry-After` (at most [`MAX_RETRY_WAIT`]), when nothing was
    /// done anywhere and a controller said to come back (see the module's documentation).
    async fn rounds_at(
        &self,
        apis: &[Api],
        method: &Method,
        path: &str,
        body: Option<&Bytes>,
        within: Duration,
        token: Option<&Secret>,
    ) -> Result<Answer, ApiError> {
        let round = || self.round_at(apis, method, path, body, within, token);
        match round().await {
            Err((_, Some(wait))) => tokio::time::sleep(wait.min(MAX_RETRY_WAIT)).await,
            answer => return answer.map_err(|(e, _)| e),
        }
        round().await.map_err(|(e, _)| e)
    }

    /// One round of [`Client::rounds`]. With the error, how long to wait before the next one, when
    /// nothing was done anywhere and a controller said to come back.
    pub(crate) async fn round(
        &self,
        method: &Method,
        path: &str,
        body: Option<&Bytes>,
        within: Duration,
        token: Option<&Secret>,
    ) -> Result<Answer, (ApiError, Option<Duration>)> {
        self.round_at(self.of(path), method, path, body, within, token)
            .await
    }

    /// [`Client::round`] of `apis`, one side's addresses.
    async fn round_at(
        &self,
        apis: &[Api],
        method: &Method,
        path: &str,
        body: Option<&Bytes>,
        within: Duration,
        token: Option<&Secret>,
    ) -> Result<Answer, (ApiError, Option<Duration>)> {
        // Any `503` to one that can be repeated is passed over.
        let read = can_repeat(method, path);
        let mut failed = Vec::new();
        // The longest `Retry-After` heard, and whether every failure was one where nothing was done.
        let mut wait: Option<Duration> = None;
        let mut nothing_done = true;
        for api in apis {
            match self.follow(api, method, path, body, within, token).await {
                Ok(answer) => return Ok(answer),
                Err(Failed::NothingDone(e)) => failed.push(e),
                Err(Failed::ComeBack(e)) => {
                    wait = wait.max(e.retry_after);
                    failed.push(e);
                }
                Err(Failed::Sent(e)) if read && e.status == 503 => {
                    failed.push(e);
                    nothing_done = false;
                }
                Err(Failed::Sent(e)) => return Err((e, None)),
            }
        }
        // Each address's failure, with the last one's status.
        let status = failed.last().map_or(0, |e| e.status);
        let text = failed
            .iter()
            .map(|e| e.text.as_str())
            .collect::<Vec<_>>()
            .join("; ");
        let e = ApiError {
            status,
            text,
            settled: false,
            retry_after: wait,
        };
        Err((e, wait.filter(|_| nothing_done)))
    }

    /// A verified connection to `api`: nothing is sent on it yet.
    async fn connect(&self, api: &Api) -> Result<TlsStream<TcpStream>, String> {
        let connect = async {
            let tcp = dial(&api.host, api.port)
                .await
                .map_err(|e| format!("cannot connect to {api}: {e}"))?;
            let name = ServerName::try_from(api.side.name()).map_err(|e| format!("TLS: {e}"))?;
            tokio_rustls::TlsConnector::from(self.tls.clone())
                .connect(name, tcp)
                .await
                .map_err(|e| {
                    let hint = if self.session.is_some() {
                        ". If the address is right, ask your operator"
                    } else {
                        ""
                    };
                    format!(
                        "TLS with {} failed, verified as {} against the CA in {} (no request was \
                         sent): {e}{hint}",
                        api,
                        api.side.name(),
                        self.ca.from
                    )
                })
        };
        tokio::time::timeout(CONNECT_TIMEOUT, connect)
            .await
            .map_err(|_| format!("cannot connect to {api}: timed out"))?
    }

    /// Whether one of the customers' addresses is this cluster's API, by a verified connection alone: a
    /// request without a caller would count against this machine's address.
    pub async fn is_there(&self) -> Result<(), String> {
        let mut failed = Vec::new();
        for api in &self.customers {
            match self.connect(api).await {
                Ok(_) => return Ok(()),
                Err(e) => failed.push(e),
            }
        }
        Err(failed.join("; "))
    }

    /// [`how_to_see_why`], but for who is at another organization than their own: that one cannot explain
    /// them.
    fn how_to_see_why(&self, body: &[u8]) -> &'static str {
        if self.session.as_ref().is_some_and(Place::is_switch) {
            return "";
        }
        how_to_see_why(body)
    }

    /// The request to `api`, and its redirects to the leader.
    async fn follow(
        &self,
        api: &Api,
        method: &Method,
        path: &str,
        body: Option<&Bytes>,
        within: Duration,
        token: Option<&Secret>,
    ) -> Result<Answer, Failed> {
        let mut at = api.clone();
        for redirects in 0..=MAX_REDIRECTS {
            let answer = match self.send(&at, method, path, body, within, token).await {
                Ok(a) => a,
                // Sent there by a controller: the leader. Nothing was sent to it: the next
                // address may reach a leader (another one, after an election).
                Err(Failed::NothingDone(e)) if redirects > 0 => {
                    let (api_of, port) = match api.side {
                        Side::Customers => ("customers' API", Side::Customers.port()),
                        Side::Operators => ("operators' API", Side::Operators.port()),
                    };
                    return Err(Failed::NothingDone(local(format!(
                        "the controller that leads, at {at} (where {api} sent the request), cannot \
                         be reached: {e}. This machine must reach the {api_of} (port {port}) of \
                         every controller"
                    ))));
                }
                Err(Failed::NothingDone(e)) if api.derived => {
                    return Err(Failed::NothingDone(local(format!(
                        "{e} (the operators' API, at an address made of --api's: port {} there, {} \
                         on loopback; give it with --platform-api if it is elsewhere)",
                        Side::Operators.port(),
                        LOOPBACK_PLATFORM_PORT
                    ))));
                }
                Err(e) => return Err(e),
            };
            if (200..300).contains(&answer.status) {
                return Ok(answer);
            }
            if answer.status != 307 {
                let (status, after) = (answer.status, answer.retry_after());
                let (text, settles, nothing_done) = match answer.bytes().await {
                    Ok(body) => (
                        error_text(status, &body) + self.how_to_see_why(&body),
                        settles(status, &body),
                        says_nothing_done(&body),
                    ),
                    // A controller that does not lead may close before its refusal is read whole:
                    // the status says enough for a read to go on.
                    Err(e) if can_repeat(method, path) => (format!("{status}: {e}"), false, false),
                    Err(e) => return Err(Failed::Sent(e)),
                };
                let mut e = ApiError {
                    status,
                    text,
                    settled: settles && after.is_none(),
                    retry_after: after,
                };
                return Err(match (status, after) {
                    (503 | 429, Some(_)) => Failed::ComeBack(e),
                    (503, None) if !can_repeat(method, path) && !nothing_done => {
                        e.text.push_str(UNKNOWN_OUTCOME);
                        Failed::Sent(e)
                    }
                    // The refusal limit, before the key is looked at: nothing was done, and a
                    // short wait does not help.
                    (429, None) if !e.settled => Failed::NothingDone(e),
                    _ => Failed::Sent(e),
                });
            }
            if token.is_some() {
                return Err(Failed::Sent(local(format!(
                    "{at} sent the request elsewhere: not followed, a session's token is never \
                     sent on"
                ))));
            }
            at = answer
                .header(LOCATION)
                .and_then(|l| at.redirect(l, path))
                .ok_or_else(|| {
                    Failed::Sent(local(format!(
                        "{at} sent the request elsewhere than to the same path at an https:// \
                         IP address: not followed"
                    )))
                })?;
        }
        // Each answer was a `307`, given before any handler: nothing was done, so the next
        // address may be tried (another controller may know the leader).
        Err(Failed::NothingDone(local(format!(
            "the cluster has no leader now: the request was sent on {MAX_REDIRECTS} times from \
             {api} without reaching it; try again"
        ))))
    }

    /// One try at `api`: connected and verified within [`CONNECT_TIMEOUT`], then answered (its
    /// status and headers) `within` that time.
    async fn send(
        &self,
        api: &Api,
        method: &Method,
        path: &str,
        body: Option<&Bytes>,
        within: Duration,
        token: Option<&Secret>,
    ) -> Result<Answer, Failed> {
        let not_sent = |text: String| Failed::NothingDone(local(text));
        let read = can_repeat(method, path);
        let sent = |text: String| Failed::Sent(unanswered(read, text));
        let mut req = Request::builder()
            .method(method.clone())
            .uri(path)
            .header(HOST, &api.authority);
        if body.is_some() {
            let content = if is_upload(method, path) {
                "application/octet-stream"
            } else {
                "application/json"
            };
            req = req.header(CONTENT_TYPE, content);
        }
        if let Some(token) = token {
            req = req.header(AUTHORIZATION, bearer(token).map_err(not_sent)?);
        }
        let req = req
            .body(Full::new(body.cloned().unwrap_or_default()))
            .map_err(|e| not_sent(format!("bad request: {e}")))?;

        let tls = self.connect(api).await.map_err(not_sent)?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| not_sent(format!("cannot talk to {api}: {e}")))?;
        tokio::spawn(conn);
        let deadline = Instant::now() + within;
        let resp = tokio::time::timeout_at(deadline, sender.send_request(req))
            .await
            .map_err(|_| sent(TIMED_OUT.into()))?
            .map_err(|e| {
                let text = format!("request failed: {e}");
                // No answer at all to a read with a token: the next address.
                if read && token.is_some() && !e.is_parse() {
                    not_sent(text)
                } else {
                    sent(text)
                }
            })?;
        let (head, body) = resp.into_parts();
        Ok(Answer {
            status: head.status.as_u16(),
            headers: head.headers,
            body,
            deadline,
            read,
        })
    }
}

/// The `Authorization` that carries `token`: erased when dropped, and hidden in a `Debug`.
fn bearer(token: &Secret) -> Result<HeaderValue, String> {
    let text = zeroize::Zeroizing::new(format!("Bearer {}", token.expose()));
    let mut value = HeaderValue::from_maybe_shared(Bytes::from_owner(text))
        .map_err(|_| "the session's token is not text that can be sent: sign in again")?;
    value.set_sensitive(true);
    Ok(value)
}

/// The methods of the API: the only ones sent (#257).
const METHODS: [Method; 6] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PATCH,
    Method::PUT,
    Method::DELETE,
];

/// Whether `method` only reads.
fn is_read(method: &Method) -> bool {
    *method == Method::GET || *method == Method::HEAD
}

/// Whether the request sends a part of an image's upload, `.../images/{image}/upload/parts/{n}`, or
/// finishes it, `.../images/{image}/upload:finish`.
fn is_upload(method: &Method, path: &str) -> bool {
    let path: Vec<_> = path.split('/').collect();
    match path[..] {
        ["", "v1", .., "images", _, "upload", "parts", _] => *method == Method::PUT,
        ["", "v1", .., "images", _, "upload:finish"] => *method == Method::POST,
        _ => false,
    }
}

/// Whether the request does no harm when it is made twice: any `503` to it is passed over to the
/// next address. A read; a sign-in, or a session, handed in for a session (one whose answer was lost is
/// nobody's, and ends by itself); the end of a session; a formula tried or a permission asked
/// about, which change nothing; a part of an upload, which takes the place of one of its number; and
/// the upload's finish, which takes what matches the image's checksum and nothing else, and made again
/// writes the same result.
fn can_repeat(method: &Method, path: &str) -> bool {
    if is_upload(method, path) {
        return true;
    }
    let path: Vec<_> = path.split('/').collect();
    match path[..] {
        [
            "",
            "v1",
            "orgs",
            _,
            "sessions" | "sessions:switch" | "sessions:impersonate",
        ] if *method == Method::POST => true,
        ["", "v1", "orgs", _, "sessions", "current"] if *method == Method::DELETE => true,
        ["", "v1", "orgs", _, "constraints", "custom:test"] => true,
        ["", "v1", "orgs", _, "policy:troubleshoot"] => true,
        _ => is_read(method),
    }
}

/// Added to the error of a write answered `503` without `Retry-After`, or sent and not answered
/// (it timed out, the connection failed, the answer could not be read): the server may have made
/// the change. Not when the answer says that nothing was done ([`says_nothing_done`]).
const UNKNOWN_OUTCOME: &str = " (the change may have been made: read before you send it again)";

/// A TCP connection to `host:port` without Nagle's algorithm: a request's head and body, written
/// one after the other, are not held back waiting for an acknowledgement. If the option cannot be
/// set, the connection is used as it is: it is only slower.
pub(crate) async fn dial(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let tcp = TcpStream::connect((host, port)).await?;
    let _ = tcp.set_nodelay(true);
    Ok(tcp)
}

/// Takes the certificates a server presents and accepts none: the handshake stops there, so that
/// nothing is sent to, or taken from, a server that is not verified yet.
#[derive(Debug)]
struct Presented {
    chain: std::sync::Mutex<Vec<CertificateDer<'static>>>,
    algorithms: rustls::crypto::WebPkiSupportedAlgorithms,
}

impl rustls::client::danger::ServerCertVerifier for Presented {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        let mut chain = self
            .chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        chain.push(end_entity.clone().into_owned());
        chain.extend(intermediates.iter().map(|c| c.clone().into_owned()));
        Err(rustls::Error::General("certificates taken".into()))
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("not verified".into()))
    }

    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("not verified".into()))
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.algorithms.supported_schemes()
    }
}

/// The CA certificate (DER) of the API at `api`: the certificate whose SHA-256 is `want` among
/// those the server presents in its handshake, which is stopped once they are read. Nothing else
/// from that connection is used, and nothing is sent on it: of either side, both present the CA.
pub async fn fetch_ca(apis: &[String], want: &torngat_pki::CaHash) -> Result<Vec<u8>, String> {
    let mut failed = Vec::new();
    for api in apis {
        match fetch_ca_at(api, want).await {
            Ok(ca) => return Ok(ca),
            Err(e) => failed.push(e),
        }
    }
    Err(failed.join("; "))
}

async fn fetch_ca_at(api: &str, want: &torngat_pki::CaHash) -> Result<Vec<u8>, String> {
    let api = Api::parse(api, Side::Customers)?;
    let provider = torngat_pki::tls::provider();
    let presented = Arc::new(Presented {
        chain: std::sync::Mutex::default(),
        algorithms: provider.signature_verification_algorithms,
    });
    let config = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?
        .dangerous()
        .with_custom_certificate_verifier(presented.clone())
        .with_no_client_auth();
    let tcp = dial(&api.host, api.port)
        .await
        .map_err(|e| format!("cannot connect to {api}: {e}"))?;
    let name = ServerName::try_from(torngat_pki::API_NAME).map_err(|e| format!("TLS: {e}"))?;
    let connect = tokio_rustls::TlsConnector::from(Arc::new(config)).connect(name, tcp);
    // Always refused by `Presented`.
    let _ = tokio::time::timeout(TIMEOUT, connect).await;
    let chain = std::mem::take(
        &mut *presented
            .chain
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner),
    );
    chain
        .into_iter()
        .find(|c| want.matches(c))
        .map(|c| c.to_vec())
        .ok_or_else(|| {
            format!(
                "{api} presented no certificate whose fingerprint is the one given: nothing was \
                 written (check the address, and the CA line that torngatd init printed)"
            )
        })
}

/// The reason of a `503` when the custom constraints of the organization cannot be read.
const CUSTOM_CONSTRAINTS_UNREADABLE: &str = "CUSTOM_CONSTRAINTS_UNREADABLE";

/// Whether the API error `body` has a reason of the `503`s without `Retry-After` that are given
/// before anything is written: the constraints of the organization, of either sort, cannot be read.
fn says_nothing_done(body: &[u8]) -> bool {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let reason = &v["error"]["details"][0]["reason"];
    reason == "CONSTRAINTS_UNREADABLE" || reason == CUSTOM_CONSTRAINTS_UNREADABLE
}

/// `<status>: <message>` from an API error body, or from the HTTP status if there is none.
pub fn error_text(http_status: u16, body: &[u8]) -> String {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let e = &v["error"];
    let status = match &e["status"] {
        Value::String(s) => s.clone(),
        Value::Number(n) => n.to_string(),
        _ => http_status.to_string(),
    };
    let detail = &e["details"][0];
    match e["message"].as_str() {
        Some(m) => format!(
            "{status}: {m}{}{}",
            what_would_do(m, detail),
            of_custom_constraints(detail)
        ),
        None => format!("{status}: unexpected answer"),
    }
}

/// What a refusal by an organization's custom constraints adds to its message: the commands that
/// show them, and what helps when there is no answer or they cannot be read.
fn of_custom_constraints(detail: &Value) -> String {
    if detail["reason"] == CUSTOM_CONSTRAINTS_UNREADABLE {
        return ". The command for it is torngat custom-constraint delete-all ORG; if the platform was \
                just updated or put back, ask its operator first"
            .into();
    }
    let failures = detail["failures"].as_array();
    let all = detail["violations"].as_array().or(failures);
    // Only names that the command takes: another text could hold anything.
    let named = all.into_iter().flatten().filter_map(|limit| {
        let of = |field: &str, before: &str| {
            let name = limit[field].as_str()?.strip_prefix(before)?;
            torngat_api::Name::new(name).ok()
        };
        let (org, name) = (of("set_on", "orgs/")?, of("constraint", "custom/")?);
        Some(format!("\n  torngat custom-constraint show {org}/{name}"))
    });
    let named: String = named.collect();
    if named.is_empty() {
        return named;
    }
    let again = if failures.is_some() {
        ". Sending it again does not help"
    } else {
        ""
    };
    format!("{again}\nTo see what is asked (needs a role on the organization):{named}")
}

/// What a refusal for want of a permission adds to its message: the roles that would do, those that
/// the organization made itself apart; nothing when a deny rule refuses, which the message names.
/// Where the message says more than the lack itself, a role was given, made or widened by who does
/// not hold all of it, and one of those roles would not do.
fn what_would_do(message: &str, detail: &Value) -> String {
    let text = |field: &str| detail[field].as_str().unwrap_or_default();
    let (permission, on) = (text("permission"), text("resource"));
    let by_rule = detail["decided_by"]
        .as_array()
        .is_some_and(|r| !r.is_empty());
    if permission.is_empty() || by_rule {
        return String::new();
    }
    if message != format!("{permission} is not granted on {on}") {
        return if message.starts_with("the role ") {
            format!(". Ask somebody who holds all of that role on {on} to give it")
        } else {
            format!(". Ask somebody who holds {permission} on {on} to do it")
        };
    }
    let named = |field: &str| {
        let names = detail[field].as_array().into_iter().flatten();
        names.filter_map(Value::as_str).collect::<Vec<_>>()
    };
    let (roles, own) = (named("roles"), named("custom_roles"));
    let mut would_do = String::new();
    if !roles.is_empty() {
        would_do = format!(
            ". One of these roles on {on} would do: {}",
            roles.join(", ")
        );
    }
    if !own.is_empty() {
        let more = if detail["more_roles"] == true {
            ", and more"
        } else {
            ""
        };
        would_do += &format!(
            ". Of your organization's own roles, one of these would do: {}{more}",
            own.join(", ")
        );
    }
    would_do
}

/// The line after a refusal for want of a permission in an organization, or by a deny rule there. Not
/// everyone who is refused may ask why: who may is an administrator, whom they can go to.
fn how_to_see_why(body: &[u8]) -> &'static str {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let detail = &v["error"]["details"][0];
    let on = detail["resource"].as_str().unwrap_or_default();
    if detail["permission"].is_string() && on.starts_with("orgs/") {
        "\nAn administrator of the organization can see why with `torngat access troubleshoot`"
    } else {
        ""
    }
}

/// Whether the reason (AIP-193, `ErrorInfo`) in the API's error `body` makes it [`ApiError::settled`]:
/// any of a `429`, and of a `401` that the session is over.
fn settles(status: u16, body: &[u8]) -> bool {
    let v: Value = serde_json::from_slice(body).unwrap_or(Value::Null);
    let details = v["error"]["details"].as_array();
    let settles = |reason: &Value| match status {
        401 => reason == SESSION_ENDED,
        429 => reason.is_string(),
        _ => false,
    };
    details.is_some_and(|details| details.iter().any(|d| settles(&d["reason"])))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn connections_to_the_api_do_not_wait_for_acknowledgements() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let tcp = dial("127.0.0.1", port).await.unwrap();
        assert!(tcp.nodelay().unwrap());
    }

    /// A default CA file that is denied to the caller says that it is root's, and what to do.
    #[test]
    fn a_denied_default_ca_file_says_it_is_for_root() {
        let denied = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        let default = FileArg::default(DEFAULT_CA_FILE.into());
        let e = read_error(&default, &denied);
        assert!(e.contains(DEFAULT_CA_FILE), "{e}");
        assert!(e.contains("readable by root only"), "{e}");
        assert!(e.contains("--ca-file"), "{e}");
        // Any other file, or any other failure, gets the general advice.
        let e = read_error(&FileArg::default("/elsewhere/ca.pem".into()), &denied);
        assert!(
            !e.contains("root only") && e.contains("TORNGAT_CA_FILE"),
            "{e}"
        );
        let e = read_error(
            &default,
            &std::io::Error::from(std::io::ErrorKind::NotFound),
        );
        assert!(
            !e.contains("root only") && e.contains("TORNGAT_CA_FILE"),
            "{e}"
        );
    }

    /// A real file that cannot be read gives the error through `ClusterCa::read`, naming the file by its
    /// path if it is a default, by its option if the user gave it (never by the path given).
    #[test]
    fn an_unreadable_ca_file_is_an_error_naming_it() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let f = dir.path().join("ca.pem");
        std::fs::write(&f, "x").unwrap();
        std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o000)).unwrap();
        // Root reads any file, so there is nothing to refuse as uid 0.
        if std::fs::read(&f).is_ok() {
            return;
        }
        let e = ClusterCa::read(&FileArg::default(f.clone())).unwrap_err();
        assert!(e.contains("ca.pem") && e.contains("TORNGAT_CA_FILE"), "{e}");
        let e = ClusterCa::read(&FileArg::given(f, "--ca-file")).unwrap_err();
        assert!(e.contains("the file given to --ca-file"), "{e}");
        assert!(
            !e.contains("ca.pem") && !e.contains(&*dir.path().to_string_lossy()),
            "{e}"
        );
    }

    /// There is no plain HTTP, also to a loopback address (which it once had): only `https://`.
    #[test]
    fn plain_http_is_refused_also_to_loopback() {
        for (u, h, p) in [
            ("127.0.0.1:8080", "127.0.0.1", 8080),
            ("127.1.2.3", "127.1.2.3", 443),
            ("localhost:9000/", "localhost", 9000),
            ("[::1]:8080", "::1", 8080),
        ] {
            let e = parse_api_url(&format!("http://{u}")).unwrap_err();
            assert!(e.contains("https://"), "{u}: {e}");
            assert_eq!(
                parse_api_url(&format!("https://{u}")),
                Ok((h.to_string(), p)),
                "{u}"
            );
        }
    }

    #[test]
    fn https_urls_to_any_host_are_accepted() {
        for (u, h, p) in [
            ("https://10.0.0.1:8443", "10.0.0.1", 8443),
            ("https://ctl.example", "ctl.example", 443),
            ("https://[fd00::1]:8443/", "fd00::1", 8443),
            ("https://127.0.0.1:8443", "127.0.0.1", 8443),
        ] {
            assert_eq!(parse_api_url(u), Ok((h.to_string(), p)), "{u}");
        }
    }

    #[test]
    fn other_urls_are_refused() {
        for u in [
            "https://user@10.0.0.1",
            "https://10.0.0.1/v1",
            "https://127.0.0.1:8080?x=1",
            "http://10.0.0.1:8080",
            "http://example.com",
            "http://127.0.0.1.example.com",
            "http://user@127.0.0.1",
            "http://127.0.0.1:8080/v1",
            "http://[::2]",
            "127.0.0.1:8080",
            "ftp://localhost",
            "",
        ] {
            assert!(parse_api_url(u).is_err(), "{u}");
        }
    }

    /// A key file holds one certificate and one key, and neither its content nor the key shows in
    /// an error or in `Debug`.
    #[test]
    fn a_key_file_is_one_certificate_and_one_key() {
        let (file, fp) = torngat_pki::admin::new_admin_key("admin").unwrap();
        let k = KeyFile::parse(file.as_bytes()).unwrap();
        assert_eq!(k.fingerprint().unwrap(), fp);
        assert_eq!(format!("{k:?}"), "KeyFile(<redacted>)");
        let key_only = &file[file.find("-----BEGIN PRIVATE KEY").unwrap()..];
        let cert_only = &file[..file.find("-----BEGIN PRIVATE KEY").unwrap()];
        let (other, _) = torngat_pki::admin::new_admin_key("other").unwrap();
        let other_key = &other[other.find("-----BEGIN PRIVATE KEY").unwrap()..];
        for bad in [
            key_only.to_owned(),
            cert_only.to_owned(),
            format!("{cert_only}{}", file.as_str()),
            format!("{}{other_key}", file.as_str()),
            format!("{cert_only}{other_key}{key_only}"),
            String::new(),
            "not pem".into(),
        ] {
            let e = KeyFile::parse(bad.as_bytes()).unwrap_err();
            assert!(!e.contains("PRIVATE") && !e.contains("MI"), "{e}");
        }
    }

    /// The key must be the certificate's, and a P-256 one: another key file's key beside this
    /// certificate, or a P-384 key and certificate, are refused with what is wrong, never the
    /// file's content.
    #[test]
    fn a_key_file_holds_the_p256_key_of_its_certificate() {
        let (file, _) = torngat_pki::admin::new_admin_key("admin").unwrap();
        let (other, _) = torngat_pki::admin::new_admin_key("other").unwrap();
        let at = |f: &str| f.find("-----BEGIN PRIVATE KEY").unwrap();
        let swapped = format!("{}{}", &file[..at(&file)], &other[at(&other)..]);
        let e = KeyFile::parse(swapped.as_bytes()).unwrap_err();
        assert!(e.contains("not the key of its certificate"), "{e}");
        let p384 = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384).unwrap();
        let cert = rcgen::CertificateParams::new(Vec::<String>::new())
            .unwrap()
            .self_signed(&p384)
            .unwrap();
        let wrong = format!("{}{}", cert.pem(), p384.serialize_pem());
        let e = KeyFile::parse(wrong.as_bytes()).unwrap_err();
        assert!(e.contains("P-256"), "{e}");
        for e in [e, KeyFile::parse(swapped.as_bytes()).unwrap_err()] {
            assert!(!e.contains("PRIVATE") && !e.contains("MI"), "{e}");
        }
    }

    /// #257: `Debug` shows no host, whichever it is (one given could be key text).
    #[test]
    fn no_host_is_shown_in_debug() {
        for host in [
            "192.0.2.7",
            "ctl-1.example.net",
            "x9f86d081884c7d659a2feaa0c55ad015",
        ] {
            let apis = vec![Api::parse(&format!("https://{host}:8443"), Side::Customers).unwrap()];
            for shown in [format!("{apis:?}"), format!("{apis:#?}")] {
                assert!(!shown.contains(host), "{shown}");
                assert!(shown.contains("8443"), "{shown}");
            }
        }
    }

    /// An address a message names is shown only if it has the shape of one: what was given after
    /// `https://` could be a line of a key pasted by mistake.
    #[test]
    fn an_address_is_shown_only_if_it_looks_like_one() {
        for (url, shown) in [
            ("https://192.0.2.7:8443", "192.0.2.7:8443"),
            ("https://[2001:db8::7]:8443", "[2001:db8::7]:8443"),
            ("https://ctl-1.example.net", "ctl-1.example.net:443"),
        ] {
            assert_eq!(Api::parse(url, Side::Customers).unwrap().to_string(), shown);
        }
        for host in [
            "MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg",
            "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
            "nO3fL9q-Xk2_Wb7mVd4ZtR8sYpQ1aE6hJcU0iGvKlMx",
        ] {
            let shown = Api::parse(&format!("https://{host}:8443"), Side::Customers)
                .unwrap()
                .to_string();
            assert!(shown.contains("--api") && !shown.contains(host), "{shown}");
        }
    }

    /// A redirect is kept only to `https://` at a host and port, with the same path and query.
    #[test]
    fn a_redirect_is_kept_only_to_https_and_the_same_path() {
        let path = "/v1/platform/nodes?page_size=2";
        let from = Api::new("192.0.2.1".into(), 8443, Side::Customers);
        let at = |l: &str| from.redirect(l, path).map(|a| a.authority);
        assert_eq!(
            at("https://192.0.2.7:8443/v1/platform/nodes?page_size=2"),
            Some("192.0.2.7:8443".into())
        );
        assert_eq!(
            at("https://[2001:db8::7]:8443/v1/platform/nodes?page_size=2"),
            Some("[2001:db8::7]:8443".into())
        );
        for bad in [
            "http://192.0.2.7:8443/v1/platform/nodes?page_size=2",
            "https://192.0.2.7:8443/v1/platform/nodes",
            "https://192.0.2.7:8443/v1/platform/nodes?page_size=3",
            "https://192.0.2.7:8443/v1/platform/backup",
            "https://u@192.0.2.7:8443/v1/platform/nodes?page_size=2",
            "/v1/platform/nodes?page_size=2",
            "ftp://192.0.2.7/v1/platform/nodes?page_size=2",
            "",
        ] {
            assert_eq!(at(bad), None, "{bad}");
        }
    }

    /// #256: a redirect is kept only to an IP address, never to a name: nothing is looked up or
    /// reached at a host a controller names.
    #[test]
    fn a_redirect_is_kept_only_to_an_ip_address() {
        let path = "/v1/platform/nodes";
        let from = Api::new("192.0.2.1".into(), 8443, Side::Customers);
        let at = |l: &str| from.redirect(l, path).map(|a| a.authority);
        assert_eq!(
            at("https://10.0.0.2:8443/v1/platform/nodes"),
            Some("10.0.0.2:8443".into())
        );
        assert_eq!(
            at("https://[fd00::2]/v1/platform/nodes"),
            Some("[fd00::2]:443".into())
        );
        for named in [
            "https://localhost:8443/v1/platform/nodes",
            "https://ctl-1.example.net:8443/v1/platform/nodes",
            "https://api.torngat:8443/v1/platform/nodes",
            "https://10.0.0.2.nip.io:8443/v1/platform/nodes",
            "https://10.2:8443/v1/platform/nodes",
            "https://0x0a000002:8443/v1/platform/nodes",
            "https://[fe80::1%25eth0]:8443/v1/platform/nodes",
            "https://[10.0.0.2]:8443/v1/platform/nodes",
            "https://ctl-1.example.net.:8443/v1/platform/nodes",
            "https://010.0.0.2:8443/v1/platform/nodes",
        ] {
            assert_eq!(at(named), None, "{named}");
        }
    }

    /// #571: a request goes to the side that has its path, whatever its query.
    #[test]
    fn a_request_goes_to_the_side_that_has_its_path() {
        for path in [
            "/v1/platform/nodes",
            "/v1/platform/orgs/acme",
            "/v1/platform/nodes?limit=1",
            "/v1/platform",
            "/v1/orgs/system",
            "/v1/orgs/system?uid=1",
            "/v1/orgs/system:undelete",
            "/v1/orgs/system/projects/tools/instances/vm:stop",
            "/v1/orgs/system/projects/tools/operations/0197",
            "/v1/platform/operations/0197",
            // Asked by an administrator alone, or nobody's.
            "/v1/version",
            "/v1/roles/viewer",
            "/v1/orgs",
            "/v1/platformx",
            "/",
        ] {
            assert_eq!(Side::of(path), Side::Operators, "{path}");
        }
        for path in [
            "/v1/orgs/acme/projects/web/operations/0197",
            "/v1/orgs/acme/projects",
            "/v1/orgs/acme/projects/system",
            "/v1/orgs/system2/projects",
            "/v1/orgs/a/projects?x=/v1/platform/nodes",
        ] {
            assert_eq!(Side::of(path), Side::Customers, "{path}");
        }
        for (side, name, port) in [
            (Side::Customers, "api.torngat", torngat_members::API_PORT),
            (
                Side::Operators,
                "platform.torngat",
                torngat_members::PLATFORM_PORT,
            ),
        ] {
            assert_eq!((side.name(), side.port()), (name, port));
        }
    }

    /// #571: without `--platform-api`, the operators' API is looked for on the hosts of `--api`: at
    /// port 8444, at 8081 on loopback, whatever the port given. With it, there alone.
    #[test]
    fn the_operators_addresses_are_derived_from_the_customers_or_given() {
        let api = ["192.0.2.7:8443", "[2001:db8::7]:9000", "c.example"];
        let loopback = ["127.0.0.1:8080", "[::1]:1", "localhost:8443"];
        let urls = |a: &[&str]| a.iter().map(|a| format!("https://{a}")).collect::<Vec<_>>();
        let operators = |api: &[&str], platform: &[&str]| {
            let customers = addresses(&urls(api), Side::Customers).unwrap();
            let got = super::operators(&urls(platform), &customers).unwrap();
            assert!(got.iter().all(|a| a.side == Side::Operators));
            assert!(got.iter().all(|a| a.derived == platform.is_empty()));
            got.into_iter().map(|a| a.authority).collect::<Vec<_>>()
        };
        assert_eq!(
            operators(&api, &[]),
            ["192.0.2.7:8444", "[2001:db8::7]:8444", "c.example:8444"]
        );
        assert_eq!(
            operators(&loopback, &[]),
            ["127.0.0.1:8081", "[::1]:8081", "localhost:8081"]
        );
        assert_eq!(operators(&api, &["192.0.2.9:9443"]), ["192.0.2.9:9443"]);
    }

    /// #571: a redirect stays on its side: the leader must prove the name of the side that sent the
    /// request on.
    #[test]
    fn a_redirect_stays_on_its_side() {
        for side in [Side::Customers, Side::Operators] {
            let from = Api::new("192.0.2.1".into(), 1, side);
            let to = from.redirect("https://192.0.2.2:8444/p", "/p").unwrap();
            assert_eq!((to.side, to.derived), (side, false));
        }
    }

    #[test]
    fn api_errors_are_formatted() {
        let body = br#"{"error":{"code":404,"message":"no such node","status":"NOT_FOUND"}}"#;
        assert_eq!(error_text(404, body), "NOT_FOUND: no such node");
        assert_eq!(error_text(502, b"<html>"), "502: unexpected answer");
        let lacks =
            br#"{"error":{"message":"x is not granted on orgs/acme","status":"PERMISSION_DENIED",
            "details":[{"permission":"x","resource":"orgs/acme","roles":["editor","admin"]}]}}"#;
        let want = "PERMISSION_DENIED: x is not granted on orgs/acme. \
                    One of these roles on orgs/acme would do: editor, admin";
        assert_eq!(error_text(403, lacks), want);
        // Who gives a role lacks something of it: a role with that one permission would not do.
        let why =
            "the role admin is given only by who holds all of it: x is not granted on orgs/acme";
        let mut given: Value = serde_json::from_slice(lacks).unwrap();
        given["error"]["message"] = why.into();
        let want = format!(
            "PERMISSION_DENIED: {why}. Ask somebody who holds all of that role on orgs/acme to give it"
        );
        assert_eq!(error_text(403, given.to_string().as_bytes()), want);
        // So does who makes a role.
        let why = "a role is made only of what its maker holds: x is not granted on orgs/acme";
        given["error"]["message"] = why.into();
        let want =
            format!("PERMISSION_DENIED: {why}. Ask somebody who holds x on orgs/acme to do it");
        assert_eq!(error_text(403, given.to_string().as_bytes()), want);
        // The organization's own roles, apart.
        let mut own: Value = serde_json::from_slice(lacks).unwrap();
        own["error"]["details"][0]["custom_roles"] = serde_json::json!(["editor", "ops"]);
        let said = error_text(403, own.to_string().as_bytes());
        let of_own = "would do: editor, admin. \
                      Of your organization's own roles, one of these would do: editor, ops";
        assert!(said.ends_with(of_own), "{said}");
        own["error"]["details"][0]["more_roles"] = true.into();
        own["error"]["details"][0]["roles"] = serde_json::json!([]);
        let said = error_text(403, own.to_string().as_bytes());
        let of_own = "on orgs/acme. Of your organization's own roles, one of these would do: \
                      editor, ops, and more";
        assert!(said.ends_with(of_own), "{said}");
        // No role would do against a deny rule: it is the message that names it.
        let why = "x is denied on orgs/acme by orgs/acme/denyRules/suspension";
        given["error"]["message"] = why.into();
        let detail = &mut given["error"]["details"][0];
        detail["roles"] = serde_json::json!([]);
        detail["decided_by"] = serde_json::json!(["orgs/acme/denyRules/suspension"]);
        let told = error_text(403, given.to_string().as_bytes());
        assert_eq!(told, format!("PERMISSION_DENIED: {why}"));
    }

    /// Who is refused a permission in an organization is told who can see why; of the platform's nobody can.
    #[test]
    fn a_refused_permission_says_who_can_see_why() {
        let refused = |on: &str| {
            let detail = serde_json::json!({"permission": "x", "resource": on});
            serde_json::json!({"error": {"message": "no", "details": [detail]}}).to_string()
        };
        let told = how_to_see_why(refused("orgs/acme/projects/web").as_bytes());
        assert!(told.contains("torngat access troubleshoot"), "{told}");
        assert_eq!(told.lines().count(), 2, "a line of its own");
        assert_eq!(how_to_see_why(refused("platform").as_bytes()), "");
        let suspended =
            br#"{"error":{"details":[{"metadata":{"resource":"orgs/acme"},"reason":"SUSPENDED"}]}}"#;
        assert_eq!(how_to_see_why(suspended), "");
        assert_eq!(how_to_see_why(b"<html>"), "");
    }

    /// A question changes nothing, so it goes on at the next address after any `503`.
    #[test]
    fn a_question_about_access_can_be_repeated() {
        let asks = |path| can_repeat(&Method::POST, path);
        assert!(asks("/v1/orgs/acme/policy:troubleshoot"));
        assert!(!asks("/v1/orgs/acme/roleBindings"));
        assert!(!asks("/v1/orgs/acme/projects/policy:troubleshoot"));
    }

    /// Of an image, only the requests of its upload are made twice: not its create, nor its delete.
    #[test]
    fn a_part_and_a_finish_of_an_upload_can_be_repeated() {
        for images in ["/v1/orgs/acme/projects/web/images", "/v1/platform/images"] {
            let can = |method, rest: &str| can_repeat(&method, &format!("{images}{rest}"));
            assert!(can(Method::PUT, "/debian/upload/parts/1"));
            assert!(can(Method::POST, "/debian/upload:finish"));
            assert!(!can(Method::POST, "?image_id=debian"));
            assert!(!can(Method::DELETE, "/debian"));
            assert!(!can(Method::DELETE, "/debian/upload/parts/1"));
            assert!(!can(Method::PATCH, "/upload:finish"));
        }
        let other = "/v1/orgs/acme/projects/web/instances/vm/upload/parts/1";
        assert!(!can_repeat(&Method::PUT, other));
    }

    /// The commands that show the custom constraints are given for those alone, and never with a
    /// name that is none.
    #[test]
    fn a_refusal_by_a_custom_constraint_says_how_to_see_it() {
        let limit = |name: &str, on: &str| serde_json::json!({"constraint": name, "set_on": on});
        let told = |list: &str, limits: &[Value]| {
            let e = serde_json::json!({"error": {
                "status": "X", "message": "no", "details": [{list: limits}],
            }});
            error_text(400, e.to_string().as_bytes())
        };
        let fixed = limit("compute.max_instance", "orgs/acme");
        assert_eq!(told("violations", std::slice::from_ref(&fixed)), "X: no");
        let odd = [
            limit("custom/$(x)", "orgs/acme"),
            limit("custom/x", "orgs/a b"),
        ];
        assert_eq!(told("violations", &odd), "X: no");
        let see = "To see what is asked (needs a role on the organization):\n  \
                   torngat custom-constraint show acme/size";
        let size = limit("custom/size", "orgs/acme");
        let both = told("violations", &[fixed, size.clone()]);
        assert_eq!(both, format!("X: no\n{see}"));
        let failed = told("failures", &[size, limit("custom/team", "orgs/acme")]);
        assert_eq!(
            failed,
            format!(
                "X: no. Sending it again does not help\n{see}\n  \
                 torngat custom-constraint show acme/team"
            )
        );
    }
}

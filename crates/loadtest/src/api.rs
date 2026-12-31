//! A small client of the real API: HTTP/1.1 over TLS, the server verified against the cluster CA,
//! the client authenticated with a key file (`torngat admin-key new`; never printed): the
//! administrator's on the operators' side, a service account's on the customers'. Connections are
//! kept open and reused.
//!
//! The API has two sides (#571): a call for `/v1/platform/...` or the organization `system` goes to
//! the operators' (`--platform-api`, verified as `platform.torngat`), any other to the customers'
//! (`--api`, as `api.torngat`). Of each it is given one address or more (each controller's). A call goes to the
//! address that served the last one; if it cannot connect there, or is answered with a redirect
//! (`307`: that controller does not lead), it tries the next address, never the redirect's
//! `Location`. A call served that way is counted and timed as `api.<what>.moved`, apart from
//! `api.<what>`, so that those keep the timings of a leader's own answers.
//!
//! A call held back (`429` with `Retry-After`: nothing was done) is sent again to the same address
//! after that wait, [`HELD_BACK_TRIES`] times in all at most: each `429` is counted as
//! `api.<what>.429`, each time it was sent again as `api.<what>.sent_again`, and a call served so
//! is timed, its waits included, as `api.<what>.held_back` alone.

use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST, RETRY_AFTER};
use http::{HeaderValue, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::Deserialize;
use torngat_agent::backoff::spread_seed;
use torngat_api::tenancy::is_on_operators_side;
use uuid::Uuid;
use zeroize::Zeroizing;

use crate::check::ApiView;
use crate::stats::Stats;

/// How long an address may take to answer a request sent to it (the whole answer, its body
/// included): a request at a controller that hangs fails there, and the next call starts at the
/// next address. Short in this crate's tests.
const ANSWER_WITHIN: Duration = if cfg!(test) {
    Duration::from_secs(2)
} else {
    Duration::from_secs(60)
};
/// The longest a call may take in all, above the bounds per address: a backstop. A call it ends
/// does not move to the next address.
const BACKSTOP: Duration = Duration::from_secs(120);
/// How long a connection to one address may take (TCP, TLS, HTTP): an address that takes it and
/// never answers (a controller stopped mid-way) is left for the next.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// Most reads and writes of an object that changed in between (as the CLI's `RMW_TRIES`).
const RMW_TRIES: u32 = 4;

/// Times a call is sent to an address that holds it back (`429` with `Retry-After`: too many
/// requests at once, nothing done), at most.
const HELD_BACK_TRIES: u64 = 5;
/// The longest `Retry-After` waited as said.
const MAX_HELD_BACK: Duration = Duration::from_secs(10);

/// The wait before a call held back is sent again: what the server said, and up to as much again
/// by `jitter`, so that calls refused together do not come back together.
fn held_back_wait(after: Duration, jitter: u64) -> Duration {
    let after = after.min(MAX_HELD_BACK);
    after + after.mul_f64(jitter as f64 / u64::MAX as f64)
}

/// One HTTP/1.1 connection's sending side.
type Sender = SendRequest<Full<Bytes>>;
/// A connection, before anything was sent on it.
pub type Connection = tokio_rustls::client::TlsStream<tokio::net::TcpStream>;

#[derive(Clone)]
pub struct Api {
    customers: Side,
    operators: Side,
    /// `Bearer` and the token sent with each call, for a person's session: marked as a secret.
    bearer: Option<HeaderValue>,
    /// How often a call that is held back is sent to an address: [`HELD_BACK_TRIES`], or once.
    tries: u64,
    stats: Arc<Stats>,
}

/// One side of the API: its addresses and the name each must prove.
#[derive(Clone)]
struct Side {
    name: &'static str,
    /// With the key that its calls are made with.
    tls: tokio_rustls::TlsConnector,
    addrs: Arc<[String]>,
    /// The address that served the last call: the next starts there.
    current: Arc<AtomicUsize>,
    /// Idle connections, per address.
    idle: Arc<[Mutex<Vec<Sender>>]>,
}

impl Side {
    fn new(
        name: &'static str,
        addrs: &[String],
        tls: tokio_rustls::TlsConnector,
    ) -> Result<Self, String> {
        if addrs.is_empty() {
            return Err(format!("no API address for {name}"));
        }
        Ok(Self {
            name,
            tls,
            addrs: addrs.into(),
            current: Arc::default(),
            idle: addrs.iter().map(|_| Mutex::default()).collect(),
        })
    }
}

/// Its addresses only: never the key.
impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("customers", &self.customers.addrs)
            .field("operators", &self.operators.addrs)
            .finish_non_exhaustive()
    }
}

/// Why a call was not served at one address.
enum Miss {
    /// Not there: no connection could be made, or a redirect (that controller does not lead).
    /// The next address is tried.
    Elsewhere(ApiError),
    /// Held back there for now, nothing done: sent again after about this long.
    HeldBack(ApiError, Duration),
    /// Its answer, or an error once the request may have been sent: not tried elsewhere (it
    /// may have been done).
    Failed(ApiError),
}

/// An API answer that is not a success: its status (0 without one), its text, and how long to wait before
/// it is sent again, where `torngat login` would (`None`: it gives up).
#[derive(Debug)]
pub struct ApiError(pub u16, pub String, pub Option<Duration>);

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}

impl std::error::Error for ApiError {}

fn local(e: impl std::fmt::Display) -> ApiError {
    ApiError(0, e.to_string(), None)
}

/// How long the client waits before it asks for a session again (`ask` and `may_pass` in `crates/cli`): not for
/// a bound that is full, a `429` with a reason and no time to come back.
fn again(status: u16, after: Option<u64>, body: &[u8]) -> Option<Duration> {
    let is_full = || {
        let v: serde_json::Value = serde_json::from_slice(body).unwrap_or_default();
        let details = v["error"]["details"].as_array();
        details.is_some_and(|d| d.iter().any(|d| d["reason"].is_string()))
    };
    match (status, after) {
        (429 | 503, Some(s)) => Some(Duration::from_secs(s)),
        (429, None) if is_full() => None,
        (429 | 500.., _) => Some(Duration::ZERO),
        _ => None,
    }
}

fn read(file: &Path) -> Result<Vec<u8>, String> {
    std::fs::read(file).map_err(|e| format!("{}: {e}", file.display()))
}

/// The certificates in `ca_file`, the only ones trusted.
fn roots_of(ca_file: &Path) -> Result<rustls::RootCertStore, String> {
    let ca = torngat_pki::pem_certs(&read(ca_file)?)
        .map_err(|_| format!("{}: expected PEM certificates", ca_file.display()))?;
    let mut roots = rustls::RootCertStore::empty();
    for c in ca {
        roots
            .add(CertificateDer::from(c))
            .map_err(|e| format!("{}: {e}", ca_file.display()))?;
    }
    Ok(roots)
}

/// What connects to a server that `roots` vouch for, with the key in `key_file`, if any.
fn connector(
    roots: &rustls::RootCertStore,
    key_file: Option<&Path>,
) -> Result<tokio_rustls::TlsConnector, String> {
    let config = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| e.to_string())?
        .with_root_certificates(roots.clone());
    let mut config = match key_file {
        None => config.with_no_client_auth(),
        Some(path) => {
            let file = Zeroizing::new(read(path)?);
            let bad = || format!("{}: expected a certificate and a key (PEM)", path.display());
            let cert = CertificateDer::from_pem_slice(&file).map_err(|_| bad())?;
            let key = PrivateKeyDer::from_pem_slice(&file).map_err(|_| bad())?;
            let config = config.with_client_auth_cert(vec![cert], key);
            config.map_err(|e| format!("{}: {e}", path.display()))?
        }
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(tokio_rustls::TlsConnector::from(Arc::new(config)))
}

impl Api {
    /// The customers' API at `customers` and the operators' at `operators` (`host:port` each, a
    /// side's tried in turn), trusting only the CA certificate in `ca_file`: the operators' as the
    /// administrator whose key file (certificate, then key, PEM) is `key_file`, the customers' as the
    /// service account whose key file is `project_key`, or with no key.
    pub fn new(
        (customers, operators): (&[String], &[String]),
        ca_file: &Path,
        key_file: &Path,
        project_key: Option<&Path>,
        stats: Arc<Stats>,
    ) -> Result<Self, String> {
        let keys = (project_key, Some(key_file));
        Self::with_keys((customers, operators), ca_file, keys, stats)
    }

    /// The same with the key file for each side, if any.
    pub fn with_keys(
        (customers, operators): (&[String], &[String]),
        ca_file: &Path,
        (of_customers, of_operators): (Option<&Path>, Option<&Path>),
        stats: Arc<Stats>,
    ) -> Result<Self, String> {
        let roots = roots_of(ca_file)?;
        let of_customers = connector(&roots, of_customers)?;
        let of_operators = connector(&roots, of_operators)?;
        Ok(Self {
            customers: Side::new(torngat_pki::API_NAME, customers, of_customers)?,
            operators: Side::new(torngat_pki::PLATFORM_NAME, operators, of_operators)?,
            bearer: None,
            tries: HELD_BACK_TRIES,
            stats,
        })
    }

    /// A client of one other server, at `addr`, which proves `name` by the certificates in `ca_file`: the
    /// test identity provider.
    pub fn of_other(
        name: &'static str,
        addr: &str,
        ca_file: &Path,
        stats: Arc<Stats>,
    ) -> Result<Self, String> {
        let tls = connector(&roots_of(ca_file)?, None)?;
        let side = Side::new(name, &[addr.to_owned()], tls)?;
        Ok(Self {
            customers: side.clone(),
            operators: side,
            bearer: None,
            tries: 1,
            stats,
        })
    }

    /// The same, its connections shared, with `token` sent as the bearer of each call.
    pub fn with_token(&self, token: &str) -> Result<Self, String> {
        let bearer = Zeroizing::new(format!("Bearer {token}"));
        let bearer = HeaderValue::from_maybe_shared(Bytes::from_owner(bearer));
        let mut bearer = bearer.map_err(|_| "a token that no header can hold")?;
        bearer.set_sensitive(true);
        Ok(Self {
            bearer: Some(bearer),
            ..self.clone()
        })
    }

    /// The same, each call of which is sent once to an address, held back or not.
    pub fn once_each(self) -> Self {
        Self { tries: 1, ..self }
    }

    /// A new connection to the current address of the side that has `path`, and the head of a request there
    /// with a body of `length` bytes, for a request that is sent by hand.
    pub async fn open(
        &self,
        method: &Method,
        path: &str,
        length: u64,
    ) -> Result<(Connection, Zeroizing<Vec<u8>>), ApiError> {
        let side = self.side(path);
        let tls = self.tls(side, side.current.load(Ordering::Relaxed));
        let tls = tokio::time::timeout(CONNECT_TIMEOUT, tls)
            .await
            .map_err(|_| local("connection timed out"))??;
        let plain = format!(
            "{method} {path} HTTP/1.1\r\nhost: {}\r\ncontent-type: application/json\r\n\
             content-length: {length}\r\n",
            side.name
        );
        let bearer = self.bearer.as_ref().map_or(&b""[..], |b| b.as_bytes());
        // With room for all of it: no part of the token is left behind.
        let mut head = Zeroizing::new(Vec::with_capacity(plain.len() + bearer.len() + 32));
        head.extend(plain.as_bytes());
        if !bearer.is_empty() {
            head.extend(b"authorization: ");
            head.extend(bearer);
            head.extend(b"\r\n");
        }
        head.extend(b"\r\n");
        Ok((tls, head))
    }

    /// The side that has `path`.
    fn side(&self, path: &str) -> &Side {
        let org = path.strip_prefix("/v1/orgs/").unwrap_or_default();
        let org = org.split(['/', '?']).next().unwrap_or_default();
        if path.starts_with("/v1/platform/") || is_on_operators_side(org) {
            &self.operators
        } else {
            &self.customers
        }
    }

    /// A connection to address `at` of `side` ready to send: an idle one, or (none, or one that is
    /// no longer ready) a new one, within [`CONNECT_TIMEOUT`].
    async fn ready(&self, side: &Side, at: usize) -> Result<Sender, ApiError> {
        let idle = side.idle[at]
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        if let Some(mut s) = idle
            && s.ready().await.is_ok()
        {
            return Ok(s);
        }
        let mut s = tokio::time::timeout(CONNECT_TIMEOUT, self.connect(side, at))
            .await
            .map_err(|_| local("connection timed out"))??;
        s.ready().await.map_err(local)?;
        Ok(s)
    }

    /// Whether every idle connection to the customers' address `at` is closed, none at all included
    /// (tests).
    #[cfg(test)]
    fn idle_closed(&self, at: usize) -> bool {
        let idle = &self.customers.idle[at];
        let idle = idle.lock().unwrap_or_else(PoisonError::into_inner);
        idle.iter().all(|s| s.is_closed())
    }

    async fn tls(&self, side: &Side, at: usize) -> Result<Connection, ApiError> {
        let tcp = tokio::net::TcpStream::connect(&side.addrs[at]);
        let tcp = tcp.await.map_err(local)?;
        let name = ServerName::try_from(side.name).map_err(local)?;
        side.tls.connect(name, tcp).await.map_err(local)
    }

    async fn connect(&self, side: &Side, at: usize) -> Result<Sender, ApiError> {
        let tls = self.tls(side, at).await?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(local)?;
        tokio::spawn(conn);
        Ok(sender)
    }

    /// Sends a request and times it as `api.<what>`, as `api.<what>.moved` (also counted) when the
    /// address that served the last call did not serve it, or as `api.<what>.held_back` when it
    /// was held back first; the body of a success.
    pub async fn call(
        &self,
        what: &str,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ApiError> {
        let answer = self.call_with(what, method, path, body.map(Bytes::from));
        answer.await.map(|body| body.to_vec())
    }

    /// The same, without a copy of the body or of the answer.
    pub async fn call_with(
        &self,
        what: &str,
        method: Method,
        path: &str,
        body: Option<Bytes>,
    ) -> Result<Bytes, ApiError> {
        let started = Instant::now();
        let mut held_back = false;
        let sent = self.send_any(what, method, path, body, &mut held_back);
        let r = tokio::time::timeout(BACKSTOP, sent)
            .await
            .unwrap_or_else(|_| Err(local("timed out")));
        match &r {
            Ok((_, moved)) => {
                if *moved {
                    self.stats.count(&format!("api.{what}.moved"));
                }
                let how = match (held_back, moved) {
                    (true, _) => ".held_back",
                    (false, true) => ".moved",
                    (false, false) => "",
                };
                self.stats
                    .time(&format!("api.{what}{how}"), started.elapsed());
            }
            Err(e) => self.stats.count(&format!("api.{what}.err.{}", e.0)),
        }
        r.map(|(body, _)| body)
    }

    /// Sends the request to each address in turn from the current one, until one serves it (or
    /// fails it where it was sent); its body, and whether it moved to another address. Sets
    /// `held_back` when one held it back.
    async fn send_any(
        &self,
        what: &str,
        method: Method,
        path: &str,
        body: Option<Bytes>,
        held_back: &mut bool,
    ) -> Result<(Bytes, bool), ApiError> {
        let json = body.is_some();
        let body = body.unwrap_or_default();
        let side = self.side(path);
        let first = side.current.load(Ordering::Relaxed);
        let mut last = None;
        for k in 0..side.addrs.len() {
            let at = (first + k) % side.addrs.len();
            let mut tries = 1;
            let sent = loop {
                let sent = self.send((side, at), method.clone(), path, json, body.clone());
                match sent.await {
                    Err(Miss::HeldBack(_, after)) if tries < self.tries => {
                        self.stats.count(&format!("api.{what}.429"));
                        *held_back = true;
                        tokio::time::sleep(held_back_wait(after, spread_seed())).await;
                        self.stats.count(&format!("api.{what}.sent_again"));
                        tries += 1;
                    }
                    sent => break sent,
                }
            };
            match sent {
                Ok(b) => {
                    if k > 0 {
                        side.current.store(at, Ordering::Relaxed);
                    }
                    return Ok((b, k > 0));
                }
                Err(Miss::Failed(e) | Miss::HeldBack(e, _)) => {
                    if e.0 == 429 {
                        self.stats.count(&format!("api.{what}.429"));
                    }
                    // Never sent again (it may have been done). A connection lost there: the
                    // next call starts at the next address; an answer: here.
                    let next = if e.0 == 0 {
                        (at + 1) % side.addrs.len()
                    } else {
                        at
                    };
                    side.current.store(next, Ordering::Relaxed);
                    return Err(e);
                }
                Err(Miss::Elsewhere(e)) => last = Some(e),
            }
        }
        Err(last.unwrap_or_else(|| local("no API address")))
    }

    async fn send(
        &self,
        (side, at): (&Side, usize),
        method: Method,
        path: &str,
        json: bool,
        body: Bytes,
    ) -> Result<Bytes, Miss> {
        fn failed(e: impl std::fmt::Display) -> Miss {
            Miss::Failed(local(e))
        }
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, side.name);
        if json {
            req = req.header(CONTENT_TYPE, "application/json");
        }
        if let Some(bearer) = &self.bearer {
            req = req.header(AUTHORIZATION, bearer);
        }
        let req = req.body(Full::new(body)).map_err(failed)?;
        let pool = &side.idle[at];
        // Nothing sent yet: another address may serve it.
        let mut sender = self.ready(side, at).await.map_err(Miss::Elsewhere)?;
        // Once sent it is never sent again: an answer that does not come in time is a failure
        // here, and the next call starts at the next address.
        let answer = async {
            let resp = sender.send_request(req).await.map_err(failed)?;
            let status = resp.status();
            let after = resp.headers().get(RETRY_AFTER);
            let after = after.and_then(|v| v.to_str().ok()?.trim().parse().ok());
            let bytes = resp.into_body().collect().await.map_err(failed)?.to_bytes();
            Ok((status, after, bytes))
        };
        let (status, after, bytes) = tokio::time::timeout(ANSWER_WITHIN, answer)
            .await
            .map_err(|_| failed("timed out"))??;
        if !sender.is_closed() {
            pool.lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(sender);
        }
        if status.is_success() {
            Ok(bytes)
        } else if status == http::StatusCode::TEMPORARY_REDIRECT {
            // Not followed: the next address given is tried.
            Err(Miss::Elsewhere(ApiError(
                status.as_u16(),
                "no controller given leads: give every controller's API (`torngat member list` \
                 shows them)"
                    .into(),
                None,
            )))
        } else {
            let text = String::from_utf8_lossy(&bytes).chars().take(300).collect();
            let e = ApiError(status.as_u16(), text, again(status.as_u16(), after, &bytes));
            Err(match after {
                Some(s) if status == http::StatusCode::TOO_MANY_REQUESTS => {
                    Miss::HeldBack(e, Duration::from_secs(s))
                }
                _ => Miss::Failed(e),
            })
        }
    }

    /// Gives node `name` the role `compute`, once its record exists (its join makes it, with no
    /// role): the controller places nothing on a node before, nor before the node's first
    /// registration makes it `active`. Waits up to `wait` for the record; reads and writes again if
    /// the node changed in between (its registrations change it).
    pub async fn give_compute(&self, name: &str, wait: Duration) -> Result<(), ApiError> {
        let path = format!("/v1/platform/nodes/{name}");
        let deadline = Instant::now() + wait;
        let mut tries = 0;
        loop {
            let node: serde_json::Value =
                match self.call("get_node", Method::GET, &path, None).await {
                    Ok(b) => serde_json::from_slice(&b).map_err(local)?,
                    Err(e) if e.0 == 404 && Instant::now() < deadline => {
                        tokio::time::sleep(Duration::from_millis(200)).await;
                        continue;
                    }
                    Err(e) => return Err(e),
                };
            let mut spec = node["spec"].clone();
            spec["roles"] = serde_json::json!(["compute"]);
            let body = serde_json::json!({"etag": node["metadata"]["etag"], "spec": spec});
            let sent = self
                .call(
                    "set_roles",
                    Method::PATCH,
                    &path,
                    Some(body.to_string().into_bytes()),
                )
                .await;
            tries += 1;
            match sent {
                Err(e) if e.0 == 409 && tries < RMW_TRIES => {}
                r => return r.map(drop),
            }
        }
    }

    /// Makes the project `project` (`org/project`) where there is none: nothing is made in a project
    /// that does not exist.
    pub async fn make_project(&self, project: &str) -> Result<(), ApiError> {
        let (org, p) = split_project(project);
        let path = format!("/v1/orgs/{org}/projects?project_id={p}");
        let body = br#"{"spec": {}}"#.to_vec();
        let made = self.call("make_project", Method::POST, &path, Some(body));
        match made.await {
            // There already.
            Err(e) if e.0 == 409 => Ok(()),
            r => r.map(drop),
        }
    }

    /// Every instance of `project` (`org/project`): its node and generation, read page by page
    /// (not one view: the checks allow for that), from the platform's placement list: the
    /// node is the operator's to know.
    pub async fn instances(&self, project: &str) -> Result<ApiView, ApiError> {
        let started = Instant::now();
        let (org, p) = split_project(project);
        let list = format!("/v1/platform/placement/instances?org={org}&project={p}&");
        let view = self
            .all::<Item>(&list)
            .await?
            .into_iter()
            .map(|i| (i.uid, (i.node, i.generation)))
            .collect();
        self.stats.time("api.list_all", started.elapsed());
        Ok(view)
    }

    /// Every instance of `project` as the API gives it (JSON).
    pub async fn instance_objects(
        &self,
        project: &str,
    ) -> Result<Vec<serde_json::Value>, ApiError> {
        self.all(&format!("{}/instances?", project_path(project)))
            .await
    }

    /// Every object of `list` (a path, and its query as far as it goes), page by page, decoded as
    /// `T`.
    async fn all<T: serde::de::DeserializeOwned>(&self, list: &str) -> Result<Vec<T>, ApiError> {
        let mut out = Vec::new();
        let first = format!("{list}page_size=1000");
        let mut token: Option<String> = None;
        loop {
            let path = match &token {
                Some(t) => format!("{first}&page_token={t}"),
                None => first.clone(),
            };
            let page: Page<T> =
                serde_json::from_slice(&self.call("list_page", Method::GET, &path, None).await?)
                    .map_err(local)?;
            out.extend(page.items);
            match page.next_page_token {
                Some(t) => token = Some(t),
                None => return Ok(out),
            }
        }
    }
}

/// Refuses a customer's project without the key of a service account of theirs: an administrator's key
/// does nothing there.
pub fn needs_a_key(project: &str, project_key: Option<&Path>) -> Result<(), String> {
    if project_key.is_some() || is_on_operators_side(split_project(project).0) {
        return Ok(());
    }
    Err(format!(
        "{project} is a customer's project: give a service account's key with --project-key-file, or \
         a project of the organization system"
    ))
}

/// The organization and the name of a project given as `org/project`.
fn split_project(project: &str) -> (&str, &str) {
    project.split_once('/').unwrap_or((project, ""))
}

/// The API path of a project given as `org/project`.
pub fn project_path(project: &str) -> String {
    let (org, p) = split_project(project);
    format!("/v1/orgs/{org}/projects/{p}")
}

#[derive(Deserialize)]
struct Page<T> {
    items: Vec<T>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    uid: Uuid,
    generation: u64,
    node: Option<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;
    use crate::fake::{ApiFake, Pki, api, api_of, closed};

    /// The CA and admin key files of `pki`, and a client of the customers' API at `addrs`, with its
    /// stats: nothing of these tests is the operators'.
    fn client(pki: &Pki, addrs: &[std::net::SocketAddr]) -> (Api, Arc<Stats>) {
        client_of(pki, addrs, addrs)
    }

    fn client_of(
        pki: &Pki,
        customers: &[std::net::SocketAddr],
        operators: &[std::net::SocketAddr],
    ) -> (Api, Arc<Stats>) {
        let dir = std::env::temp_dir().join(format!("loadtest-api-{}", Uuid::now_v7()));
        std::fs::create_dir_all(&dir).unwrap();
        let (ca, key) = pki.admin_files(&dir);
        let stats = Arc::new(Stats::default());
        let [customers, operators] = [customers, operators]
            .map(|addrs| addrs.iter().map(|a| a.to_string()).collect::<Vec<_>>());
        let api = Api::new(
            (&customers, &operators),
            &ca,
            &key,
            Some(&key),
            stats.clone(),
        )
        .unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        (api, stats)
    }

    /// #571: a call goes to the side that has its path, whose servers alone prove that side's name:
    /// an address of the other side given in its place serves nothing.
    #[tokio::test]
    async fn a_call_goes_to_the_side_of_its_path() {
        let pki = Pki::new();
        let (customers, asked) = api(&pki, ApiFake::Serve).await;
        let platform = torngat_pki::ServerRole::Platform;
        let (operators, asked_operators) = api_of(&pki, platform, ApiFake::Serve).await;
        let (right, _) = client_of(&pki, &[customers], &[operators]);
        let get = async |api: &Api, path| api.call("get", Method::GET, path, None).await;
        get(&right, "/v1/platform/nodes").await.unwrap();
        get(&right, "/v1/orgs/a/projects").await.unwrap();
        let hits = || {
            (
                asked.load(Ordering::SeqCst),
                asked_operators.load(Ordering::SeqCst),
            )
        };
        assert_eq!(hits(), (1, 1));
        get(&right, "/v1/orgs/system/projects").await.unwrap();
        assert_eq!(hits(), (1, 2), "the platform's own organization");
        let (crossed, _) = client_of(&pki, &[operators], &[customers]);
        for path in ["/v1/platform/nodes", "/v1/orgs/a/projects"] {
            assert_eq!(get(&crossed, path).await.unwrap_err().0, 0, "{path}");
        }
        assert_eq!(hits(), (1, 2), "a request reached the other side");
    }

    /// An administrator's key does nothing in a customer's project.
    #[test]
    fn a_customer_s_project_needs_a_key_of_theirs() {
        needs_a_key("system/load", None).unwrap();
        needs_a_key("acme/load", Some(Path::new("app.pem"))).unwrap();
        let refused = needs_a_key("acme/load", None).unwrap_err();
        assert!(refused.contains("--project-key-file"), "{refused}");
    }

    /// #156, Q455 a (option b): a call tries the next address where it cannot connect or is
    /// redirected, never the redirect's target; served elsewhere, it is counted and timed as
    /// moved, and the calls after it go straight to the address that served it, timed as the
    /// leader's own.
    #[tokio::test]
    async fn a_call_moves_to_the_next_address_and_is_timed_apart() {
        let pki = Pki::new();
        let (closed, _kept) = closed();
        let (follower, redirected) = api(&pki, ApiFake::Redirect).await;
        let (leader, served) = api(&pki, ApiFake::Serve).await;
        let (api, stats) = client(&pki, &[closed, follower, leader]);
        let (lost, lost_stats) = client(&pki, &[closed, follower]);
        assert_eq!(
            api.call("get", Method::GET, "/x", None).await.unwrap(),
            b"{}"
        );
        assert_eq!(
            api.call("get", Method::GET, "/x", None).await.unwrap(),
            b"{}"
        );
        assert_eq!(redirected.load(Ordering::SeqCst), 1);
        assert_eq!(served.load(Ordering::SeqCst), 2);
        let phase = stats.rotate("next");
        assert_eq!(phase.counts.get("api.get.moved"), Some(&1));
        assert_eq!(phase.hists["api.get.moved"].count, 1);
        assert_eq!(
            phase.hists["api.get"].count, 1,
            "only the leader's own answer"
        );
        // No address leads: the call fails with the redirect, never followed, and is not timed.
        let e = lost.call("get", Method::GET, "/x", None).await.unwrap_err();
        assert_eq!(e.0, 307);
        assert_eq!(redirected.load(Ordering::SeqCst), 2);
        let phase = lost_stats.rotate("next");
        assert_eq!(phase.counts.get("api.get.err.307"), Some(&1));
        assert!(phase.hists.is_empty(), "{:?}", phase.hists.keys());
    }

    /// A request whose connection is lost once sent is never sent again elsewhere (it may have
    /// been done): an error, and the next call starts at the next address.
    #[tokio::test]
    async fn a_request_lost_once_sent_is_not_sent_again() {
        let pki = Pki::new();
        let (lost, dropped) = api(&pki, ApiFake::Drop).await;
        let (leader, served) = api(&pki, ApiFake::Serve).await;
        let (api, stats) = client(&pki, &[lost, leader]);
        let e = api.call("get", Method::GET, "/x", None).await.unwrap_err();
        assert_eq!(e.0, 0);
        assert_eq!(dropped.load(Ordering::SeqCst), 1);
        assert_eq!(served.load(Ordering::SeqCst), 0, "not sent again");
        api.call("get", Method::GET, "/x", None).await.unwrap();
        assert_eq!(served.load(Ordering::SeqCst), 1);
        let phase = stats.rotate("next");
        assert_eq!(phase.counts.get("api.get.err.0"), Some(&1));
        assert_eq!(
            phase.counts.get("api.get.moved"),
            None,
            "{:?}",
            phase.counts
        );
        assert_eq!(phase.hists["api.get"].count, 1);
    }

    /// An address that takes the connection and never answers it is left within the connect
    /// timeout for the next.
    #[tokio::test]
    async fn an_address_that_never_answers_is_left_in_time() {
        let pki = Pki::new();
        let (silent, _) = api(&pki, ApiFake::Hang).await;
        let (leader, served) = api(&pki, ApiFake::Serve).await;
        let (api, stats) = client(&pki, &[silent, leader]);
        let started = Instant::now();
        api.call("get", Method::GET, "/x", None).await.unwrap();
        let took = started.elapsed();
        assert!(
            took >= CONNECT_TIMEOUT && took < 2 * CONNECT_TIMEOUT,
            "{took:?}"
        );
        assert_eq!(served.load(Ordering::SeqCst), 1);
        assert_eq!(stats.rotate("next").counts.get("api.get.moved"), Some(&1));
    }

    /// An idle connection that is no longer ready (the server closed it) is dropped and a new
    /// one made to the same address: the call stays there. A regression guard for that stay, not
    /// a test that failed first: the code before the change (`ed34524`, which skipped a closed
    /// idle connection before `ready()`) passes it too.
    #[tokio::test]
    async fn a_closed_idle_connection_is_made_again_at_the_same_address() {
        let pki = Pki::new();
        let (leader, served) = api(&pki, ApiFake::ServeAndClose).await;
        let (other, others) = api(&pki, ApiFake::Serve).await;
        let (api, stats) = client(&pki, &[leader, other]);
        api.call("get", Method::GET, "/x", None).await.unwrap();
        // The server closed it; waited for until the client has seen it (no idle connection
        // there that is still open; the server's own count would not say when the client sees
        // it). The client may have seen it before keeping the connection: none is kept then.
        let deadline = Instant::now() + Duration::from_secs(10);
        while !api.idle_closed(0) {
            assert!(
                Instant::now() < deadline,
                "the idle connection was not seen closed"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        api.call("get", Method::GET, "/x", None).await.unwrap();
        assert_eq!(served.load(Ordering::SeqCst), 2);
        assert_eq!(others.load(Ordering::SeqCst), 0);
        let phase = stats.rotate("next");
        assert_eq!(phase.hists["api.get"].count, 2, "{:?}", phase.counts);
        assert!(phase.counts.is_empty(), "{:?}", phase.counts);
    }

    /// A controller that takes the request and never answers (a leader that hangs): the call
    /// fails there within its bound per address, is not sent again, and the next call starts at
    /// the next address.
    #[tokio::test]
    async fn a_leader_that_never_answers_moves_the_next_call() {
        let pki = Pki::new();
        let (hung, taken) = api(&pki, ApiFake::Silent).await;
        let (leader, served) = api(&pki, ApiFake::Serve).await;
        let (api, stats) = client(&pki, &[hung, leader]);
        let within = Duration::from_secs(5);
        let first = tokio::time::timeout(within, api.call("get", Method::GET, "/x", None)).await;
        assert!(matches!(first, Ok(Err(ApiError(0, ..)))), "{first:?}");
        assert_eq!(taken.load(Ordering::SeqCst), 1);
        assert_eq!(served.load(Ordering::SeqCst), 0, "not sent again");
        let second = tokio::time::timeout(within, api.call("get", Method::GET, "/x", None)).await;
        assert!(matches!(second, Ok(Ok(_))), "{second:?}");
        assert_eq!(taken.load(Ordering::SeqCst), 1);
        assert_eq!(served.load(Ordering::SeqCst), 1);
        let phase = stats.rotate("next");
        assert_eq!(
            phase.counts.get("api.get.err.0"),
            Some(&1),
            "{:?}",
            phase.counts
        );
        assert_eq!(phase.hists["api.get"].count, 1);
    }

    /// A call answered `429` with `Retry-After` (nothing was done) is sent again to the same
    /// address, five times in all at most; each `429` and each time it was sent again is counted,
    /// and a call served so is timed apart, so that `api.<what>` keeps the timings of calls that
    /// were not held back. A `429` without `Retry-After` is the answer.
    #[tokio::test]
    async fn a_429_is_waited_out_and_counted() {
        let pki = Pki::new();
        let (busy, asked) = api(&pki, ApiFake::HeldBack(4)).await;
        let (other, others) = api(&pki, ApiFake::Serve).await;
        let (held, stats) = client(&pki, &[busy, other]);
        for _ in 0..2 {
            let r = held.call("create", Method::GET, "/x", None).await;
            assert_eq!(r.unwrap(), b"{}");
        }
        assert_eq!(asked.load(Ordering::SeqCst), 6);
        assert_eq!(others.load(Ordering::SeqCst), 0);
        let phase = stats.rotate("next");
        let count = |p: &crate::stats::Phase, what: &str| p.counts.get(what).copied();
        assert_eq!(count(&phase, "api.create.429"), Some(4));
        assert_eq!(count(&phase, "api.create.sent_again"), Some(4));
        assert_eq!(count(&phase, "api.create.err.429"), None);
        assert_eq!(phase.hists["api.create.held_back"].count, 1);
        assert_eq!(phase.hists["api.create"].count, 1);

        for (does, sent) in [(ApiFake::HeldBack(u64::MAX), 5), (ApiFake::Refused, 1)] {
            let (busy, asked) = api(&pki, does).await;
            let (held, stats) = client(&pki, &[busy]);
            let r = held.call("create", Method::GET, "/x", None).await;
            assert_eq!(r.unwrap_err().0, 429, "{does:?}");
            assert_eq!(asked.load(Ordering::SeqCst), sent, "{does:?}");
            let phase = stats.rotate("next");
            assert_eq!(count(&phase, "api.create.429"), Some(sent), "{does:?}");
            let again = (sent > 1).then_some(sent - 1);
            assert_eq!(count(&phase, "api.create.sent_again"), again, "{does:?}");
            assert_eq!(count(&phase, "api.create.err.429"), Some(1), "{does:?}");
            assert!(phase.hists.is_empty(), "{does:?}");
        }
    }

    /// A call held back is sent again only after the wait: its `429` is counted, then nothing more
    /// happens until the clock is put past the longest wait. The clock is moved while the call
    /// waits, never while something is on its way on a socket.
    #[tokio::test]
    async fn a_held_back_call_is_sent_again_only_after_the_wait() {
        let pki = Pki::new();
        let (busy, asked) = api(&pki, ApiFake::HeldBackLong).await;
        let (held, stats) = client(&pki, &[busy]);
        let call = tokio::spawn(async move { held.call("get", Method::GET, "/x", None).await });
        let counts = loop {
            let counts = stats.rotate("next").counts;
            if !counts.is_empty() {
                break counts;
            }
            tokio::task::yield_now().await;
        };
        assert_eq!(counts, [("api.get.429".to_owned(), 1)].into(), "no wait");
        assert_eq!(asked.load(Ordering::SeqCst), 1);
        tokio::time::pause();
        tokio::time::advance(2 * MAX_HELD_BACK).await;
        tokio::time::resume();
        assert_eq!(call.await.unwrap().unwrap(), b"{}");
        assert_eq!(asked.load(Ordering::SeqCst), 2);
        let counts = stats.rotate("next").counts;
        assert_eq!(counts, [("api.get.sent_again".to_owned(), 1)].into());
    }

    /// The wait is what the server says, plus up to as much again; a long one is cut.
    #[test]
    fn a_held_back_call_waits_as_told_and_up_to_as_much_again() {
        let s = Duration::from_secs;
        assert_eq!(held_back_wait(s(1), 0), s(1));
        assert_eq!(held_back_wait(s(1), u64::MAX), s(2));
        assert_eq!(held_back_wait(s(0), u64::MAX), s(0));
        assert_eq!(held_back_wait(s(3600), 0), MAX_HELD_BACK);
    }
}

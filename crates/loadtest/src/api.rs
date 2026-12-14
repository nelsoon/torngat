//! A small client of the real API: HTTP/1.1 over TLS, the server verified as `api.torngat`
//! against the cluster CA, the client authenticated with the administrator's key file
//! (`torngat admin-key new`; never printed). Connections are kept open and reused.

use std::path::Path;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use http::header::{CONTENT_TYPE, HOST};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1::SendRequest;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde::Deserialize;
use uuid::Uuid;

use crate::check::ApiView;
use crate::stats::Stats;

const TIMEOUT: Duration = Duration::from_secs(60);
/// Most reads and writes of an object that changed in between (as the CLI's `RMW_TRIES`).
const RMW_TRIES: u32 = 4;

#[derive(Clone)]
pub struct Api {
    addr: String,
    tls: tokio_rustls::TlsConnector,
    idle: Arc<Mutex<Vec<SendRequest<Full<Bytes>>>>>,
    stats: Arc<Stats>,
}

/// Its address only: never the key.
impl std::fmt::Debug for Api {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Api")
            .field("addr", &self.addr)
            .finish_non_exhaustive()
    }
}

/// An API answer that is not a success: its status (0 without one) and text.
#[derive(Debug)]
pub struct ApiError(pub u16, pub String);

impl std::fmt::Display for ApiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.0, self.1)
    }
}

impl std::error::Error for ApiError {}

fn local(e: impl std::fmt::Display) -> ApiError {
    ApiError(0, e.to_string())
}

impl Api {
    /// The API at `addr` (`host:port`), trusting only the CA certificate in `ca_file`, as the
    /// administrator whose key file (certificate, then key, PEM) is `key_file`.
    pub fn new(
        addr: &str,
        ca_file: &Path,
        key_file: &Path,
        stats: Arc<Stats>,
    ) -> Result<Self, String> {
        let read = |p: &Path| std::fs::read(p).map_err(|e| format!("{}: {e}", p.display()));
        let ca = torngat_pki::pem_certs(&read(ca_file)?)
            .map_err(|_| format!("{}: expected PEM certificates", ca_file.display()))?;
        let mut roots = rustls::RootCertStore::empty();
        for c in ca {
            roots
                .add(CertificateDer::from(c))
                .map_err(|e| format!("{}: {e}", ca_file.display()))?;
        }
        let file = zeroize::Zeroizing::new(read(key_file)?);
        let bad = || {
            format!(
                "{}: expected a certificate and a key (PEM)",
                key_file.display()
            )
        };
        let cert = CertificateDer::from_pem_slice(&file).map_err(|_| bad())?;
        let key = PrivateKeyDer::from_pem_slice(&file).map_err(|_| bad())?;
        let mut config = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
            .with_safe_default_protocol_versions()
            .map_err(|e| e.to_string())?
            .with_root_certificates(roots)
            .with_client_auth_cert(vec![cert], key)
            .map_err(|e| format!("{}: {e}", key_file.display()))?;
        config.alpn_protocols = vec![b"http/1.1".to_vec()];
        Ok(Self {
            addr: addr.to_owned(),
            tls: tokio_rustls::TlsConnector::from(Arc::new(config)),
            idle: Arc::default(),
            stats,
        })
    }

    async fn connect(&self) -> Result<SendRequest<Full<Bytes>>, ApiError> {
        let tcp = tokio::net::TcpStream::connect(&self.addr)
            .await
            .map_err(local)?;
        let name = ServerName::try_from(torngat_pki::API_NAME).map_err(local)?;
        let tls = self.tls.connect(name, tcp).await.map_err(local)?;
        let (sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(local)?;
        tokio::spawn(conn);
        Ok(sender)
    }

    /// Sends a request and times it as `api.<what>`; the body of a success.
    pub async fn call(
        &self,
        what: &str,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ApiError> {
        let started = Instant::now();
        let r = tokio::time::timeout(TIMEOUT, self.send(method, path, body))
            .await
            .unwrap_or_else(|_| Err(local("timed out")));
        match &r {
            Ok(_) => self.stats.time(&format!("api.{what}"), started.elapsed()),
            Err(e) => self.stats.count(&format!("api.{what}.err.{}", e.0)),
        }
        r
    }

    async fn send(
        &self,
        method: Method,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ApiError> {
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, "api.torngat");
        if body.is_some() {
            req = req.header(CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(local)?;
        let idle = self
            .idle
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .pop();
        let mut sender = match idle {
            Some(s) if !s.is_closed() => s,
            _ => self.connect().await?,
        };
        sender.ready().await.map_err(local)?;
        let resp = sender.send_request(req).await.map_err(local)?;
        let status = resp.status();
        let bytes = resp.into_body().collect().await.map_err(local)?.to_bytes();
        if !sender.is_closed() {
            self.idle
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push(sender);
        }
        if status.is_success() {
            Ok(bytes.to_vec())
        } else if status == http::StatusCode::TEMPORARY_REDIRECT {
            // Not followed: the timings are of the controller given.
            Err(ApiError(
                status.as_u16(),
                "this controller does not lead: give the leader's API (`torngat member list` \
                 shows it)"
                    .into(),
            ))
        } else {
            Err(ApiError(
                status.as_u16(),
                String::from_utf8_lossy(&bytes).chars().take(300).collect(),
            ))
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

    /// Every instance of `project` (`org/project`): its node and generation, read page by page
    /// (not one view: the checks allow for that).
    pub async fn instances(&self, project: &str) -> Result<ApiView, ApiError> {
        let started = Instant::now();
        let view = self
            .all::<Item>(project)
            .await?
            .into_iter()
            .map(|i| (i.metadata.uid, (i.status.node, i.metadata.generation)))
            .collect();
        self.stats.time("api.list_all", started.elapsed());
        Ok(view)
    }

    /// Every instance of `project` as the API gives it (JSON).
    pub async fn instance_objects(
        &self,
        project: &str,
    ) -> Result<Vec<serde_json::Value>, ApiError> {
        self.all(project).await
    }

    /// Every instance of `project`, page by page, decoded as `T`.
    async fn all<T: serde::de::DeserializeOwned>(&self, project: &str) -> Result<Vec<T>, ApiError> {
        let mut out = Vec::new();
        let first = format!("{}/instances?page_size=1000", project_path(project));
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

/// The API path of a project given as `org/project`.
pub fn project_path(project: &str) -> String {
    let (org, p) = project.split_once('/').unwrap_or((project, ""));
    format!("/v1/orgs/{org}/projects/{p}")
}

#[derive(Deserialize)]
struct Page<T> {
    items: Vec<T>,
    next_page_token: Option<String>,
}

#[derive(Deserialize)]
struct Item {
    metadata: Meta,
    #[serde(default)]
    status: Status,
}

#[derive(Deserialize)]
struct Meta {
    uid: Uuid,
    generation: u64,
}

#[derive(Deserialize, Default)]
struct Status {
    node: Option<String>,
}

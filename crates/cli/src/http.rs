//! A small HTTP/1.1 client for the API: TLS verified against the cluster CA, or plain HTTP to a
//! loopback address only. The token is sent only over one of those two.

use std::net::IpAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use http::header::{AUTHORIZATION, CONTENT_TYPE, HOST};
use http::{HeaderValue, Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use serde_json::Value;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;

/// Largest response that is read.
const MAX_BODY: usize = 64 << 20;
const TIMEOUT: Duration = Duration::from_secs(60);

/// A failed call: the API's error, or a failure before there was an answer (`status` 0).
#[derive(Debug)]
pub struct ApiError {
    /// The HTTP status, 0 if there was none.
    pub status: u16,
    pub text: String,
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

fn local(text: String) -> ApiError {
    ApiError { status: 0, text }
}

/// How the client reaches the API, from its URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Scheme {
    /// `http://` to a loopback address: the token goes in clear, so it must not leave the machine.
    Loopback,
    /// `https://` to any address, the server verified against the cluster CA.
    Tls,
}

#[derive(Debug)]
pub struct Client {
    host: String,
    port: u16,
    authority: String,
    auth: HeaderValue,
    /// With TLS: the configuration that trusts only the cluster CA.
    tls: Option<Arc<rustls::ClientConfig>>,
}

/// The scheme, host and port of an API URL: `https://` to any host, or `http://` to a loopback
/// address only.
pub fn parse_api_url(url: &str) -> Result<(Scheme, String, u16), String> {
    let uri: Uri = url
        .parse()
        .map_err(|_| "the API URL is not valid".to_string())?;
    let scheme = match uri.scheme_str() {
        Some("https") => Scheme::Tls,
        Some("http") => Scheme::Loopback,
        _ => {
            return Err(
                "the API URL must start with https:// (or http:// to a loopback address)".into(),
            );
        }
    };
    if uri.authority().is_some_and(|a| a.as_str().contains('@')) {
        return Err("the API URL must not hold a user name".into());
    }
    if !matches!(uri.path(), "" | "/") || uri.query().is_some() {
        return Err("the API URL must be only a host and a port".into());
    }
    let host = uri.host().ok_or("the API URL has no host")?;
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    let loopback = bare.eq_ignore_ascii_case("localhost")
        || bare.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback());
    if scheme == Scheme::Loopback && !loopback {
        return Err(format!(
            "refusing http://{bare}: plain HTTP is only for a loopback address (127.0.0.0/8, ::1, localhost), since the token is sent in clear; use https:// with --ca-file"
        ));
    }
    let port = uri.port_u16().unwrap_or(match scheme {
        Scheme::Tls => 443,
        Scheme::Loopback => 80,
    });
    Ok((scheme, bare.to_string(), port))
}

/// Trims a token read from a file and checks that it can be a header value.
pub fn parse_token(text: &str) -> Result<HeaderValue, String> {
    let token = text.trim();
    if token.is_empty() {
        return Err("the token file is empty".into());
    }
    let mut v = HeaderValue::from_str(&format!("Bearer {token}"))
        .map_err(|_| "the token file holds characters that a token cannot have".to_string())?;
    v.set_sensitive(true);
    Ok(v)
}

/// TLS that trusts only the CA certificate in `ca_file` (exactly one PEM certificate, nothing
/// else in it: the operator checks the fingerprint of one certificate, so a second one added to
/// the file would be trusted unchecked) and takes only a server certificate for the API's name
/// ([`torngat_pki::API_NAME`]) with server authentication: never a node's or the controller's.
pub fn tls_config(ca_file: &Path) -> Result<rustls::ClientConfig, String> {
    let pem = std::fs::read(ca_file)
        .map_err(|e| format!("cannot read the CA file {}: {e}", ca_file.display()))?;
    let bad = || {
        format!(
            "{}: expected the cluster CA certificate (PEM)",
            ca_file.display()
        )
    };
    let certs = torngat_pki::pem_certs(&pem).map_err(|_| bad())?;
    let [ca] = <[Vec<u8>; 1]>::try_from(certs).map_err(|certs| {
        format!(
            "{}: holds {} certificates; it must hold only the cluster CA's",
            ca_file.display(),
            certs.len()
        )
    })?;
    let mut roots = rustls::RootCertStore::empty();
    roots.add(CertificateDer::from(ca)).map_err(|_| bad())?;
    let mut config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .map_err(|e| format!("TLS: {e}"))?
    .with_root_certificates(roots)
    .with_no_client_auth();
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    Ok(config)
}

impl Client {
    /// For the API at `api`; `ca_file` is needed for `https://` (and not read for `http://`).
    pub fn new(api: &str, token_file: &Path, ca_file: Option<&Path>) -> Result<Self, String> {
        let (scheme, host, port) = parse_api_url(api)?;
        // Before the token is read: no token without a way to send it safely.
        let tls = match scheme {
            Scheme::Loopback => None,
            Scheme::Tls => {
                let ca = ca_file.ok_or(
                    "an https:// API URL needs --ca-file: the cluster CA (identity/ca.pem on the controller), copied there and its fingerprint checked",
                )?;
                Some(Arc::new(tls_config(ca)?))
            }
        };
        let text = std::fs::read_to_string(token_file).map_err(|e| {
            format!(
                "cannot read the token file {}: {e} (it is readable by root only by default)",
                token_file.display()
            )
        })?;
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            host,
            port,
            authority,
            auth: parse_token(&text)?,
            tls,
        })
    }

    /// Sends a request; the body of a 2xx answer, or the error.
    pub async fn request(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ApiError> {
        tokio::time::timeout(TIMEOUT, self.send(method, path, body))
            .await
            .map_err(|_| local("the request timed out".into()))?
    }

    async fn send(
        &self,
        method: &str,
        path: &str,
        body: Option<Vec<u8>>,
    ) -> Result<Vec<u8>, ApiError> {
        let method = Method::from_bytes(method.to_ascii_uppercase().as_bytes())
            .map_err(|_| local(format!("not an HTTP method: {method}")))?;
        let mut req = Request::builder()
            .method(method)
            .uri(path)
            .header(HOST, &self.authority)
            .header(AUTHORIZATION, self.auth.clone());
        if body.is_some() {
            req = req.header(CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| local(format!("bad request: {e}")))?;

        let tcp = TcpStream::connect((self.host.as_str(), self.port))
            .await
            .map_err(|e| local(format!("cannot connect to {}: {e}", self.authority)))?;
        match &self.tls {
            None => self.exchange(tcp, req).await,
            Some(config) => {
                let name = ServerName::try_from(torngat_pki::API_NAME)
                    .map_err(|e| local(format!("TLS: {e}")))?;
                let tls = tokio_rustls::TlsConnector::from(config.clone())
                    .connect(name, tcp)
                    .await
                    .map_err(|e| {
                        local(format!(
                            "TLS with {} failed (the token was not sent): {e}",
                            self.authority
                        ))
                    })?;
                self.exchange(tls, req).await
            }
        }
    }

    /// Sends `req` on `io`, a connection the token may go over.
    async fn exchange<IO>(&self, io: IO, req: Request<Full<Bytes>>) -> Result<Vec<u8>, ApiError>
    where
        IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    {
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(io))
            .await
            .map_err(|e| local(format!("cannot talk to {}: {e}", self.authority)))?;
        tokio::spawn(conn);
        let resp = sender
            .send_request(req)
            .await
            .map_err(|e| local(format!("request failed: {e}")))?;
        let status = resp.status();
        let bytes = Limited::new(resp.into_body(), MAX_BODY)
            .collect()
            .await
            .map_err(|e| local(format!("cannot read the answer: {e}")))?
            .to_bytes();
        if status.is_success() {
            Ok(bytes.to_vec())
        } else {
            Err(ApiError {
                status: status.as_u16(),
                text: error_text(status.as_u16(), &bytes),
            })
        }
    }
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
    match e["message"].as_str() {
        Some(m) => format!("{status}: {m}"),
        None => format!("{status}: unexpected answer"),
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use super::*;

    #[test]
    fn loopback_urls_are_accepted() {
        for (u, h, p) in [
            ("http://127.0.0.1:8080", "127.0.0.1", 8080),
            ("http://127.1.2.3", "127.1.2.3", 80),
            ("http://localhost:9000/", "localhost", 9000),
            ("http://[::1]:8080", "::1", 8080),
        ] {
            assert_eq!(
                parse_api_url(u),
                Ok((Scheme::Loopback, h.to_string(), p)),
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
            assert_eq!(parse_api_url(u), Ok((Scheme::Tls, h.to_string(), p)), "{u}");
        }
    }

    #[test]
    fn other_urls_are_refused() {
        for u in [
            "https://user@10.0.0.1",
            "https://10.0.0.1/v1",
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

    #[test]
    fn tokens_are_trimmed_and_hidden() {
        let v = parse_token("  abc123\n").unwrap();
        assert_eq!(v.as_bytes(), b"Bearer abc123");
        assert!(v.is_sensitive());
        assert!(parse_token("\n").is_err());
        assert!(parse_token("a\nb").is_err());
    }

    #[test]
    fn api_errors_are_formatted() {
        let body = br#"{"error":{"code":404,"message":"no such node","status":"NOT_FOUND"}}"#;
        assert_eq!(error_text(404, body), "NOT_FOUND: no such node");
        assert_eq!(error_text(502, b"<html>"), "502: unexpected answer");
    }
}

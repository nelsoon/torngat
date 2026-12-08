//! A small HTTP/1.1 client for the API, over TLS only, verified against the cluster CA as
//! `api.torngat` whatever the address, in which the client proves the administrator's key (its
//! certificate in the handshake). The API has no plain HTTP, and takes no token.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use http::header::{CONTENT_TYPE, HOST};
use http::{Method, Request, Uri};
use http_body_util::{BodyExt, Full, Limited};
use hyper::body::Bytes;
use hyper_util::rt::TokioIo;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName};
use serde_json::Value;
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

#[derive(Debug)]
pub struct Client {
    host: String,
    port: u16,
    authority: String,
    /// TLS that trusts only the cluster CA and presents the administrator's key, and the CA's file.
    tls: Arc<rustls::ClientConfig>,
    ca_file: PathBuf,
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
fn read_error(ca_file: &Path, e: &std::io::Error) -> String {
    let hint = if e.kind() == std::io::ErrorKind::PermissionDenied
        && ca_file == Path::new(DEFAULT_CA_FILE)
    {
        "this file is readable by root only on a node: run as root there, or give a copy with --ca-file"
    } else {
        "the cluster CA: give it with --ca-file or TORNGAT_CA_FILE"
    };
    format!(
        "cannot read the CA file {}: {e} ({hint})",
        ca_file.display()
    )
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
    pub fn read(path: &Path) -> Result<Self, String> {
        let text = zeroize::Zeroizing::new(std::fs::read(path).map_err(|e| {
            format!(
                "cannot read the key file {}: {e} (make one with `torngat admin-key new`; give it \
                 with --key-file or TORNGAT_KEY_FILE)",
                path.display()
            )
        })?);
        Self::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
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

/// TLS that trusts only the CA certificate in `ca_file` (exactly one PEM certificate, nothing
/// else in it: the operator checks the fingerprint of one certificate, so a second one added to
/// the file would be trusted unchecked) and takes only a server certificate for the API's name
/// ([`torngat_pki::API_NAME`]) with server authentication: never a node's or the controller's.
/// With `key`, it presents the administrator's certificate and proves its key.
pub fn tls_config(ca_file: &Path, key: Option<KeyFile>) -> Result<rustls::ClientConfig, String> {
    let pem = std::fs::read(ca_file).map_err(|e| read_error(ca_file, &e))?;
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
    let builder = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .map_err(|e| format!("TLS: {e}"))?
        .with_root_certificates(roots);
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
    /// For the API at `api`, verified against the CA in `ca_file`, as the administrator whose key
    /// is in `key_file`.
    pub fn new(api: &str, key_file: &Path, ca_file: &Path) -> Result<Self, String> {
        Self::with_key(api, KeyFile::read(key_file)?, ca_file)
    }

    /// [`Client::new`] with a key file already read.
    pub fn with_key(api: &str, key: KeyFile, ca_file: &Path) -> Result<Self, String> {
        let (host, port) = parse_api_url(api)?;
        let tls = Arc::new(tls_config(ca_file, Some(key))?);
        let authority = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(Self {
            host,
            port,
            authority,
            tls,
            ca_file: ca_file.to_path_buf(),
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
            .header(HOST, &self.authority);
        if body.is_some() {
            req = req.header(CONTENT_TYPE, "application/json");
        }
        let req = req
            .body(Full::new(Bytes::from(body.unwrap_or_default())))
            .map_err(|e| local(format!("bad request: {e}")))?;

        let tcp = dial(&self.host, self.port)
            .await
            .map_err(|e| local(format!("cannot connect to {}: {e}", self.authority)))?;
        let name =
            ServerName::try_from(torngat_pki::API_NAME).map_err(|e| local(format!("TLS: {e}")))?;
        let tls = tokio_rustls::TlsConnector::from(self.tls.clone())
            .connect(name, tcp)
            .await
            .map_err(|e| {
                local(format!(
                    "TLS with {} failed, verified as {} against the CA in {} (no request was sent): {e}",
                    self.authority,
                    torngat_pki::API_NAME,
                    self.ca_file.display()
                ))
            })?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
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

/// A TCP connection to `host:port` without Nagle's algorithm: a request's head and body, written
/// one after the other, are not held back waiting for an acknowledgement. If the option cannot be
/// set, the connection is used as it is: it is only slower.
async fn dial(host: &str, port: u16) -> std::io::Result<TcpStream> {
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
/// from that connection is used, and nothing is sent on it.
pub async fn fetch_ca(api: &str, want: &torngat_pki::CaHash) -> Result<Vec<u8>, String> {
    let (host, port) = parse_api_url(api)?;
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
    let tcp = dial(&host, port)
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
                "{api} presented no certificate whose fingerprint is {want}: nothing was written \
                 (check the address, and the CA line that torngatd init printed)"
            )
        })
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
        let e = read_error(Path::new(DEFAULT_CA_FILE), &denied);
        assert!(e.contains(DEFAULT_CA_FILE), "{e}");
        assert!(e.contains("readable by root only"), "{e}");
        assert!(e.contains("--ca-file"), "{e}");
        // Any other file, or any other failure, gets the general advice.
        let e = read_error(Path::new("/elsewhere/ca.pem"), &denied);
        assert!(
            !e.contains("root only") && e.contains("TORNGAT_CA_FILE"),
            "{e}"
        );
        let e = read_error(
            Path::new(DEFAULT_CA_FILE),
            &std::io::Error::from(std::io::ErrorKind::NotFound),
        );
        assert!(
            !e.contains("root only") && e.contains("TORNGAT_CA_FILE"),
            "{e}"
        );
    }

    /// A real file that cannot be read gives the error through `tls_config`.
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
        let e = tls_config(&f, None).unwrap_err();
        assert!(e.contains("ca.pem") && e.contains("TORNGAT_CA_FILE"), "{e}");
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

    #[test]
    fn api_errors_are_formatted() {
        let body = br#"{"error":{"code":404,"message":"no such node","status":"NOT_FOUND"}}"#;
        assert_eq!(error_text(404, body), "NOT_FOUND: no such node");
        assert_eq!(error_text(502, b"<html>"), "502: unexpected answer");
    }
}

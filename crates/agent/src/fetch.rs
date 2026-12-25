//! Downloads for image imports: HTTPS only, and only to addresses that the image may reach.
//!
//! The URL is a tenant's and the node sits inside the operator's network, so:
//! - every address that the host name resolves to is checked, at every redirect, and the
//!   connection goes to an address that was checked (a second lookup could answer otherwise);
//! - loopback, link-local (cloud metadata), multicast, reserved and documentation addresses are
//!   never reached; private and shared (CGNAT) ones only where the operator allows them (these
//!   rules and the checked connection are `torngat_fetch`'s);
//! - the length must be announced and is enforced, the checksum is computed while writing, and
//!   connecting, the answer, each read and the number of redirects are bounded.

use std::sync::Arc;
use std::time::Duration;

use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::{Response, StatusCode, Uri, header};
use sha2::Digest;
use tokio::io::{AsyncWrite, AsyncWriteExt};
use tokio::time::timeout;
use torngat_api::image::{Checksum, valid_url};
pub use torngat_fetch::Reach;
use torngat_fetch::{Dial, DialError, Names};

#[derive(Debug, Clone)]
pub struct Limits {
    /// Largest file.
    pub max_bytes: u64,
    pub max_redirects: usize,
    /// For each name lookup and each connection, TLS included.
    pub connect: Duration,
    /// From the request to the headers of the answer.
    pub response: Duration,
    /// Longest wait for more of the body.
    pub idle: Duration,
    /// Longest download, from the request to the last byte.
    pub total: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            max_bytes: 64 << 40,
            max_redirects: 5,
            connect: Duration::from_secs(10),
            response: Duration::from_secs(30),
            idle: Duration::from_secs(60),
            total: Duration::from_secs(6 * 3600),
        }
    }
}

/// Errors are shown to the image's owner: they name the host, never a resolved address.
#[derive(Debug, thiserror::Error)]
pub enum FetchError {
    #[error("not a valid https URL")]
    Url,
    /// The same answer whether the name has no address or one that may not be reached: tenants
    /// learn nothing of the operator's network.
    #[error("{0} cannot be reached from here")]
    NotAllowed(String),
    #[error("cannot connect to {0}")]
    Connect(String),
    #[error("TLS with {0} failed: {1}")]
    Tls(String, String),
    #[error("HTTP: {0}")]
    Http(String),
    #[error("the server answered {0}")]
    Status(u16),
    #[error("more than {0} redirects")]
    Redirects(usize),
    #[error("a redirect to something other than an https URL")]
    Redirect,
    #[error("the server does not say how long the file is")]
    NoLength,
    #[error("the file is larger than {0} bytes")]
    TooLarge(u64),
    #[error("the file is {got} bytes, not the {want} announced")]
    Length { got: u64, want: u64 },
    #[error("the server sent the file encoded ({0})")]
    Encoded(String),
    #[error("the checksum does not match")]
    Checksum,
    #[error("timed out")]
    Timeout,
    #[error("cannot write the file: {0}")]
    Write(std::io::Error),
    #[error("no trusted certificate authorities")]
    NoRoots,
    #[error("TLS setup: {0}")]
    Config(String),
}

impl From<DialError> for FetchError {
    fn from(e: DialError) -> Self {
        match e {
            DialError::Url => Self::Url,
            DialError::NotAllowed(host) => Self::NotAllowed(host),
            DialError::Connect(host) => Self::Connect(host),
            DialError::Tls(host, e) => Self::Tls(host, e),
            DialError::Http(e) => Self::Http(e),
            DialError::Timeout => Self::Timeout,
            DialError::NoRoots => Self::NoRoots,
            DialError::Config(e) => Self::Config(e),
        }
    }
}

#[derive(Clone)]
pub(crate) enum Hasher {
    Sha256(sha2::Sha256),
    Sha512(sha2::Sha512),
}

impl Hasher {
    pub(crate) fn new(c: &Checksum) -> Self {
        match c {
            Checksum::Sha256(_) => Hasher::Sha256(sha2::Sha256::new()),
            Checksum::Sha512(_) => Hasher::Sha512(sha2::Sha512::new()),
        }
    }

    pub(crate) fn update(&mut self, b: &[u8]) {
        match self {
            Hasher::Sha256(h) => h.update(b),
            Hasher::Sha512(h) => h.update(b),
        }
    }

    pub(crate) fn matches(self, c: &Checksum) -> bool {
        let (got, want) = match (self, c) {
            (Hasher::Sha256(h), Checksum::Sha256(w)) => (torngat_pki::hex(&h.finalize()), w),
            (Hasher::Sha512(h), Checksum::Sha512(w)) => (torngat_pki::hex(&h.finalize()), w),
            _ => return false,
        };
        got == *want
    }
}

/// The https URI of `url`, if it passes the same checks as the API's.
fn parse(url: &str) -> Result<Uri, FetchError> {
    if !valid_url(url) {
        return Err(FetchError::Url);
    }
    let uri: Uri = url.parse().map_err(|_| FetchError::Url)?;
    if uri.scheme_str() != Some("https") || uri.host().is_none() {
        return Err(FetchError::Url);
    }
    Ok(uri)
}

/// Where a redirect from `base` to `location` goes: absolute https URLs and absolute paths only.
fn follow(base: &Uri, location: &str) -> Result<Uri, FetchError> {
    let url = if location.starts_with("https://") {
        location.to_owned()
    } else if let Some(rest) = location.strip_prefix("//") {
        format!("https://{rest}")
    } else if location.starts_with('/') {
        let authority = base.authority().ok_or(FetchError::Redirect)?;
        format!("https://{authority}{location}")
    } else {
        return Err(FetchError::Redirect);
    };
    parse(&url).map_err(|_| FetchError::Redirect)
}

#[derive(Debug, Clone)]
pub struct Fetcher {
    tls: Arc<rustls::ClientConfig>,
    reach: Reach,
    limits: Limits,
}

impl Fetcher {
    /// Trusts the system's certificate authorities (with the operator's own, if added there).
    pub fn new(reach: Reach, limits: Limits) -> Result<Self, FetchError> {
        Self::with_roots(torngat_fetch::system_roots(), reach, limits)
    }

    pub fn with_roots(
        roots: rustls::RootCertStore,
        reach: Reach,
        limits: Limits,
    ) -> Result<Self, FetchError> {
        Ok(Self {
            tls: torngat_fetch::client_config(roots)?,
            reach,
            limits,
        })
    }

    /// The length of the file at `url`, as its server announces it.
    pub async fn length(&self, url: &str) -> Result<u64, FetchError> {
        let resp = self.get(url).await?;
        self.length_of(&resp)
    }

    /// Writes the file at `url` to `out`: exactly `length` bytes, which must match `checksum`.
    /// On error, `out` may hold part of it.
    pub async fn download(
        &self,
        url: &str,
        length: u64,
        checksum: &Checksum,
        out: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), FetchError> {
        timeout(
            self.limits.total,
            self.download_within(url, length, checksum, out),
        )
        .await
        .map_err(|_| FetchError::Timeout)?
    }

    async fn download_within(
        &self,
        url: &str,
        length: u64,
        checksum: &Checksum,
        out: &mut (impl AsyncWrite + Unpin),
    ) -> Result<(), FetchError> {
        let resp = self.get(url).await?;
        let announced = self.length_of(&resp)?;
        if announced != length {
            return Err(FetchError::Length {
                got: announced,
                want: length,
            });
        }
        let mut body = resp.into_body();
        let mut hash = Hasher::new(checksum);
        let mut got: u64 = 0;
        while let Some(frame) = timeout(self.limits.idle, body.frame())
            .await
            .map_err(|_| FetchError::Timeout)?
        {
            let frame = frame.map_err(|e| FetchError::Http(e.to_string()))?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            got = got.saturating_add(data.len() as u64);
            if got > length {
                return Err(FetchError::Length { got, want: length });
            }
            hash.update(&data);
            out.write_all(&data).await.map_err(FetchError::Write)?;
        }
        if got != length {
            return Err(FetchError::Length { got, want: length });
        }
        out.flush().await.map_err(FetchError::Write)?;
        if !hash.matches(checksum) {
            return Err(FetchError::Checksum);
        }
        Ok(())
    }

    fn length_of(&self, resp: &Response<Incoming>) -> Result<u64, FetchError> {
        for e in resp.headers().get_all(header::CONTENT_ENCODING) {
            let e = e.to_str().unwrap_or("?");
            if !e.eq_ignore_ascii_case("identity") {
                return Err(FetchError::Encoded(e.chars().take(32).collect()));
            }
        }
        let n: u64 = resp
            .headers()
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
            .ok_or(FetchError::NoLength)?;
        if n > self.limits.max_bytes {
            return Err(FetchError::TooLarge(self.limits.max_bytes));
        }
        Ok(n)
    }

    /// The answer to a GET of `url`, after redirects: always 200.
    async fn get(&self, url: &str) -> Result<Response<Incoming>, FetchError> {
        let mut uri = parse(url)?;
        let dial = Dial {
            tls: &self.tls,
            reach: self.reach,
            connect: self.limits.connect,
            answer: self.limits.response,
            names: &Names::System,
        };
        for hop in 0..=self.limits.max_redirects {
            let resp = timeout(self.limits.response, dial.get(&uri, ()))
                .await
                .map_err(|_| FetchError::Timeout)??;
            let status = resp.status();
            let redirect = matches!(
                status,
                StatusCode::MOVED_PERMANENTLY
                    | StatusCode::FOUND
                    | StatusCode::SEE_OTHER
                    | StatusCode::TEMPORARY_REDIRECT
                    | StatusCode::PERMANENT_REDIRECT
            );
            if redirect {
                if hop == self.limits.max_redirects {
                    break;
                }
                let location = resp
                    .headers()
                    .get(header::LOCATION)
                    .and_then(|l| l.to_str().ok())
                    .ok_or(FetchError::Redirect)?;
                uri = follow(&uri, location)?;
                continue;
            }
            if status != StatusCode::OK {
                return Err(FetchError::Status(status.as_u16()));
            }
            return Ok(resp);
        }
        Err(FetchError::Redirects(self.limits.max_redirects))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]
    use super::*;
    use tokio::io::{AsyncBufReadExt, BufReader};

    #[test]
    fn redirects() {
        let base: Uri = "https://a.example:8443/x/y?z".parse().unwrap();
        let to = |l: &str| follow(&base, l).map(|u| u.to_string());
        assert_eq!(to("https://b.example/f").unwrap(), "https://b.example/f");
        assert_eq!(to("//b.example/f").unwrap(), "https://b.example/f");
        assert_eq!(to("/f?g").unwrap(), "https://a.example:8443/f?g");
        for bad in [
            "http://b.example/f",
            "f",
            "../f",
            "file:///etc",
            "https://u:p@b/f",
            "",
        ] {
            assert!(to(bad).is_err(), "{bad}");
        }
    }

    /// A TLS server for `localhost` on loopback, answering each connection with `answer(path)`.
    async fn server(
        answer: impl Fn(&str) -> Vec<u8> + Send + Sync + 'static,
    ) -> (u16, rustls::RootCertStore) {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        let mut roots = rustls::RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
        let provider = torngat_pki::tls::provider();
        let cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![ck.cert.der().clone()], key)
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let answer = Arc::new(answer);
        tokio::spawn(async move {
            loop {
                let Ok((tcp, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, answer) = (acceptor.clone(), answer.clone());
                tokio::spawn(async move {
                    let Ok(tls) = acceptor.accept(tcp).await else {
                        return;
                    };
                    let mut r = BufReader::new(tls);
                    let mut line = String::new();
                    if r.read_line(&mut line).await.is_err() {
                        return;
                    }
                    let path = line.split(' ').nth(1).unwrap_or("/").to_owned();
                    loop {
                        let mut h = String::new();
                        if r.read_line(&mut h).await.unwrap_or(0) <= 2 {
                            break;
                        }
                    }
                    let _ = r.get_mut().write_all(&answer(&path)).await;
                    let _ = r.get_mut().shutdown().await;
                });
            }
        });
        (port, roots)
    }

    fn ok(body: &[u8], length: usize) -> Vec<u8> {
        let mut v =
            format!("HTTP/1.1 200 OK\r\nContent-Length: {length}\r\nConnection: close\r\n\r\n")
                .into_bytes();
        v.extend_from_slice(body);
        v
    }

    fn redirect(to: &str) -> Vec<u8> {
        format!(
            "HTTP/1.1 302 Found\r\nLocation: {to}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
        )
        .into_bytes()
    }

    fn sha256(b: &[u8]) -> Checksum {
        Checksum::Sha256(torngat_pki::hex_sha256(b))
    }

    /// The fetcher's TLS offers the hybrid key exchange X25519 + ML-KEM-768 first
    /// (`torngat_pki::tls`): a server that has it settles on it.
    #[tokio::test]
    async fn the_fetcher_negotiates_the_hybrid_key_exchange() {
        let (port, roots) = server(|_| ok(b"", 0)).await;
        let f = Fetcher::with_roots(roots, Reach::Loopback, Limits::default()).unwrap();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", port))
            .await
            .unwrap();
        let name = rustls::pki_types::ServerName::try_from("localhost").unwrap();
        let tls = tokio_rustls::TlsConnector::from(f.tls.clone())
            .connect(name, tcp)
            .await
            .unwrap();
        let group = tls.get_ref().1.negotiated_key_exchange_group().unwrap();
        assert_eq!(group.name(), rustls::NamedGroup::X25519MLKEM768);
    }

    #[tokio::test]
    async fn downloads() {
        let file = b"QFI\xfb hello image".repeat(1000);
        let body = file.clone();
        let (port, roots) = server(move |path| match path {
            "/file" | "/?x=1" => ok(&body, body.len()),
            "/short" => ok(&body[..10], body.len()),
            "/long" => ok(&body, 10),
            "/again" => redirect("/file"),
            "/loop" => redirect("/loop"),
            "/http" => redirect("http://localhost/file"),
            "/unspecified" => redirect("https://0.0.0.0/"),
            "/gzip" => b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 3\r\n\r\nabc"
                .to_vec(),
            "/chunked" => {
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n"
                    .to_vec()
            }
            _ => b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_vec(),
        })
        .await;
        let limits = Limits {
            max_bytes: 1 << 20,
            idle: Duration::from_secs(5),
            ..Default::default()
        };
        let f = Fetcher::with_roots(roots.clone(), Reach::Loopback, limits.clone()).unwrap();
        let url = |p: &str| format!("https://localhost:{port}{p}");
        let n = file.len() as u64;

        assert_eq!(f.length(&url("/file")).await.unwrap(), n);
        assert_eq!(f.length(&url("/again")).await.unwrap(), n);
        let no_path = format!("https://localhost:{port}?x=1");
        assert_eq!(f.length(&no_path).await.unwrap(), n);
        let mut out = Vec::new();
        f.download(&url("/again"), n, &sha256(&file), &mut out)
            .await
            .unwrap();
        assert_eq!(out, file);

        let mut out = Vec::new();
        let wrong = sha256(b"other");
        assert!(matches!(
            f.download(&url("/file"), n, &wrong, &mut out).await,
            Err(FetchError::Checksum)
        ));
        assert!(matches!(
            f.download(&url("/file"), n + 1, &sha256(&file), &mut Vec::new())
                .await,
            Err(FetchError::Length { .. })
        ));
        assert!(matches!(
            f.download(&url("/short"), n, &sha256(&file), &mut Vec::new())
                .await,
            Err(FetchError::Length { .. } | FetchError::Http(_))
        ));
        assert!(matches!(
            f.download(&url("/long"), 10, &sha256(&file), &mut Vec::new())
                .await,
            Err(FetchError::Checksum)
        ));
        assert!(matches!(
            f.length(&url("/loop")).await,
            Err(FetchError::Redirects(5))
        ));
        assert!(matches!(
            f.length(&url("/http")).await,
            Err(FetchError::Redirect)
        ));
        // Where a redirect leads is checked as the first address is.
        assert!(matches!(
            f.length(&url("/unspecified")).await,
            Err(FetchError::NotAllowed(_))
        ));
        assert!(matches!(
            f.length(&url("/gzip")).await,
            Err(FetchError::Encoded(_))
        ));
        assert!(matches!(
            f.length(&url("/chunked")).await,
            Err(FetchError::NoLength)
        ));
        assert!(matches!(
            f.length(&url("/nope")).await,
            Err(FetchError::Status(404))
        ));
        assert!(matches!(
            f.length("http://localhost/x").await,
            Err(FetchError::Url)
        ));

        // Too large for the limit.
        let small = Fetcher::with_roots(
            roots.clone(),
            Reach::Loopback,
            Limits {
                max_bytes: 100,
                ..limits.clone()
            },
        )
        .unwrap();
        assert!(matches!(
            small.length(&url("/file")).await,
            Err(FetchError::TooLarge(100))
        ));

        // Loopback is never reached for real, by name or by address.
        for reach in [Reach::Public, Reach::Private] {
            let f = Fetcher::with_roots(roots.clone(), reach, limits.clone()).unwrap();
            assert!(matches!(
                f.length(&url("/file")).await,
                Err(FetchError::NotAllowed(_))
            ));
            let by_ip = format!("https://127.0.0.1:{port}/file");
            assert!(matches!(
                f.length(&by_ip).await,
                Err(FetchError::NotAllowed(_))
            ));
            for other in [
                "[::1]",
                "127.1",
                "2130706433",
                "0x7f.0.0.1",
                "[::ffff:127.0.0.1]",
            ] {
                let u = format!("https://{other}:{port}/file");
                assert!(
                    matches!(f.length(&u).await, Err(FetchError::NotAllowed(_))),
                    "{other}"
                );
            }
        }

        // A certificate that is not trusted.
        let mut other = rustls::RootCertStore::empty();
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".into()]).unwrap();
        other.add(ck.cert.der().clone()).unwrap();
        let f = Fetcher::with_roots(other, Reach::Loopback, limits).unwrap();
        assert!(matches!(
            f.length(&url("/file")).await,
            Err(FetchError::Tls(..))
        ));
    }
}

//! Requests to an address that somebody else chose, from inside the operator's network: a tenant's
//! image, an organization's sign-in provider.
//!
//! - Every address that the host name resolves to is checked, and the connection goes to an address
//!   that was checked: there is no second lookup, which could answer otherwise.
//! - Loopback, link-local (cloud metadata), multicast, reserved and documentation addresses are
//!   never reached; private and shared (CGNAT) ones only with [`Reach::Private`].
//! - One request over TLS, sent once, to which nothing of ours is added, no cookie, credential or
//!   client certificate: a GET ([`Dial::get`]), or a form ([`Dial::post`]). The form is the caller's
//!   and can hold a secret, which then goes to whoever answers at that address. A redirect is an
//!   answer like another: whoever follows one calls again, and the new address is checked.
//!
//! The caller bounds what it reads of the answer, and how long all of it may take.

#![forbid(unsafe_code)]

mod form;

#[cfg(all(feature = "test-util", not(debug_assertions)))]
compile_error!("torngat-fetch/test-util lets loopback be reached: never in a release build");

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, ToSocketAddrs as _};
use std::sync::Arc;
use std::time::Duration;

use http_body_util::Full;
use hyper::body::{Bytes, Incoming};
use hyper::{Method, Request, Response, Uri, header};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use tokio::time::timeout;
use zeroize::Zeroizing;

pub use form::{encode_to, form};

/// Which addresses a request may reach.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reach {
    /// Public addresses only.
    Public,
    /// Also private and shared (CGNAT) ones: for platform images, where the operator allows a
    /// mirror on their own network.
    Private,
    /// Anything but the unspecified address: tests only.
    #[cfg(any(test, feature = "test-util"))]
    Loopback,
}

/// Whether a request may reach `ip`.
pub fn allowed(ip: IpAddr, reach: Reach) -> bool {
    match ip {
        IpAddr::V4(v4) => allowed_v4(v4, reach),
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => allowed_v4(v4, reach),
            None => allowed_v6(v6, reach),
        },
    }
}

fn in_v4(ip: Ipv4Addr, net: [u8; 4], len: u32) -> bool {
    let mask = u32::MAX.checked_shl(32 - len).unwrap_or(0);
    u32::from(ip) & mask == u32::from(Ipv4Addr::from(net)) & mask
}

fn allowed_v4(ip: Ipv4Addr, reach: Reach) -> bool {
    #[cfg(any(test, feature = "test-util"))]
    if reach == Reach::Loopback {
        return !ip.is_unspecified();
    }
    const NEVER: &[([u8; 4], u32)] = &[
        ([0, 0, 0, 0], 8),       // "this network"
        ([127, 0, 0, 0], 8),     // loopback
        ([169, 254, 0, 0], 16),  // link-local, cloud metadata
        ([192, 0, 0, 0], 24),    // IETF protocol assignments
        ([192, 0, 2, 0], 24),    // documentation
        ([192, 88, 99, 0], 24),  // 6to4 relays
        ([198, 18, 0, 0], 15),   // benchmarking
        ([198, 51, 100, 0], 24), // documentation
        ([203, 0, 113, 0], 24),  // documentation
        ([224, 0, 0, 0], 4),     // multicast
        ([240, 0, 0, 0], 4),     // reserved, broadcast
    ];
    const PRIVATE: &[([u8; 4], u32)] = &[
        ([10, 0, 0, 0], 8),
        ([100, 64, 0, 0], 10), // shared (CGNAT)
        ([172, 16, 0, 0], 12),
        ([192, 168, 0, 0], 16),
    ];
    if NEVER.iter().any(|(n, l)| in_v4(ip, *n, *l)) {
        return false;
    }
    reach == Reach::Private || !PRIVATE.iter().any(|(n, l)| in_v4(ip, *n, *l))
}

fn in_v6(ip: Ipv6Addr, net: [u16; 8], len: u32) -> bool {
    let mask = u128::MAX.checked_shl(128 - len).unwrap_or(0);
    u128::from(ip) & mask == u128::from(Ipv6Addr::from(net)) & mask
}

fn allowed_v6(ip: Ipv6Addr, reach: Reach) -> bool {
    #[cfg(any(test, feature = "test-util"))]
    if reach == Reach::Loopback {
        return !ip.is_unspecified();
    }
    // Only global unicast (2000::/3) can be public.
    if !in_v6(ip, [0x2000, 0, 0, 0, 0, 0, 0, 0], 3) {
        return reach == Reach::Private && in_v6(ip, [0xfc00, 0, 0, 0, 0, 0, 0, 0], 7);
    }
    const NEVER: &[([u16; 8], u32)] = &[
        ([0x2001, 0, 0, 0, 0, 0, 0, 0], 23), // IETF protocol assignments, Teredo
        ([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32), // documentation
        ([0x2002, 0, 0, 0, 0, 0, 0, 0], 16), // 6to4: an IPv4 address inside
        ([0x3fff, 0, 0, 0, 0, 0, 0, 0], 20), // documentation
    ];
    !NEVER.iter().any(|(n, l)| in_v6(ip, *n, *l))
}

/// The addresses of a host, with a port.
#[cfg(any(test, feature = "test-util"))]
type Lookup = dyn Fn(&str, u16) -> io::Result<Vec<SocketAddr>> + Send + Sync;

/// Where a name's addresses come from.
#[derive(Clone, Default)]
pub enum Names {
    /// The system's resolver.
    #[default]
    System,
    /// Made-up answers for a host and a port: tests only. An answer's port is the one connected to.
    #[cfg(any(test, feature = "test-util"))]
    Fake(Arc<Lookup>),
}

impl std::fmt::Debug for Names {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Names")
    }
}

impl Names {
    fn look_up(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        match self {
            Self::System => Ok((host, port).to_socket_addrs()?.collect()),
            #[cfg(any(test, feature = "test-util"))]
            Self::Fake(answer) => answer(host, port),
        }
    }
}

/// Why there is no answer. The texts name the host, never a resolved address.
#[derive(Debug, thiserror::Error)]
pub enum DialError {
    #[error("not a valid https URL")]
    Url,
    /// The same whether the name has no address or one that may not be reached.
    #[error("{0} cannot be reached from here")]
    NotAllowed(String),
    #[error("cannot connect to {0}")]
    Connect(String),
    #[error("TLS with {0} failed: {1}")]
    Tls(String, String),
    #[error("HTTP: {0}")]
    Http(String),
    #[error("timed out")]
    Timeout,
    #[error("no trusted certificate authorities")]
    NoRoots,
    #[error("TLS setup: {0}")]
    Config(String),
}

impl DialError {
    /// What failed, in a word for a log: nothing of a host, an address or an answer. The texts of
    /// [`DialError::Tls`] and [`DialError::Http`] can hold what the other side sent.
    pub const fn kind(&self) -> &'static str {
        match self {
            Self::Url => "not a valid https URL",
            Self::NotAllowed(_) => "no address, or one that may not be reached",
            Self::Connect(_) => "no connection",
            Self::Tls(..) => "TLS failed",
            Self::Http(_) => "not an HTTP answer",
            Self::Timeout => "timed out",
            Self::NoRoots => "no trusted certificate authorities",
            Self::Config(_) => "TLS cannot be set up",
        }
    }
}

/// The system's certificate authorities (with the operator's own, if added there).
pub fn system_roots() -> rustls::RootCertStore {
    let mut roots = rustls::RootCertStore::empty();
    roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
    roots
}

/// TLS that trusts `roots` alone and shows no certificate of ours.
pub fn client_config(roots: rustls::RootCertStore) -> Result<Arc<rustls::ClientConfig>, DialError> {
    if roots.is_empty() {
        return Err(DialError::NoRoots);
    }
    let provider = torngat_pki::tls::provider();
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .map_err(|e| DialError::Config(e.to_string()))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(tls))
}

/// How a request goes out.
#[derive(Debug, Clone, Copy)]
pub struct Dial<'a> {
    pub tls: &'a Arc<rustls::ClientConfig>,
    pub reach: Reach,
    /// For each name lookup and each connection, TLS included.
    pub connect: Duration,
    /// From the request to the head of the answer.
    pub answer: Duration,
    pub names: &'a Names,
}

impl Dial<'_> {
    /// The addresses of `uri`'s host, if the request may reach all of them.
    async fn addresses(
        &self,
        uri: &Uri,
        held: impl Send + 'static,
    ) -> Result<(String, Vec<SocketAddr>), DialError> {
        let host = Uri::host(uri).ok_or(DialError::Url)?;
        let port = uri.port_u16().unwrap_or(443);
        // An IPv6 literal comes in brackets.
        let bare = host
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_owned();
        let addrs: Vec<SocketAddr> = match bare.parse::<IpAddr>() {
            Ok(ip) => vec![SocketAddr::new(ip, port)],
            Err(_) => {
                let (names, name) = (self.names.clone(), bare.clone());
                // A blocking thread, which the timeout does not stop.
                let lookup = tokio::task::spawn_blocking(move || {
                    let _held = held;
                    names.look_up(&name, port)
                });
                timeout(self.connect, lookup)
                    .await
                    .map_err(|_| DialError::Timeout)?
                    .ok()
                    .and_then(Result::ok)
                    .unwrap_or_default()
            }
        };
        if addrs.is_empty() {
            return Err(DialError::NotAllowed(bare));
        }
        // All of them: which one a later connection gets is not ours to choose.
        if !addrs.iter().all(|a| allowed(a.ip(), self.reach)) {
            return Err(DialError::NotAllowed(bare));
        }
        Ok((bare, addrs))
    }

    /// The answer to a GET of `uri`, whatever its status. A name lookup's thread cannot be stopped:
    /// it keeps `held` until it ends, which may be long after this has given up.
    pub async fn get(
        &self,
        uri: &Uri,
        held: impl Send + 'static,
    ) -> Result<Response<Incoming>, DialError> {
        self.send(uri, None, held).await
    }

    /// The answer to a POST of `form` ([`form`]) to `uri`, by the rules of [`Dial::get`]. The form
    /// is erased once it is sent; what HTTP and TLS copy of it is not.
    pub async fn post(
        &self,
        uri: &Uri,
        form: Zeroizing<String>,
        held: impl Send + 'static,
    ) -> Result<Response<Incoming>, DialError> {
        self.send(uri, Some(form), held).await
    }

    async fn send(
        &self,
        uri: &Uri,
        form: Option<Zeroizing<String>>,
        held: impl Send + 'static,
    ) -> Result<Response<Incoming>, DialError> {
        let (host, addrs) = self.addresses(uri, held).await?;
        let mut tcp = None;
        for a in &addrs {
            if let Ok(Ok(s)) = timeout(self.connect, tokio::net::TcpStream::connect(a)).await {
                tcp = Some(s);
                break;
            }
        }
        let tcp = tcp.ok_or_else(|| DialError::Connect(host.clone()))?;
        let name = ServerName::try_from(host.clone()).map_err(|_| DialError::Url)?;
        let tls = timeout(
            self.connect,
            tokio_rustls::TlsConnector::from(self.tls.clone()).connect(name, tcp),
        )
        .await
        .map_err(|_| DialError::Timeout)?
        .map_err(|e| DialError::Tls(host.clone(), e.to_string()))?;
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tls))
            .await
            .map_err(|e| DialError::Http(e.to_string()))?;
        // Ends when the answer and the sender are dropped.
        tokio::spawn(async move {
            let _ = conn.await;
        });
        let authority = uri.authority().map(|a| a.as_str()).unwrap_or(&host);
        // "https://h?q" has a query and no path.
        let path = match uri.path_and_query().map(|p| p.as_str()) {
            None | Some("") => "/".to_owned(),
            Some(q) if q.starts_with('?') => format!("/{q}"),
            Some(p) => p.to_owned(),
        };
        let mut req = Request::get(path)
            .header(header::HOST, authority)
            .header(header::USER_AGENT, "torngat")
            .header(header::ACCEPT_ENCODING, "identity");
        if form.is_some() {
            req = req
                .method(Method::POST)
                .header(header::ACCEPT, "application/json")
                .header(header::CONTENT_TYPE, "application/x-www-form-urlencoded");
        }
        let req = req
            .body(Full::new(form.map_or_else(Bytes::new, Bytes::from_owner)))
            .map_err(|e| DialError::Http(e.to_string()))?;
        timeout(self.answer, sender.send_request(req))
            .await
            .map_err(|_| DialError::Timeout)?
            .map_err(|e| DialError::Http(e.to_string()))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    #[test]
    fn addresses() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for public in [
            "1.1.1.1",
            "8.8.8.8",
            "2606:4700::1111",
            "::ffff:1.1.1.1",
            "100.128.0.1",
        ] {
            assert!(allowed(ip(public), Reach::Public), "{public}");
            assert!(allowed(ip(public), Reach::Private), "{public}");
        }
        for private in [
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "100.64.0.1",
            "fd00::1",
            "::ffff:10.0.0.1",
        ] {
            assert!(!allowed(ip(private), Reach::Public), "{private}");
            assert!(allowed(ip(private), Reach::Private), "{private}");
        }
        for never in [
            "0.0.0.0",
            "127.0.0.1",
            "169.254.169.254",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.2.1",
            "198.18.0.1",
            "::",
            "::1",
            "fe80::1",
            "ff02::1",
            "fec0::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "64:ff9b::a00:1",
            "2001::1",
            "2001:db8::1",
            "2002:a00:1::",
            "::127.0.0.1",
            "100::1",
        ] {
            assert!(!allowed(ip(never), Reach::Public), "{never}");
            assert!(!allowed(ip(never), Reach::Private), "{never}");
        }
        // Just outside 172.16.0.0/12.
        assert!(allowed(ip("172.32.0.1"), Reach::Public));
    }

    /// A name's every address is checked, and its first answer is the one used.
    #[tokio::test]
    async fn a_request_goes_only_to_an_address_that_was_checked() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let here = listener.local_addr().unwrap();
        let arrived = Arc::new(AtomicUsize::new(0));
        let count = arrived.clone();
        tokio::spawn(async move {
            while listener.accept().await.is_ok() {
                count.fetch_add(1, Ordering::SeqCst);
            }
        });
        let mut roots = rustls::RootCertStore::empty();
        let anyone = rcgen::generate_simple_self_signed(vec!["idp.test".into()]).unwrap();
        roots.add(anyone.cert.der().clone()).unwrap();
        let tls = client_config(roots).unwrap();
        // The first lookup answers `first`, and any later one an address where nobody listens.
        let ask = async |reach, first: Vec<SocketAddr>| {
            let lookups = Arc::new(AtomicUsize::new(0));
            let seen = lookups.clone();
            let names = Names::Fake(Arc::new(move |host, port| {
                assert_eq!((host, port), ("idp.test", 443));
                Ok(match seen.fetch_add(1, Ordering::SeqCst) {
                    0 => first.clone(),
                    _ => vec![SocketAddr::from(([127, 0, 0, 1], 1))],
                })
            }));
            let dial = Dial {
                tls: &tls,
                reach,
                connect: Duration::from_secs(5),
                answer: Duration::from_secs(5),
                names: &names,
            };
            let given = dial.get(&Uri::from_static("https://idp.test/"), ()).await;
            assert_eq!(lookups.load(Ordering::SeqCst), 1);
            given.unwrap_err()
        };
        let public = SocketAddr::from(([1, 1, 1, 1], 443));
        for reach in [Reach::Public, Reach::Private] {
            for first in [vec![here], vec![here, public], vec![]] {
                let given = ask(reach, first).await;
                assert!(matches!(given, DialError::NotAllowed(host) if host == "idp.test"));
            }
        }
        assert_eq!(arrived.load(Ordering::SeqCst), 0);
        // It reaches the listener, which closes the connection.
        assert!(matches!(
            ask(Reach::Loopback, vec![here]).await,
            DialError::Tls(..)
        ));
        assert_eq!(arrived.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn no_root_is_no_tls() {
        let given = client_config(rustls::RootCertStore::empty());
        assert!(matches!(given, Err(DialError::NoRoots)));
    }
}

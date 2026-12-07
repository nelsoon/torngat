//! What the tests of the real program share: the API, which is served over TLS only.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

/// Sends `request` (a whole HTTP/1.1 request, `Connection: close`) to the API at `addr` over TLS,
/// verifying the server as the CLI does: as `api.torngat`, against the one CA certificate in
/// `ca_pem`. The answer, read until the server closes the connection.
pub fn exchange(addr: &str, ca_pem: &[u8], request: &[u8]) -> Vec<u8> {
    let tcp = TcpStream::connect(addr).unwrap_or_else(|e| panic!("{addr}: {e}"));
    over(tcp, ca_pem, request).unwrap_or_else(|e| panic!("{addr}: {e}"))
}

/// [`exchange`] on a connection already made: an error instead of a panic when the connection or
/// the TLS handshake fails (a server that is not ours, or not up yet).
pub fn over(tcp: TcpStream, ca_pem: &[u8], request: &[u8]) -> std::io::Result<Vec<u8>> {
    let mut roots = rustls::RootCertStore::empty();
    for der in torngat_pki::pem_certs(ca_pem).unwrap() {
        roots.add(der.into()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(torngat_pki::tls::provider())
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = torngat_pki::API_NAME.try_into().unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let addr = tcp.peer_addr()?;
    let mut tls = rustls::StreamOwned::new(conn, tcp);
    tls.write_all(request)?;
    let mut got = Vec::new();
    match tls.read_to_end(&mut got) {
        Ok(_) => {}
        // A close without TLS's close_notify is an end only if the answer is whole: it could be
        // an attacker's truncation, or a server that died.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {
            assert!(
                is_complete(&got),
                "{addr}: the connection closed without close_notify in an incomplete answer: {:?}",
                String::from_utf8_lossy(&got)
            );
        }
        Err(e) => return Err(e),
    }
    Ok(got)
}

/// Whether `got` is a whole HTTP/1.1 answer: a status line and headers, and a body of the length
/// announced (`Content-Length`) or ended as chunked bodies end. With neither, only a clean close
/// says it is whole, so it is not.
fn is_complete(got: &[u8]) -> bool {
    let Some(end) = got.windows(4).position(|w| w == b"\r\n\r\n") else {
        return false;
    };
    let head = String::from_utf8_lossy(&got[..end]).to_ascii_lowercase();
    if !head.starts_with("http/1.1 ") {
        return false;
    }
    let body = &got[end + 4..];
    let header = |name: &str| {
        head.lines()
            .skip(1)
            .find_map(|l| l.strip_prefix(name)?.strip_prefix(':').map(str::trim))
    };
    if let Some(n) = header("content-length") {
        return n.parse::<usize>().is_ok_and(|n| body.len() == n);
    }
    header("transfer-encoding").is_some_and(|t| t.contains("chunked"))
        && body.ends_with(b"0\r\n\r\n")
}

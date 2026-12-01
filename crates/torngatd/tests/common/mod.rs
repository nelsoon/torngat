//! What the tests of the real program share: the API, which is served over TLS only.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::sync::Arc;

/// Sends `request` (a whole HTTP/1.1 request, `Connection: close`) to the API at `addr` over TLS,
/// verifying the server as the CLI does: as `api.torngat`, against the one CA certificate in
/// `ca_pem`. The answer, read until the server closes the connection.
pub fn exchange(addr: &str, ca_pem: &[u8], request: &[u8]) -> Vec<u8> {
    let mut roots = rustls::RootCertStore::empty();
    for der in torngat_pki::pem_certs(ca_pem).unwrap() {
        roots.add(der.into()).unwrap();
    }
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    let name = torngat_pki::API_NAME.try_into().unwrap();
    let conn = rustls::ClientConnection::new(Arc::new(config), name).unwrap();
    let mut tls = rustls::StreamOwned::new(conn, TcpStream::connect(addr).unwrap());
    tls.write_all(request).unwrap();
    let mut got = Vec::new();
    match tls.read_to_end(&mut got) {
        Ok(_) => {}
        // A close without TLS's close_notify ends the answer too.
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof => {}
        Err(e) => panic!("{addr}: {e}"),
    }
    got
}

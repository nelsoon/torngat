//! The API's TLS listener, on by default, with the real program: a controller without an API
//! certificate (set up before the API had TLS) gets one at start and serves it; half a pair stops
//! it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

fn free() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(data: &Path, api_tls: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args([
            "run",
            "--api",
            &free(),
            "--control",
            &free(),
            "--join",
            &free(),
        ])
        .args(["--api-tls", api_tls, "--data"])
        .arg(data)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The status line of an unauthenticated request over TLS to `addr`, verifying the server as the
/// CLI does (`api.torngat`, the cluster CA from `ca_pem`).
fn status_over_tls(addr: &str, ca_pem: &[u8]) -> String {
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
    tls.write_all(b"GET /v1/version HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut got = Vec::new();
    let _ = tls.read_to_end(&mut got);
    String::from_utf8_lossy(&got)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned()
}

#[test]
fn a_controller_without_an_api_certificate_gets_one_and_serves_it() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let init = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args([
            "init",
            "--name",
            "n1",
            "--tpm",
            "optional",
            "--tpm-device",
            "none",
        ])
        .args(["--allow-unsealed-root", "--data"])
        .arg(&a)
        .output()
        .unwrap();
    assert!(
        init.status.success(),
        "{}",
        String::from_utf8_lossy(&init.stderr)
    );
    let pki = a.join("pki");
    // As on a controller set up before the API had TLS.
    std::fs::remove_file(pki.join("api.pem")).unwrap();
    std::fs::remove_file(pki.join("api.key")).unwrap();

    let api_tls = free();
    let r = Running(run(&a, &api_tls));
    let ca = std::fs::read(pki.join("ca.pem")).unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(&api_tls).is_err() {
        assert!(Instant::now() < end, "the API's TLS listener never came up");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert_eq!(status_over_tls(&api_tls, &ca), "HTTP/1.1 401 Unauthorized");
    assert!(pki.join("api.pem").exists() && pki.join("api.key").exists());
    drop(r);

    // Half a pair: refused, naming both files, and nothing served.
    std::fs::remove_file(pki.join("api.key")).unwrap();
    let mut c = run(&a, &free());
    let end = Instant::now() + Duration::from_secs(30);
    let status = loop {
        if let Some(s) = c.try_wait().unwrap() {
            break s;
        }
        assert!(Instant::now() < end, "still running with half a pair");
        std::thread::sleep(Duration::from_millis(50));
    };
    let mut err = String::new();
    c.stderr.take().unwrap().read_to_string(&mut err).unwrap();
    assert!(!status.success());
    assert!(
        err.contains("pki/api.pem is there without pki/api.key"),
        "{err}"
    );
    assert!(!pki.join("api.key").exists());
}

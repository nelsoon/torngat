//! The API's listeners, both TLS only, with the real program: a controller without an API
//! certificate (set up before the API had TLS) gets one at start and serves it on both; half a
//! pair stops it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;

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

fn run(data: &Path, api: &str, api_tls: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["run", "--api", api, "--control", &free(), "--join", &free()])
        .args(["--api-tls", api_tls, "--data"])
        .arg(data)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The status line of a request over TLS to `addr` that carries no token, verifying the server as
/// the CLI does (`api.torngat`, the cluster CA from `ca_pem`).
fn status_over_tls(addr: &str, ca_pem: &[u8]) -> String {
    status_with_header(addr, ca_pem, "")
}

/// [`status_over_tls`] with `header` (one header line, CRLF included) in the request.
fn status_with_header(addr: &str, ca_pem: &[u8], header: &str) -> String {
    let request =
        format!("GET /v1/version HTTP/1.1\r\nHost: api\r\n{header}Connection: close\r\n\r\n");
    let got = common::exchange(addr, ca_pem, request.as_bytes());
    String::from_utf8_lossy(&got)
        .lines()
        .next()
        .unwrap_or("")
        .to_owned()
}

/// A new controller's data directory in `dir`, made by `torngatd init`.
fn init(dir: &Path) -> std::path::PathBuf {
    let a = dir.join("a");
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
    a
}

/// Waits for the listeners at `addrs` to accept connections.
fn wait_up(addrs: &[&String]) {
    let end = Instant::now() + Duration::from_secs(30);
    for addr in addrs {
        while TcpStream::connect(addr).is_err() {
            assert!(
                Instant::now() < end,
                "the API's listener {addr} never came up"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    }
}

#[test]
fn a_controller_without_an_api_certificate_gets_one_and_serves_it() {
    let dir = tempfile::tempdir().unwrap();
    let a = init(dir.path());
    let pki = a.join("pki");
    // As on a controller set up before the API had TLS.
    std::fs::remove_file(pki.join("api.pem")).unwrap();
    std::fs::remove_file(pki.join("api.key")).unwrap();

    let (api, api_tls) = (free(), free());
    let r = Running(run(&a, &api, &api_tls));
    let ca = std::fs::read(pki.join("ca.pem")).unwrap();
    wait_up(&[&api, &api_tls]);
    assert_eq!(status_over_tls(&api_tls, &ca), "HTTP/1.1 401 Unauthorized");
    // The loopback listener is TLS too, with the same certificate, verified as the CLI does on
    // the controller by default: against the node's own copy of the CA.
    let node_ca = std::fs::read(a.join("identity/ca.pem")).unwrap();
    assert_eq!(status_over_tls(&api, &node_ca), "HTTP/1.1 401 Unauthorized");
    let mut plain = TcpStream::connect(&api).unwrap();
    plain
        .write_all(b"GET /v1/version HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut got = Vec::new();
    let _ = plain.read_to_end(&mut got);
    assert!(
        !got.starts_with(b"HTTP/"),
        "plain HTTP answered on loopback"
    );
    assert!(pki.join("api.pem").exists() && pki.join("api.key").exists());
    drop(r);

    // Half a pair: refused, naming both files, and nothing served.
    std::fs::remove_file(pki.join("api.key")).unwrap();
    let mut c = run(&a, &free(), &free());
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

/// The two listeners are the right way round: `--api-tls` is the network listener, which limits
/// refused requests per source (programs on the node are one source, 127.0.0.1, there), and
/// `--api` the loopback one, which has no limit. Swapping the two `Listener` values in
/// `torngatd run` fails this. The loopback listener is tried first: its refusals do not count
/// towards the network listener's, which has its own limit and its own table.
#[test]
fn the_listeners_are_wired_the_right_way_round() {
    let dir = tempfile::tempdir().unwrap();
    let a = init(dir.path());
    let (api, api_tls) = (free(), free());
    let _r = Running(run(&a, &api, &api_tls));
    wait_up(&[&api, &api_tls]);
    let ca = std::fs::read(a.join("pki/ca.pem")).unwrap();
    let bad = "Authorization: Bearer wrong\r\n";
    let tries = 15;
    // More than the limit's 10: every one is refused for its token, none for its number.
    for i in 0..tries {
        let status = status_with_header(&api, &ca, bad);
        assert_eq!(status, "HTTP/1.1 401 Unauthorized", "loopback, request {i}");
    }
    let statuses: Vec<String> = (0..tries)
        .map(|_| status_with_header(&api_tls, &ca, bad))
        .collect();
    assert_eq!(statuses[0], "HTTP/1.1 401 Unauthorized", "{statuses:?}");
    let first = statuses
        .iter()
        .position(|s| s == "HTTP/1.1 429 Too Many Requests")
        .unwrap_or_else(|| panic!("never limited on the network listener: {statuses:?}"));
    assert!(first <= 10, "{statuses:?}");
    assert!(
        statuses[first..]
            .iter()
            .all(|s| s == "HTTP/1.1 429 Too Many Requests"),
        "{statuses:?}"
    );
}

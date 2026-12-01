//! The way back for a node whose certificate has expired, with the real programs: an admin makes
//! a renewal token through the API, `torngatd renew` gets a certificate with it, and the node's
//! running `torngatd` connects again with it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

use time::OffsetDateTime;

mod common;

fn torngatd(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(args)
        .stdin(Stdio::null())
        .output()
        .unwrap()
}

fn ok(o: Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

fn free() -> String {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    l.local_addr().unwrap().to_string()
}

fn port(addr: &str) -> &str {
    addr.rsplit_once(':').unwrap().1
}

/// A running `torngatd`, stopped when dropped.
struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn run(data: &Path, ports: &[&str]) -> Running {
    Running(
        Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .arg("run")
            .args(ports)
            .arg("--data")
            .arg(data)
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    )
}

/// The API on the controller's loopback listener, verified against the controller's own copy of
/// the CA (`identity/ca.pem`), as the CLI does there by default.
struct Api {
    addr: String,
    ca_pem: Vec<u8>,
    token: String,
}

impl Api {
    fn send(&self, method: &str, path: &str, body: &str) -> (u16, serde_json::Value) {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            self.token,
            body.len()
        );
        let b = common::exchange(&self.addr, &self.ca_pem, request.as_bytes());
        let head = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let text = std::str::from_utf8(&b[..head]).unwrap();
        let v = serde_json::from_slice(&b[head + 4..]).unwrap_or(serde_json::Value::Null);
        (text[9..12].parse().unwrap(), v)
    }

    fn node(&self, name: &str) -> Option<serde_json::Value> {
        let (s, v) = self.send("GET", &format!("/v1/platform/nodes/{name}"), "");
        (s == 200).then_some(v)
    }

    /// Until `cond` holds for node `name`.
    fn wait_node(&self, name: &str, what: &str, cond: impl Fn(&serde_json::Value) -> bool) {
        let end = Instant::now() + Duration::from_secs(60);
        while !self.node(name).is_some_and(|v| cond(&v)) {
            assert!(
                Instant::now() < end,
                "{name}: {what}: {:?}",
                self.node(name)
            );
            std::thread::sleep(Duration::from_millis(200));
        }
    }
}

fn not_after(pem: &[u8]) -> OffsetDateTime {
    let der = torngat_pki::pem_certs(pem).unwrap().remove(0);
    torngat_pki::Validity::of(&der).unwrap().not_after
}

fn held(v: &serde_json::Value) -> Option<OffsetDateTime> {
    let s = v["status"]["held_certificate_expire_time"].as_str()?;
    OffsetDateTime::parse(s, &time::format_description::well_known::Rfc3339).ok()
}

#[test]
fn an_expired_node_comes_back_with_torngatd_renew() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let (api, control, join) = (free(), free(), free());
    let unsealed = "--allow-unsealed-root";
    ok(torngatd(&[
        "init",
        "--data",
        a.to_str().unwrap(),
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        unsealed,
    ]));
    // The API's network listener cannot be turned off: on a free port, not 8443.
    let api_tls = free();
    let _controller = run(
        &a,
        &[
            "--api",
            &api,
            "--control",
            &control,
            "--join",
            &join,
            "--api-tls",
            &api_tls,
        ],
    );
    let api = Api {
        addr: api,
        ca_pem: std::fs::read(a.join("identity/ca.pem")).unwrap(),
        token: std::fs::read_to_string(a.join("admin-token")).unwrap(),
    };
    let end = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(&api.addr).is_err() {
        assert!(Instant::now() < end, "the API never came up");
        std::thread::sleep(Duration::from_millis(50));
    }

    // n2 joins and registers.
    ok(torngatd(&[
        "join",
        "--data",
        b.to_str().unwrap(),
        "--controller",
        "127.0.0.1",
        "--join-port",
        port(&join),
        "--control-port",
        port(&control),
        "--token-file",
        a.join("join-token").to_str().unwrap(),
        "--name",
        "n2",
        "--tpm",
        "off",
        unsealed,
    ]));
    let node_pem = b.join("identity/node.pem");
    let joined = not_after(&std::fs::read(&node_pem).unwrap());
    let n2 = run(&b, &[]);
    api.wait_node("n2", "never registered", |v| held(v) == Some(joined));
    drop(n2);

    // Its certificate has expired (it was off for months): signed so by the cluster CA.
    let ca = torngat_pki::Ca::load(&a.join("pki")).unwrap();
    let key = std::fs::read_to_string(b.join("identity/node.key")).unwrap();
    let csr = torngat_pki::ca::node_csr(&torngat_pki::ca::parse_node_key(&key).unwrap()).unwrap();
    let now = OffsetDateTime::now_utc();
    let old = ca
        .sign_node_csr_with(
            &csr,
            &torngat_api::Name::new("n2").unwrap(),
            torngat_pki::Validity {
                not_before: now - time::Duration::days(400),
                not_after: now - time::Duration::days(35),
            },
        )
        .unwrap();
    std::fs::write(&node_pem, &old.chain_pem).unwrap();
    // It fails to connect until it is renewed, so its waits grow meanwhile: capped at 10 s here,
    // it is back well within the 60 s below whatever its draws (the agent's cap of 60 s could
    // make it miss them).
    let _n2 = run(&b, &["--reconnect-max-secs", "10"]);

    // The controller's node renews itself: `renew` is not for it.
    let token_file = dir.path().join("renewal-token");
    std::fs::write(&token_file, "torngatr1.n1.".to_owned() + &"00".repeat(32)).unwrap();
    let o = torngatd(&[
        "renew",
        "--data",
        a.to_str().unwrap(),
        "--token-file",
        token_file.to_str().unwrap(),
    ]);
    assert!(!o.status.success());
    assert!(String::from_utf8_lossy(&o.stderr).contains("runs the controller"));

    // An admin makes a token for n2.
    let (s, v) = api.send("POST", "/v1/platform/nodes/n2:renewalToken", "{}");
    assert_eq!(s, 200, "{v}");
    let text = v["token"].as_str().unwrap().to_owned();
    let secret = text.rsplit('.').next().unwrap().to_owned();
    // A token for another node is refused before it is sent anywhere.
    std::fs::write(&token_file, text.replacen(".n2.", ".n3.", 1)).unwrap();
    let o = torngatd(&[
        "renew",
        "--data",
        b.to_str().unwrap(),
        "--token-file",
        token_file.to_str().unwrap(),
        "--join-port",
        port(&join),
    ]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(err.contains("the token is for node n3"), "{err}");
    assert!(!err.contains(&secret), "{err}");
    // A token file others can read: warned about, not refused.
    assert!(err.contains("can be read by others"), "{err}");

    // `torngatd renew` with it, on n2, in a file only its owner reads.
    std::fs::write(&token_file, format!("{text}\n")).unwrap();
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(&token_file, std::fs::Permissions::from_mode(0o600)).unwrap();
    let o = torngatd(&[
        "renew",
        "--data",
        b.to_str().unwrap(),
        "--token-file",
        token_file.to_str().unwrap(),
        "--join-port",
        port(&join),
    ]);
    let (out, err) = (
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr),
    );
    assert!(o.status.success(), "{err}");
    let renewed_at = Instant::now();
    assert!(!err.contains("can be read by others"), "{err}");
    assert!(out.contains("renewed") && out.contains("delete"), "{out}");
    assert!(!out.contains(&secret) && !err.contains(&secret));
    let pem = std::fs::read(&node_pem).unwrap();
    let renewed = not_after(&pem);
    assert!(renewed > now, "valid again");
    let der = torngat_pki::pem_certs(&pem).unwrap().remove(0);
    assert_eq!(
        torngat_pki::spki_sha256(&der).unwrap(),
        torngat_pki::ca::csr_spki_sha256(&csr).unwrap(),
        "same key"
    );
    let mode = std::fs::metadata(&node_pem).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);

    // The running torngatd of n2 uses it: it connects and registers what it holds.
    api.wait_node("n2", "never came back", |v| held(v) == Some(renewed));

    // Again, once this address may try again (one attempt a minute): refused as used up, through
    // the real compare-and-swap, without the secret in what is shown.
    let free_again = renewed_at + Duration::from_secs(62);
    std::thread::sleep(free_again.saturating_duration_since(Instant::now()));
    let o = torngatd(&[
        "renew",
        "--data",
        b.to_str().unwrap(),
        "--token-file",
        token_file.to_str().unwrap(),
        "--join-port",
        port(&join),
    ]);
    assert!(!o.status.success());
    let err = String::from_utf8_lossy(&o.stderr);
    assert!(
        err.contains("renewal refused: invalid renewal token"),
        "{err}"
    );
    assert!(!err.contains(&secret), "{err}");
    assert_eq!(
        not_after(&std::fs::read(&node_pem).unwrap()),
        renewed,
        "kept"
    );
}

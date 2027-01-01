//! The API's listeners, both TLS only, with the real programs: a controller without an API
//! certificate (as `init` leaves it since #144 S2-6e) gets one at start and serves it;
//! half a pair stops the program whose it is (#571), and no other.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;

use torngat_pki::{API_NAME, PLATFORM_NAME};

/// The administrator key of these tests' clusters.
static KEY: std::sync::LazyLock<(String, String)> = std::sync::LazyLock::new(common::admin_key);

/// A port kept bound by this test binary until it exits (see `common::free`).
fn free() -> String {
    common::free().to_string()
}

struct Running(Child);

impl Drop for Running {
    fn drop(&mut self) {
        common::stop(&mut self.0);
    }
}

fn run(data: &Path, platform_api: &str, api_tls: &str) -> Child {
    Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args([
            "run",
            "--controller-child",
            "--control",
            &free(),
            "--join",
            &free(),
        ])
        .args(["--platform-api", platform_api, "--api-tls", api_tls])
        .arg("--data")
        .arg(data)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap()
}

/// The status line of a request over TLS to the customers' API at `addr`, verifying the server as the
/// CLI does (`api.torngat`, the cluster CA from `ca_pem`), made with the key file `key` (none: no client
/// certificate).
fn status_over_tls(addr: &str, ca_pem: &[u8], key: Option<&str>) -> String {
    status_of(addr, API_NAME, ca_pem, key)
}

/// The same of the server that is `name`.
fn status_of(addr: &str, name: &'static str, ca_pem: &[u8], key: Option<&str>) -> String {
    let request = "GET /v1/version HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n";
    let tcp = TcpStream::connect(addr).unwrap_or_else(|e| panic!("{addr}: {e}"));
    let got = common::over(tcp, name, ca_pem, key, request.as_bytes());
    let got = got.unwrap_or_else(|e| panic!("{addr}: {e}"));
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
            "--controller-child",
            "--admin-key",
            &KEY.1,
            "--name",
            "n1",
            "--tpm",
            "optional",
            "--tpm-device",
            "none",
        ])
        .args(common::PEER_ADDRESS)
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

/// `init` takes the administrator's key as a fingerprint: without one, or with one that is not a
/// fingerprint (the key file itself included), it is refused and makes nothing; with one, it
/// writes no secret for the administrator (no token file), prints the key and the CA's
/// fingerprint with the `torngat ca download` line, and that key is the administrator's (edge 1).
#[test]
fn init_takes_a_key_fingerprint_and_writes_no_secret() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let base = [
        "init",
        "--controller-child",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        common::PEER_ADDRESS[0],
        common::PEER_ADDRESS[1],
    ];
    let init = |extra: &[&str]| {
        Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(base)
            .args(extra)
            .arg("--data")
            .arg(&a)
            .output()
            .unwrap()
    };
    let upper = KEY.1.to_uppercase();
    for extra in [
        &[][..],
        &["--admin-key", ""],
        &["--admin-key", &KEY.1[1..]],
        &["--admin-key", &KEY.1["torngatk1-".len()..]],
        &["--admin-key", &upper],
        &["--admin-key", &KEY.0],
        // Armour alone, without base64 around it: refused before clap sees it (#257).
        &["--admin-key", "-----BEGIN PRIVATE KEY-----"],
    ] {
        let o = init(extra);
        assert!(!o.status.success(), "{extra:?}");
        let said = String::from_utf8_lossy(&o.stderr);
        // Armour is refused before parsing (#257), with its own message; anything else by the
        // fingerprint check. No case passes on the other's message.
        if extra.iter().any(|a| a.contains("-----")) {
            assert_eq!(said, common::ARMOUR_REFUSED, "{extra:?}");
        } else {
            assert!(
                said.contains("--admin-key") || said.contains("not a key fingerprint"),
                "{extra:?}: {said}"
            );
            assert!(!said.contains("PEM armour"), "{extra:?}: {said}");
        }
        assert!(
            !said.contains("PRIVATE"),
            "the key file is never echoed: {said}"
        );
        assert!(!a.exists(), "{extra:?}: nothing made");
    }
    let o = init(&["--admin-key", &KEY.1]);
    let said = String::from_utf8_lossy(&o.stdout);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        said.contains(&format!("Admin key:   {} (admin)", KEY.1)),
        "{said}"
    );
    let ca = std::fs::read(common::ctl(&a).join("pki/ca.pem")).unwrap();
    let ca_der = torngat_pki::pem_certs(&ca).unwrap().remove(0);
    let ca_line = said
        .lines()
        .find_map(|l| l.trim().strip_prefix("CA:"))
        .unwrap()
        .trim()
        .to_owned();
    assert_eq!(
        ca_line,
        torngat_pki::CaHash::of(&ca_der).to_string(),
        "{said}"
    );
    assert!(
        said.contains(&format!("--ca-fingerprint {ca_line}")),
        "{said}"
    );
    for gone in ["admin-token", "admin-token.new"] {
        assert!(!a.join(gone).exists(), "{gone}");
    }
    // The key's file is nowhere in the state directory.
    let key_pem = &KEY.0[KEY.0.find("-----BEGIN PRIVATE KEY-----").unwrap()..];
    let mut todo = vec![a.clone()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.push(p);
            } else {
                let b = std::fs::read(&p).unwrap();
                assert!(
                    !b.windows(key_pem.len()).any(|w| w == key_pem.as_bytes()),
                    "{}",
                    p.display()
                );
            }
        }
    }
    let (platform_api, api_tls) = (free(), free());
    let _d = Running(run(&a, &platform_api, &api_tls));
    wait_up(&[&platform_api]);
    let node_ca = std::fs::read(a.join("identity/ca.pem")).unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    while status_of(&platform_api, PLATFORM_NAME, &node_ca, Some(&KEY.0)) != "HTTP/1.1 200 OK" {
        assert!(
            Instant::now() < end,
            "the key given to init never opened the API"
        );
        std::thread::sleep(Duration::from_millis(100));
    }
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
    let pki = common::ctl(&a).join("pki");
    let tls = common::tenant(&a).join("tls");
    let servings = common::serving(&a).join("tls");
    let operators = common::platform(&a).join("tls");
    // `init` makes none: they are the programs' own (#144 S2-6e, #571).
    assert!(!tls.exists() && !servings.exists() && !pki.join("api.pem").exists());
    assert!(!operators.exists());
    // The certificate a leader issued this node before it ran the services goes at the first
    // "serving" the controller program hears: what shows below that it heard none.
    let issued = common::ctl(&a).join("member/controller.pem");
    std::fs::write(&issued, "issued by a leader").unwrap();

    let (platform_api, api_tls) = (free(), free());
    let r = Running(run(&a, &platform_api, &api_tls));
    let ca = std::fs::read(pki.join("ca.pem")).unwrap();
    wait_up(&[&platform_api, &api_tls]);
    assert_eq!(
        status_over_tls(&api_tls, &ca, None),
        "HTTP/1.1 401 Unauthorized"
    );
    // The key given to `init` is the administrator's: known on the customers' listener, where it does
    // nothing (Q839); another is not.
    assert_eq!(
        status_over_tls(&api_tls, &ca, Some(&KEY.0)),
        "HTTP/1.1 403 Forbidden"
    );
    let (other, _) = common::admin_key();
    assert_eq!(
        status_over_tls(&api_tls, &ca, Some(&other)),
        "HTTP/1.1 401 Unauthorized"
    );
    // The operators' loopback listener is TLS too, verified as the CLI does on the controller by default:
    // against the node's own copy of the CA.
    let node_ca = std::fs::read(a.join("identity/ca.pem")).unwrap();
    let on_loopback = |key| status_of(&platform_api, PLATFORM_NAME, &node_ca, key);
    assert_eq!(on_loopback(None), "HTTP/1.1 401 Unauthorized");
    assert_eq!(on_loopback(Some(&KEY.0)), "HTTP/1.1 200 OK");
    for listener in [&platform_api, &api_tls] {
        let mut plain = TcpStream::connect(listener).unwrap();
        plain
            .write_all(b"GET /v1/version HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut got = Vec::new();
        let _ = plain.read_to_end(&mut got);
        assert!(
            !got.starts_with(b"HTTP/"),
            "plain HTTP answered on {listener}"
        );
    }
    assert!(tls.join("api.pem").exists() && tls.join("api.key").exists());
    assert!(!servings.join("api.pem").exists() && !servings.join("api.key").exists());
    assert!(operators.join("platform-api.pem").exists());
    assert!(!servings.join("platform-api.key").exists());
    let end = Instant::now() + Duration::from_secs(20);
    while issued.exists() {
        assert!(Instant::now() < end, "never taken as serving");
        std::thread::sleep(Duration::from_millis(50));
    }
    drop(r);

    // Half a pair: refused, naming both files, and nothing served to customers. (#144 S2-6e, #571:
    // the customers' program refuses and ends with a failure, for its unit to start it again; the
    // agent and the other programs run on. The programs are run here as their units run them, beside
    // an agent that leaves them to the test.) The same of the operators' program's pair, and of the
    // serving program's for nodes: its controller program never takes it as serving then.
    std::fs::remove_file(tls.join("api.key")).unwrap();
    std::fs::remove_file(operators.join("platform-api.key")).unwrap();
    std::fs::remove_file(servings.join("controller.key")).unwrap();
    std::fs::write(&issued, "issued by a leader").unwrap();
    let log = dir.path().join("controller.log");
    let (api_tls, control, platform_api) = (free(), free(), free());
    let seam = common::ctl(&a).with_extension("seam");
    let mut agent = Running(
        Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args([
                "run",
                "--controller-external",
                "--control",
                &control,
                "--data",
            ])
            .arg(&a)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut controller = Running(
        Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(["controller", "--control", &control, "--data"])
            .arg(common::ctl(&a))
            .arg("--socket")
            .arg(a.with_extension("run").join("agent.sock"))
            // The test form's seam sockets (#144 S2-6d).
            .arg("--seam-dir")
            .arg(&seam)
            .stdout(Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let refused = |args: &[&str], data: &Path, closed: &[&String], says: &str| {
        let program = Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(args)
            .arg("--data")
            .arg(data)
            .arg("--seam-dir")
            .arg(&seam)
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let mut program = Running(program);
        let end = Instant::now() + Duration::from_secs(60);
        let status = loop {
            if let Some(s) = program.0.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < end, "still running with half a pair");
            for a in closed {
                assert!(TcpStream::connect(a).is_err(), "{a} with half a pair");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut err = String::new();
        let stderr = program.0.stderr.as_mut().unwrap();
        stderr.read_to_string(&mut err).unwrap();
        assert!(!status.success());
        assert!(err.contains(says), "{err}");
    };
    refused(
        &["tenant", "--api-tls", &api_tls],
        &common::tenant(&a),
        &[&api_tls],
        "tls/api.pem is there without tls/api.key",
    );
    refused(
        &["platform", "--platform-api", &platform_api],
        &common::platform(&a),
        &[&platform_api],
        "tls/platform-api.pem is there without tls/platform-api.key",
    );
    refused(
        &["serve", "--control", &control, "--join", &free()],
        &common::serving(&a),
        &[&control],
        "tls/controller.pem is there without tls/controller.key",
    );
    assert!(
        agent.0.try_wait().unwrap().is_none(),
        "the agent ended with the program"
    );
    assert!(
        controller.0.try_wait().unwrap().is_none(),
        "the controller program ended with one of the three"
    );
    assert!(!tls.join("api.key").exists() && !operators.join("platform-api.key").exists());
    assert!(!servings.join("controller.key").exists());
    // The state's call ended with its program: what it said has come by now.
    std::thread::sleep(Duration::from_millis(500));
    assert!(issued.exists(), "taken as serving with half a pair");
    let log = std::fs::read_to_string(&log).unwrap();
    assert!(
        !log.is_empty() && !log.contains("the serving program serves"),
        "{log}"
    );
}

/// #571: with the real programs, each side of the API answers on its own listeners, under its own name and
/// with a key of its own. The customers' paths are unknown on the operators' listeners, as a path that does
/// not exist is; on the customers' an administrator's key does nothing, whatever the path (Q839): there
/// the operators' paths, and one that does not exist, have one answer. A caller without a key is refused
/// before that.
#[test]
fn a_platform_path_on_the_customers_listener_is_an_unknown_path() {
    let dir = tempfile::tempdir().unwrap();
    let a = init(dir.path());
    let [api_tls, platform_api, platform_api_tls] = [(); 3].map(|()| free());
    let mut programs = Command::new(env!("CARGO_BIN_EXE_torngatd"));
    programs
        .args(["run", "--controller-child", "--control", &free()])
        .args(["--join", &free(), "--api-tls", &api_tls])
        .args(["--platform-api", &platform_api])
        .args(["--platform-api-tls", &platform_api_tls, "--data"])
        .arg(&a)
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let _r = Running(programs.spawn().unwrap());
    wait_up(&[&api_tls, &platform_api, &platform_api_tls]);
    let ca = std::fs::read(a.join("identity/ca.pem")).unwrap();
    let ask = |addr: &str, name, key, path: &str| {
        let tcp = TcpStream::connect(addr).unwrap();
        let request = format!("GET {path} HTTP/1.1\r\nHost: api\r\nConnection: close\r\n\r\n");
        let got = common::over(tcp, name, &ca, key, request.as_bytes());
        got.map(|b| {
            let text = String::from_utf8(b).unwrap();
            let body = text.split_once("\r\n\r\n").unwrap().1.to_owned();
            (text[9..12].to_owned(), body)
        })
    };
    let (customers, operators) = (API_NAME, PLATFORM_NAME);
    let (orgs, nodes) = ("/v1/orgs/acme/projects", "/v1/platform/nodes");
    let key = Some(KEY.0.as_str());
    for (addrs, name, not_its_name, other, [version, unknown]) in [
        (&[&api_tls][..], customers, operators, nodes, ["403", "403"]),
        (
            &[&platform_api, &platform_api_tls],
            operators,
            customers,
            orgs,
            ["200", "404"],
        ),
    ] {
        for addr in addrs {
            let nothing = ask(addr, name, key, "/v1/nothing").unwrap();
            assert_eq!(nothing.0, unknown);
            assert_eq!(ask(addr, name, key, "/v1/version").unwrap().0, version);
            assert_eq!(ask(addr, name, key, other).unwrap(), nothing, "{addr}");
            assert_eq!(ask(addr, name, None, other).unwrap().0, "401", "{addr}");
            assert!(ask(addr, not_its_name, key, "/v1/version").is_err());
        }
    }
    let served = ask(&platform_api_tls, operators, key, nodes).unwrap();
    assert_eq!(served.0, "200", "{}", served.1);
    // Each key in the directory of the program that serves with it.
    let read = |of: std::path::PathBuf, f| std::fs::read(of.join("tls").join(f)).unwrap();
    let customers = read(common::tenant(&a), "api.key");
    assert_ne!(customers, read(common::platform(&a), "platform-api.key"));
}

/// The listeners are the right way round: the customers' one, `--api-tls`, is a network listener, which
/// limits refused requests per source (programs on the node are one source, 127.0.0.1, there), and the
/// operators' `--platform-api` the loopback one, which has no limit. The loopback listener is tried first: its refusals do not count
/// towards the network listener's, which has its own limit and its own table.
#[test]
fn the_listeners_are_wired_the_right_way_round() {
    let dir = tempfile::tempdir().unwrap();
    let a = init(dir.path());
    let (platform_api, api_tls) = (free(), free());
    let _r = Running(run(&a, &platform_api, &api_tls));
    wait_up(&[&platform_api, &api_tls]);
    let ca = std::fs::read(common::ctl(&a).join("pki/ca.pem")).unwrap();
    // A key the cluster does not keep.
    let (bad, _) = common::admin_key();
    let bad = Some(bad.as_str());
    let tries = 15;
    // More than the limit's 10: every one is refused for its key, none for its number.
    for i in 0..tries {
        let status = status_of(&platform_api, PLATFORM_NAME, &ca, bad);
        assert_eq!(status, "HTTP/1.1 401 Unauthorized", "loopback, request {i}");
    }
    let statuses: Vec<String> = (0..tries)
        .map(|_| status_over_tls(&api_tls, &ca, bad))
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

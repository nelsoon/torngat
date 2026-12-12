//! The roles of the first node: `torngatd init` records them, the agent's registration keeps them.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

mod common;

/// The administrator key of these tests' clusters.
static KEY: std::sync::LazyLock<(String, String)> = std::sync::LazyLock::new(common::admin_key);

/// `torngatd init` on `data` with `extra` arguments: its output.
fn init(data: &Path, extra: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["init", "--controller-child", "--admin-key", &KEY.1])
        .args(["--name", "n1", "--tpm", "optional", "--tpm-device", "none"])
        .arg("--allow-unsealed-root")
        .args(extra)
        .arg("--data")
        .arg(data)
        .output()
        .unwrap()
}

struct Running {
    child: Child,
    api: String,
    ca_pem: Vec<u8>,
}

impl Drop for Running {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

fn run(data: &Path) -> Running {
    let free = || {
        TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap()
            .to_string()
    };
    let (api, control, join, api_tls) = (free(), free(), free(), free());
    let child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args([
            "run",
            "--controller-child",
            "--api",
            &api,
            "--control",
            &control,
            "--join",
            &join,
        ])
        .args(["--api-tls", &api_tls])
        .arg("--data")
        .arg(data)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let r = Running {
        child,
        api,
        ca_pem: std::fs::read(data.join("identity/ca.pem")).unwrap(),
    };
    let end = Instant::now() + Duration::from_secs(30);
    while TcpStream::connect(&r.api).is_err() {
        assert!(Instant::now() < end, "the API never came up");
        std::thread::sleep(Duration::from_millis(50));
    }
    r
}

impl Running {
    /// The first node, once its agent registered (so that the registration has been through).
    fn node(&self) -> serde_json::Value {
        let end = Instant::now() + Duration::from_secs(30);
        loop {
            let request =
                "GET /v1/platform/nodes/n1 HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
            let b = common::exchange(&self.api, &self.ca_pem, Some(&KEY.0), request.as_bytes());
            let head = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            if let Ok(v) = serde_json::from_slice::<serde_json::Value>(&b[head + 4..])
                && v["status"]["phase"] == "active"
            {
                return v;
            }
            assert!(Instant::now() < end, "n1 never registered");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

fn roles_of(node: &serde_json::Value) -> Vec<String> {
    let mut r: Vec<String> = node["spec"]["roles"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| r.as_str().unwrap().to_owned())
        .collect();
    r.sort();
    r
}

/// The roles the node keeps in `data` (`roles.json`).
fn kept_roles(data: &Path) -> String {
    std::fs::read_to_string(data.join("roles.json")).unwrap()
}

#[test]
fn init_gives_the_first_node_its_roles() {
    let dir = tempfile::tempdir().unwrap();

    // By default the controller's own machine is a controller and a compute node.
    let a = dir.path().join("a");
    let o = init(&a, &[]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    // Kept on the node too, as its agent keeps the roles it is told: it starts with them.
    assert_eq!(
        kept_roles(&a),
        r#"{"version":1,"roles":["controller","compute"]}"#
    );
    assert_eq!(roles_of(&run(&a).node()), ["compute", "controller"]);

    // As chosen.
    let b = dir.path().join("b");
    let o = init(&b, &["--roles", "controller"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert_eq!(kept_roles(&b), r#"{"version":1,"roles":["controller"]}"#);
    assert_eq!(roles_of(&run(&b).node()), ["controller"]);

    // An unknown role is refused before anything is made.
    let c = dir.path().join("c");
    let o = init(&c, &["--roles", "controller,worker"]);
    assert!(!o.status.success());
    assert!(!c.exists());
}

/// `torngatd init` without `--peer-address` is refused, nothing made (Q159): a first controller
/// without a peer address could get no other member.
#[test]
fn init_without_a_peer_address_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let o = init(&a, &[]);
    assert!(!o.status.success());
    assert!(
        String::from_utf8_lossy(&o.stderr).contains("--peer-address"),
        "{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(!a.exists(), "nothing is made");
}

/// `torngatd init` makes the first node the store's first member: Raft id 1, a controller voter,
/// at the peer address given (`--peer-address`, port 7445 by default), or with none. Its status
/// shows the address its agent's control connection came from (loopback, on the controller
/// itself), seen by the controller. An address other members cannot reach is refused before
/// anything is made.
#[test]
fn init_makes_the_first_member_record() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let o = init(&a, &["--peer-address", "192.0.2.10"]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let node = run(&a).node();
    let member = &node["status"]["member"];
    assert_eq!(member["id"], 1, "{node}");
    assert_eq!(member["kind"], "controller");
    assert_eq!(member["state"], "voter");
    assert_eq!(member["address"], "192.0.2.10:7445", "{member}");
    assert!(member["since"].is_string());
    assert_eq!(node["status"]["control_address"], "127.0.0.1");

    // Without one: member 1 has no address (and init says what that means).
    let b = dir.path().join("b");
    let o = init(&b, &[]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    assert!(
        String::from_utf8_lossy(&o.stdout).contains("no other controller or standby"),
        "{}",
        String::from_utf8_lossy(&o.stdout)
    );
    let member = run(&b).node()["status"]["member"].clone();
    assert_eq!(member["id"], 1);
    assert!(member.get("address").is_none(), "{member}");

    for bad in ["127.0.0.1", "0.0.0.0:7445", "192.0.2.10:0", "host"] {
        let c = dir.path().join("c");
        let o = init(&c, &["--peer-address", bad]);
        assert!(!o.status.success(), "{bad}");
        assert!(!c.exists(), "{bad}: nothing is made");
    }
}

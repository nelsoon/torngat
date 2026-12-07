//! Backup and restore of a controller, with the real program.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::time::{Duration, Instant};

mod common;

fn json(v: impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(v).unwrap()
}

fn torngatd(args: &[&str], data: &Path, input: &str) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(args)
        .arg("--data")
        .arg(data)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // It may refuse before it reads.
    let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
    c.wait_with_output().unwrap()
}

fn ok(o: Output) -> String {
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    String::from_utf8(o.stdout).unwrap()
}

fn refused(o: Output, why: &str) {
    let e = String::from_utf8(o.stderr).unwrap();
    assert!(!o.status.success() && e.contains(why), "{e}");
}

fn code(out: &str) -> String {
    out.lines()
        .map(str::trim)
        .find(|l| l.len() == 49 && l.split('-').all(|g| g.len() == 4))
        .expect("a recovery code")
        .to_owned()
}

struct Running {
    child: Child,
    /// The API's loopback listener, and the CA it is verified against (the node's copy).
    api: String,
    ca_pem: Vec<u8>,
    token: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// The controller on `data`, once its API answered an authenticated request.
fn run(data: &Path) -> Running {
    let free = || {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        l.local_addr().unwrap().to_string()
    };
    let ca_pem = std::fs::read(data.join("identity/ca.pem")).unwrap();
    let token = std::fs::read_to_string(data.join("admin-token")).unwrap();
    // Up = `GET /v1/version` answered 200 with our token, over TLS verified against our CA: not
    // a server of a parallel test that took our port (its handshake fails). The daemon serves
    // HTTP only once all four of its listeners are bound, and a port it cannot bind ends it: a
    // port found free can be taken by a parallel test before the daemon binds it, and the
    // daemon is then started again on fresh ports. Any other early exit repeats on every
    // attempt, so it still fails the test, with what each attempt wrote. 30 s for all attempts.
    let end = Instant::now() + Duration::from_secs(30);
    let mut exits = String::new();
    for _ in 0..5 {
        // The API's network listener cannot be turned off: on a free port, not 8443.
        let (api, control, join, api_tls) = (free(), free(), free(), free());
        let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(["run", "--api", &api, "--control", &control, "--join", &join])
            .args(["--api-tls", &api_tls])
            .arg("--data")
            .arg(data)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        // Read all along, so that the daemon never blocks on a full pipe.
        let mut stderr = child.stderr.take().unwrap();
        let log = std::thread::spawn(move || {
            let mut b = Vec::new();
            let _ = stderr.read_to_end(&mut b);
            b
        });
        let mut r = Running {
            child,
            api,
            ca_pem: ca_pem.clone(),
            token: token.clone(),
        };
        let status = loop {
            if let Some(status) = r.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < end, "the API never came up{exits}");
            if r.version_ok() {
                // Ours answered: still running after it, or started again.
                match r.child.try_wait().unwrap() {
                    None => return r,
                    Some(status) => break status,
                }
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        // The pipe closes when the daemon has gone; a second at most for the reader to see it.
        let wait = Instant::now() + Duration::from_secs(1);
        while !log.is_finished() && Instant::now() < wait {
            std::thread::sleep(Duration::from_millis(10));
        }
        let said = if log.is_finished() {
            String::from_utf8_lossy(&log.join().unwrap()).into_owned()
        } else {
            "(its standard error not closed yet)".to_owned()
        };
        exits += &format!("\n--- {status}, on API {}:\n{said}", r.api);
    }
    panic!("the daemon exited before its API came up, 5 times{exits}");
}

impl Running {
    /// Whether `GET /v1/version` with our token is answered 200 by a server our CA vouches for.
    fn version_ok(&self) -> bool {
        let Ok(tcp) = TcpStream::connect(&self.api) else {
            return false;
        };
        // A server that accepts and never answers (not ours) holds no attempt for long.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(1)));
        let request = format!(
            "GET /v1/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Authorization: Bearer {}\r\n\r\n",
            self.token
        );
        common::over(tcp, &self.ca_pem, request.as_bytes())
            .is_ok_and(|b| b.starts_with(b"HTTP/1.1 200 "))
    }

    fn send(&self, token: &str, method: &str, path: &str, body: &str) -> (u16, Vec<u8>) {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\nAuthorization: Bearer {token}\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let b = common::exchange(&self.api, &self.ca_pem, request.as_bytes());
        let head = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let text = std::str::from_utf8(&b[..head]).unwrap();
        (text[9..12].parse().unwrap(), b[head + 4..].to_vec())
    }

    fn get(&self, path: &str) -> String {
        let (status, b) = self.send(&self.token, "GET", path, "");
        assert_eq!(status, 200, "{path}");
        String::from_utf8(b).unwrap()
    }

    /// When the node last registered.
    fn registered(&self) -> serde_json::Value {
        let v: serde_json::Value = serde_json::from_str(&self.get("/v1/platform/nodes")).unwrap();
        v["items"][0]["metadata"]["update_time"].clone()
    }

    /// The node's membership of the store, as its status shows it.
    fn member(&self) -> serde_json::Value {
        let v: serde_json::Value =
            serde_json::from_str(&self.get("/v1/platform/nodes/n1")).unwrap();
        v["status"]["member"].clone()
    }

    fn post(&self, path: &str, body: &str) {
        let (status, b) = self.send(&self.token, "POST", path, body);
        assert_eq!(status, 200, "{path} {}", String::from_utf8_lossy(&b));
    }

    fn backup(&self) -> Vec<u8> {
        let (status, b) = self.send(&self.token, "GET", "/v1/platform/backup", "");
        assert_eq!(status, 200);
        b
    }

    /// Until the node is registered, so that the agent works.
    fn wait_node(&self) {
        let end = Instant::now() + Duration::from_secs(30);
        while !self.get("/v1/platform/nodes").contains("active") {
            assert!(Instant::now() < end, "n1 never registered");
            std::thread::sleep(Duration::from_millis(100));
        }
    }
}

const TOKENS: &str = "/v1/platform/joinTokens";
const VOLUMES: &str = "/v1/orgs/acme/projects/web/volumes";

#[test]
fn backup_and_restore() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let init = [
        "init",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    let first = code(&ok(torngatd(&init, &a, "")));

    let r = run(&a);
    r.wait_node();
    r.post(
        "/v1/platform/storagePools?storage_pool_id=data",
        r#"{"spec": {"node": "n1", "driver": "lvm", "source": "data"}}"#,
    );
    r.post(
        "/v1/platform/volumeTypes?volume_type_id=fast",
        r#"{"spec": {"pools": ["data"]}}"#,
    );
    r.post(
        &format!("{VOLUMES}?volume_id=v1"),
        r#"{"spec": {"volume_type": "fast", "size_gib": 1}}"#,
    );
    let registered = r.registered();
    assert!(registered.is_string());
    let member = r.member();
    assert_eq!(
        (&member["id"], &member["state"]),
        (&json(1), &json("voter"))
    );
    let volumes = r.get(VOLUMES);
    let backup = r.backup();
    assert_eq!(r.send("wrong", "GET", "/v1/platform/backup", "").0, 401);
    let file = dir.path().join("backup");
    std::fs::write(&file, &backup).unwrap();
    // None of it can be read.
    let platform = std::fs::read(a.join("keys/platform.key")).unwrap();
    for secret in [&platform[..], b"acme", b"PRIVATE KEY"] {
        assert!(!backup.windows(secret.len()).any(|w| w == secret));
    }
    // Not while it runs: the daemon holds the state directory.
    refused(
        torngatd(&["new-recovery-code"], &a, ""),
        "torngatd is running on this state directory (stop it first)",
    );
    let old_token = r.token.clone();
    drop(r);

    // The restored machine has another address than the backup's member 1 (which has none).
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        "--peer-address",
        "192.0.2.20",
    ];
    let b = dir.path().join("b");
    let mut mistyped = first.clone().into_bytes();
    mistyped[0] = if mistyped[0] == b'A' { b'B' } else { b'A' };
    let mistyped = String::from_utf8(mistyped).unwrap();
    refused(
        torngatd(&args, &b, &format!("{mistyped}\nyes\n")),
        "mistyped",
    );
    refused(
        torngatd(&args, &b, &format!("{first}\nno\n")),
        "not restored",
    );
    refused(torngatd(&args, &b, &format!("{first}\n")), "not restored");
    refused(
        torngatd(&args, &a, &format!("{first}\nyes\n")),
        "already holds",
    );
    assert!(!b.exists());

    let said = ok(torngatd(
        &args,
        &b,
        &format!("{}\nyes\n", first.to_lowercase()),
    ));
    assert!(
        said.contains("has the peer address 192.0.2.20:7445, given with --peer-address"),
        "{said}"
    );
    refused(
        torngatd(&args, &b, &format!("{first}\nyes\n")),
        "already holds",
    );
    assert_eq!(
        std::fs::read(b.join("keys/platform.key")).unwrap(),
        platform
    );
    let same = |f: &str| std::fs::read(a.join(f)).unwrap() == std::fs::read(b.join(f)).unwrap();
    assert!(same("pki/ca.pem") && same("pki/ca.key"));
    assert!(!same("identity/node.key") && !same("admin-token"));
    // The API's key is not in the backup: the restored controller has a new one, and a
    // certificate for it from the same CA.
    assert!(!same("pki/api.key") && !same("pki/api.pem"));
    let api = std::fs::read(b.join("pki/api.pem")).unwrap();
    let ca = std::fs::read_to_string(b.join("pki/ca.pem")).unwrap();
    let ca_der = torngat_pki::pem_certs(ca.as_bytes()).unwrap().remove(0);
    let api_der = torngat_pki::pem_certs(&api).unwrap().remove(0);
    assert!(torngat_pki::issued_by(&api_der, &ca_der));

    let r = run(&b);
    // Not just the record from the backup: the node connected with its new identity.
    let end = Instant::now() + Duration::from_secs(30);
    while r.registered() == registered {
        assert!(Instant::now() < end, "n1 never registered again");
        std::thread::sleep(Duration::from_millis(100));
    }
    let strip = |s: &str| {
        let mut v: serde_json::Value = serde_json::from_str(s).unwrap();
        for x in v
            .as_object_mut()
            .unwrap()
            .values_mut()
            .find_map(|x| x.as_array_mut())
            .unwrap()
        {
            // Revisions start again.
            x["metadata"].as_object_mut().unwrap().remove("etag");
        }
        v
    };
    assert!(r.registered().is_string());
    // Still member 1, its record rewritten by the restore (for the new key: `crates/members`).
    let restored = r.member();
    assert_eq!(
        (&restored["id"], &restored["kind"]),
        (&json(1), &json("controller"))
    );
    assert_eq!(restored["state"], "voter");
    assert_eq!(restored["address"], "192.0.2.20:7445", "the address given");
    assert_ne!(restored["since"], member["since"], "{restored}");
    assert_eq!(strip(&r.get(VOLUMES)), strip(&volumes));
    assert!(!r.get(TOKENS).contains("created by init"));
    assert_eq!(r.send(&old_token, "GET", TOKENS, "").0, 401);
    assert_eq!(r.send("wrong", "GET", TOKENS, "").0, 401);
    // Backups of the restored cluster open with the same code.
    let again = dir.path().join("again");
    std::fs::write(&again, r.backup()).unwrap();
    drop(r);
    let args = [
        "restore",
        "--backup",
        again.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    // Without --peer-address, the backup's address is kept, and restore says which.
    let said = ok(torngatd(
        &args,
        &dir.path().join("c"),
        &format!("{first}\nyes\n"),
    ));
    assert!(
        said.contains("has the peer address 192.0.2.20:7445, the backup's"),
        "{said}"
    );

    // A new code opens later backups only.
    let second = code(&ok(torngatd(&["new-recovery-code"], &b, "")));
    let r = run(&b);
    std::fs::write(&again, r.backup()).unwrap();
    drop(r);
    let d = dir.path().join("d");
    refused(
        torngatd(&args, &d, &format!("{first}\nyes\n")),
        "wrong recovery code",
    );
    ok(torngatd(&args, &d, &format!("{second}\nyes\n")));
}

/// `restore --peer-address` writes the restored node's own `spec.peer_address` with its member
/// record's: settings and record agree, so a later change of that node (its roles, with the spec
/// read back as it is) is taken, not refused for an address it did not mean to change.
#[test]
fn a_restore_at_another_address_sets_the_node_s_own_peer_address() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let init = [
        "init",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    let first = code(&ok(torngatd(&init, &a, "")));
    // The node's settings with `edit` applied to its spec, sent back with its etag; read again
    // and sent again when the node's own registration changed the record in between (`409`), as
    // the CLI does.
    let set = |r: &Running, edit: &dyn Fn(&mut serde_json::Value)| {
        let mut answer = (0, Vec::new());
        for _ in 0..5 {
            let mut n: serde_json::Value =
                serde_json::from_str(&r.get("/v1/platform/nodes/n1")).unwrap();
            let mut spec = n["spec"].take();
            edit(&mut spec);
            let body = serde_json::json!({"etag": n["metadata"]["etag"], "spec": spec});
            answer = r.send(
                &r.token,
                "PATCH",
                "/v1/platform/nodes/n1",
                &body.to_string(),
            );
            if answer.0 != 409 {
                break;
            }
        }
        answer
    };
    let r = run(&a);
    r.wait_node();
    // Member 1's address, set once through the API: its node's settings hold it too.
    let (status, b) = set(&r, &|s| s["peer_address"] = json("192.0.2.10:7445"));
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
    let file = dir.path().join("backup");
    std::fs::write(&file, r.backup()).unwrap();
    drop(r);

    let b = dir.path().join("b");
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        "--peer-address",
        "192.0.2.20",
    ];
    ok(torngatd(&args, &b, &format!("{first}\nyes\n")));
    let r = run(&b);
    let n: serde_json::Value = serde_json::from_str(&r.get("/v1/platform/nodes/n1")).unwrap();
    assert_eq!(n["spec"]["peer_address"], "192.0.2.20:7445", "{n}");
    assert_eq!(n["status"]["member"]["address"], "192.0.2.20:7445", "{n}");
    // A change of its roles, the rest of its settings sent back as read: taken.
    let (status, b) = set(&r, &|s| {
        s["roles"] = json(["controller", "compute", "storage"]);
    });
    assert_eq!(status, 200, "{}", String::from_utf8_lossy(&b));
}

/// `restore --keep-standby` with a name that is not a standby controller of the backup (here the
/// backup has none): refused before anything is written, the data directory left as it was.
#[test]
fn a_restore_refuses_a_standby_to_keep_that_the_backup_does_not_have() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let init = [
        "init",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    let first = code(&ok(torngatd(&init, &a, "")));
    let r = run(&a);
    r.wait_node();
    let file = dir.path().join("backup");
    std::fs::write(&file, r.backup()).unwrap();
    drop(r);
    let b = dir.path().join("b");
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        "--keep-standby",
        "n7",
    ];
    refused(
        torngatd(&args, &b, &format!("{first}\nyes\n")),
        "node n7, named to be kept, is not a standby controller of the backup",
    );
    assert!(!b.exists(), "nothing written");
}

/// A backup holding a node record that cannot be read: restore refuses it before its prompt
/// (whether that node holds the role standby-controller cannot be told), and writes nothing.
#[test]
fn a_restore_refuses_a_backup_with_a_node_record_it_cannot_read() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let init = [
        "init",
        "--name",
        "n1",
        "--tpm",
        "optional",
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    let first = code(&ok(torngatd(&init, &a, "")));
    // A node record no version reads, written into the controller's store while it is stopped.
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let s = torngat_store::Store::open(
            a.join("store"),
            1,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(30)))
            .current_leader(1, "leader")
            .await
            .unwrap();
        s.put(
            torngat_store::Key::new("platform", ["nodes", "n9"]).unwrap(),
            b"{\"not\": \"a node\"}".to_vec(),
            torngat_store::Precondition::None,
        )
        .await
        .unwrap();
        s.shutdown().await.unwrap();
    });
    let r = run(&a);
    let file = dir.path().join("backup");
    std::fs::write(&file, r.backup()).unwrap();
    drop(r);
    let b = dir.path().join("b");
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    refused(
        torngatd(&args, &b, &format!("{first}\nyes\n")),
        "platform/nodes/n9: a node record of the backup cannot be read",
    );
    assert!(!b.exists(), "nothing written");
}

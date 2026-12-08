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
    /// The control and join endpoints.
    control: String,
    join: String,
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
            control,
            join,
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
const REPLACED: &str = "replaced";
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
    // In place on a node of another cluster (its CA is not the backup's): refused, nothing
    // written there.
    let other = dir.path().join("other");
    let other_init = [&init[..1], &["--name", "x1"], &init[3..]].concat();
    ok(torngatd(&other_init, &other, ""));
    let node_json = std::fs::read(other.join("node.json")).unwrap();
    refused(
        torngatd(&args, &other, &format!("{first}\nyes\n")),
        "is not the backup's CA",
    );
    assert_eq!(std::fs::read(other.join("node.json")).unwrap(), node_json);
    assert!(!other.join(REPLACED).exists());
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
    // In place, the node keeps its name: --name is for an empty directory.
    refused(
        torngatd(
            &[&args[..], &["--name", "n7"]].concat(),
            &b,
            &format!("{first}\nyes\n"),
        ),
        "--name is for a restore on an empty directory",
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
    // A new member, past the backup's ids, for the new key (`crates/members`): member 1 ended.
    let restored = r.member();
    assert_eq!(
        (&restored["id"], &restored["kind"]),
        (&json(2), &json("controller"))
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
/// Writes `rows` into the stopped controller's store in `data` (member `id`, its `node.json`
/// says), then reads it with `read`.
fn in_store<T>(
    data: &Path,
    rows: Vec<(torngat_store::Key, Vec<u8>)>,
    read: impl AsyncFnOnce(&torngat_store::Store) -> T,
) -> T {
    let cfg: serde_json::Value =
        serde_json::from_slice(&std::fs::read(data.join("node.json")).unwrap()).unwrap();
    let id = cfg["member"]["id"].as_u64().unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    rt.block_on(async {
        let s = torngat_store::Store::open(
            data.join("store"),
            id,
            torngat_store::default_config(),
            torngat_store::nonet::NoNetwork,
        )
        .await
        .unwrap();
        s.raft()
            .wait(Some(Duration::from_secs(30)))
            .current_leader(id, "leader")
            .await
            .unwrap();
        for (k, v) in rows {
            s.put(k, v, torngat_store::Precondition::None)
                .await
                .unwrap();
        }
        let out = read(&s).await;
        s.shutdown().await.unwrap();
        out
    })
}

/// A backup taken while a controller member exists, a second voter or one that never voted, is
/// restored: its membership ends (`removed`), the role `controller` is taken away from its node and
/// from a node that held it without a membership, and restore says so, with what to do on those
/// nodes; the restored node keeps its role and votes alone under a new id.
#[test]
fn a_restore_ends_every_controller_member_a_second_voter_too() {
    use torngat_api::node::{MemberKind, MemberState};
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
    let node = |n: &str, roles: &[&str]| {
        let v = serde_json::json!({
            "metadata": {"name": n, "scope": {"kind": "platform"}},
            "spec": {"roles": roles},
            "status": {"phase": "active"},
        });
        (
            torngat_store::Key::new("platform", ["nodes", n]).unwrap(),
            serde_json::to_vec(&v).unwrap(),
        )
    };
    let rows = |state: MemberState| {
        let r = torngat_members::Record {
            node: torngat_api::Name::new("k3").unwrap(),
            kind: MemberKind::Controller,
            state,
            address: Some("192.0.2.3:7445".parse().unwrap()),
            spki_sha256: "ab".repeat(32),
            since: time::OffsetDateTime::UNIX_EPOCH,
            keys_sent: Some(time::OffsetDateTime::UNIX_EPOCH),
        };
        vec![
            node("k3", &["controller"]),
            node("n8", &["controller", "compute"]),
            (
                torngat_members::record_key(2).unwrap(),
                torngat_members::encode(&r).unwrap(),
            ),
            (
                torngat_members::next_id_key().unwrap(),
                torngat_members::encode_next_id(3).unwrap(),
            ),
        ]
    };
    let backup_of = |name: &str| {
        let r = run(&a);
        let path = dir.path().join(name);
        std::fs::write(&path, r.backup()).unwrap();
        drop(r);
        path
    };
    let restore = |file: &Path, to: &Path| {
        let args = [
            "restore",
            "--backup",
            file.to_str().unwrap(),
            "--tpm-device",
            "none",
            "--allow-unsealed-root",
        ];
        torngatd(&args, to, &format!("{first}\nyes\n"))
    };
    // Each restored, on a directory of its own: the second voter, then a learner that was given
    // the keys.
    for (state, to) in [(MemberState::Voter, "b"), (MemberState::Learner, "b2")] {
        in_store(&a, rows(state), async |_| ());
        let file = backup_of(&format!("{to}.backup"));
        let b = dir.path().join(to);
        let out = ok(restore(&file, &b));
        assert!(
            out.contains(
                "k3 (member 2 of the backup): membership ended; its role controller taken away"
            ) && out.contains("torngatd member reset")
                && out.contains("none is kept"),
            "{out}"
        );
        assert!(
            out.contains("which held it without a current membership: n8"),
            "{out}"
        );
        assert!(
            out.contains("Restored controller n1, member 3 of the store"),
            "{out}"
        );
        let (states, roles) = in_store(&b, Vec::new(), async |s| {
            let m = torngat_members::read(s).await.unwrap();
            let state = |id| m.records().find(|(i, _)| *i == id).unwrap().1.state;
            let mut roles = Vec::new();
            for n in ["n1", "k3", "n8"] {
                let k = torngat_store::Key::new("platform", ["nodes", n]).unwrap();
                let v: serde_json::Value =
                    serde_json::from_slice(&s.get(&k).await.unwrap().unwrap().value).unwrap();
                roles.extend([v["spec"]["roles"].clone()]);
            }
            ([1, 2, 3].map(state), roles)
        });
        assert_eq!(
            states,
            [
                MemberState::Removed,
                MemberState::Removed,
                MemberState::Voter
            ],
            "{state:?}"
        );
        assert_eq!(
            roles,
            [
                json(["controller", "compute"]),
                json(Vec::<String>::new()),
                json(["compute"])
            ]
        );
    }
}

/// The port of `addr` (`ip:port`).
fn port(addr: &str) -> &str {
    addr.rsplit_once(':').unwrap().1
}

/// `node.json` of `data`.
fn node_json(data: &Path) -> serde_json::Value {
    serde_json::from_slice(&std::fs::read(data.join("node.json")).unwrap()).unwrap()
}

/// The copies set aside in `data`, by name.
fn set_aside(data: &Path) -> Vec<String> {
    let mut names: Vec<String> = match std::fs::read_dir(data.join(REPLACED)) {
        Ok(d) => d
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// A restore in place on the cluster's own stopped controller (a single node whose store is lost
/// or wrong): it keeps its node key, its identity and its admin token file (the token still opens
/// the API: its digest replaces the backup's), sets its copy of the store aside (`replaced/<old
/// cluster uid>-<time>/`, with `store/` and `section.json`) and never deletes it, makes the node a
/// new member, and it starts and serves its own agent. A second restore makes a second copy;
/// `member reset --replaced` deletes them, after its confirmation.
#[test]
fn a_restore_in_place_keeps_the_node_its_key_and_its_admin_token() {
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
    let old_uid = std::fs::read_to_string(a.join("store/cluster")).unwrap();
    let kept = |f: &str| std::fs::read(a.join(f)).unwrap();
    let (key, cert, token) = (
        kept("identity/node.key"),
        kept("identity/node.pem"),
        kept("admin-token"),
    );
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    refused(
        torngatd(&args, &a, &format!("{first}\nno\n")),
        "not restored",
    );
    assert!(set_aside(&a).is_empty(), "nothing set aside");
    let said = ok(torngatd(&args, &a, &format!("{first}\nyes\n")));
    assert!(
        said.contains("Restored controller n1, member 2 of the store")
            && said.contains("set aside"),
        "{said}"
    );
    let copies = set_aside(&a);
    assert_eq!(copies.len(), 1, "{copies:?}");
    let uid = old_uid.split_whitespace().nth(2).unwrap_or_default();
    assert!(
        copies[0].starts_with(&format!("{uid}-")),
        "{copies:?} {old_uid}"
    );
    let copy = a.join(REPLACED).join(&copies[0]);
    assert!(copy.join("store").is_dir() && copy.join("section.json").is_file());
    let section: serde_json::Value =
        serde_json::from_slice(&std::fs::read(copy.join("section.json")).unwrap()).unwrap();
    assert_eq!(section["member"]["id"], json(1));
    assert_ne!(
        std::fs::read_to_string(a.join("store/cluster")).unwrap(),
        old_uid,
        "a new cluster uid"
    );
    assert_eq!(
        (
            kept("identity/node.key"),
            kept("identity/node.pem"),
            kept("admin-token")
        ),
        (key, cert, token.clone()),
        "the node's key, certificate and admin token kept"
    );
    let cfg = node_json(&a);
    assert_eq!(
        (&cfg["role"], &cfg["controller"], &cfg["member"]["id"]),
        (&json("controller"), &serde_json::Value::Null, &json(2))
    );
    let r = run(&a);
    assert_eq!(
        r.token.as_bytes(),
        &token[..],
        "the old token opens the API"
    );
    r.wait_node();
    let member = r.member();
    assert_eq!(
        (&member["id"], &member["state"]),
        (&json(2), &json("voter"))
    );
    drop(r);
    ok(torngatd(&args, &a, &format!("{first}\nyes\n")));
    assert_eq!(set_aside(&a).len(), 2, "a second copy, the first kept");
    refused(
        torngatd(&["member", "reset", "--replaced"], &a, "no\n"),
        "not confirmed",
    );
    assert_eq!(set_aside(&a).len(), 2);
    let out = ok(torngatd(&["member", "reset", "--replaced"], &a, "yes\n"));
    assert!(out.contains("Deleted"), "{out}");
    assert!(set_aside(&a).is_empty());
    assert!(a.join("store").is_dir(), "its own store untouched");
}

/// A restore in place on a plain node of the cluster: the node keeps its name and key, becomes
/// the controller (`node.json` with the controller's role and no controller address, its node
/// record with the role `controller`), and serves its own agent; the backup's old controller
/// keeps its node and identity records, as an ordinary node of the restored cluster.
#[test]
fn a_restore_in_place_on_a_joined_node_makes_it_the_controller() {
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
    let b = dir.path().join("b");
    let token_file = a.join("join-token");
    let join = [
        "join",
        "--controller",
        "127.0.0.1",
        "--join-port",
        port(&r.join),
        "--control-port",
        port(&r.control),
        "--token-file",
        token_file.to_str().unwrap(),
        "--name",
        "n2",
        "--tpm",
        "off",
        "--allow-unsealed-root",
    ];
    ok(torngatd(&join, &b, ""));
    let file = dir.path().join("backup");
    std::fs::write(&file, r.backup()).unwrap();
    drop(r);
    let key = std::fs::read(b.join("identity/node.key")).unwrap();
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    let said = ok(torngatd(&args, &b, &format!("{first}\nyes\n")));
    assert!(
        said.contains("Restored controller n2, member 2 of the store"),
        "{said}"
    );
    assert_eq!(std::fs::read(b.join("identity/node.key")).unwrap(), key);
    let cfg = node_json(&b);
    assert_eq!(
        (&cfg["role"], &cfg["controller"], &cfg["name"]),
        (&json("controller"), &serde_json::Value::Null, &json("n2"))
    );
    let r = run(&b);
    let end = Instant::now() + Duration::from_secs(30);
    let n2 = loop {
        let n2: serde_json::Value = serde_json::from_str(&r.get("/v1/platform/nodes/n2")).unwrap();
        if n2["status"]["phase"] == "active" {
            break n2;
        }
        assert!(Instant::now() < end, "n2 never registered: {n2}");
        std::thread::sleep(Duration::from_millis(100));
    };
    assert!(
        n2["spec"]["roles"]
            .as_array()
            .unwrap()
            .contains(&json("controller")),
        "{n2}"
    );
    assert_eq!(n2["status"]["member"]["state"], "voter");
    // The old controller is an ordinary node of the restored cluster: its records kept.
    let n1: serde_json::Value = serde_json::from_str(&r.get("/v1/platform/nodes/n1")).unwrap();
    assert_eq!(n1["metadata"]["name"], "n1", "{n1}");
    drop(r);
}

/// `member reset` on the first controller: refused without `--controller` and without the
/// confirmation; with both it writes the role of an agent with that address, removes the store,
/// the keys and the admin token, and the node starts as a plain node (the real program).
#[test]
fn a_reset_makes_the_first_controller_a_plain_node() {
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
    ok(torngatd(&init, &a, ""));
    let before = std::fs::read(a.join("node.json")).unwrap();
    refused(
        torngatd(&["member", "reset"], &a, "yes\n"),
        "--controller <host:port>",
    );
    refused(
        torngatd(
            &["member", "reset", "--controller", "127.0.0.1:9"],
            &a,
            "no\n",
        ),
        "not confirmed",
    );
    assert_eq!(std::fs::read(a.join("node.json")).unwrap(), before);
    let out = ok(torngatd(
        &["member", "reset", "--controller", "127.0.0.1:9"],
        &a,
        "yes\n",
    ));
    assert!(out.contains("dials the controller at 127.0.0.1:9"), "{out}");
    let cfg = node_json(&a);
    assert_eq!(
        (&cfg["role"], &cfg["controller"], &cfg["member"]),
        (
            &json("agent"),
            &json("127.0.0.1:9"),
            &serde_json::Value::Null
        )
    );
    for gone in ["store", "pki", "keys/platform.key", "admin-token"] {
        assert!(!a.join(gone).exists(), "{gone}");
    }
    assert!(a.join("identity/node.key").exists());
    // It runs as a plain node: it does not stop (its agent tries its controller again).
    let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["run", "--data"])
        .arg(&a)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let status = child.try_wait().unwrap();
    let _ = child.kill();
    let _ = child.wait();
    assert!(status.is_none(), "it stopped: {status:?}");
}

/// `init` of a first controller named n1, without a TPM.
const INIT_N1: [&str; 8] = [
    "init",
    "--name",
    "n1",
    "--tpm",
    "optional",
    "--tpm-device",
    "none",
    "--allow-unsealed-root",
];

/// `restore` of the backup `file`, without a TPM.
fn restore_args(file: &Path) -> Vec<String> {
    let file = file.to_str().unwrap();
    [
        "restore",
        "--backup",
        file,
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ]
    .map(String::from)
    .to_vec()
}

/// [`torngatd`] with owned arguments.
fn torngatd_with(args: &[String], data: &Path, input: &str) -> Output {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    torngatd(&args, data, input)
}

/// Every file under `dir`, with its content.
fn tree(dir: &Path) -> std::collections::BTreeMap<std::path::PathBuf, Vec<u8>> {
    let mut out = std::collections::BTreeMap::new();
    let mut todo = vec![dir.to_path_buf()];
    while let Some(d) = todo.pop() {
        for e in std::fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                todo.extend([p]);
            } else {
                out.insert(p.clone(), std::fs::read(&p).unwrap());
            }
        }
    }
    out
}

/// Writes `bytes` to `path` as a private file (0600), over what is there.
fn write_private(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// A first controller n1 in `dir/a`, stopped, with a backup of it in `dir/<file>`, made by
/// `torngatd run`; the recovery code.
fn controller_with_backup(dir: &Path, file: &str) -> String {
    let a = dir.join("a");
    let first = code(&ok(torngatd(&INIT_N1, &a, "")));
    let r = run(&a);
    r.wait_node();
    std::fs::write(dir.join(file), r.backup()).unwrap();
    first
}

/// Every check of a restore in place is made before anything is moved or written: a CA in `pki/`
/// that is not the backup's, a platform key that is not the backup's, no node certificate or one
/// that cannot be read, an admin token file (on a node whose role is the controller's) that cannot
/// be read or is not a token (on a node whose role is not the controller's, one that is not a
/// regular file), a half-made admin token, and a key in a file while the backup's cluster requires
/// TPMs: each refused, the node's files (its store, member directory and
/// `node.json` included) byte for byte as they were, and nothing set aside. Answered `no` at the
/// prompt, the same, and its old store (which names another controller) is not read: nothing
/// said of it. With every file back, the restore is taken, and once confirmed it names that
/// controller.
#[test]
fn a_restore_in_place_refused_leaves_the_node_as_it_was() {
    let dir = tempfile::tempdir().unwrap();
    let first = controller_with_backup(dir.path(), "backup");
    let a = dir.path().join("a");
    // A backup of the same cluster that requires TPMs: the setting written into its stopped store.
    in_store(
        &a,
        vec![(
            torngat_controller::keys::tpm_policy().unwrap(),
            serde_json::to_vec(&torngat_pki::TpmPolicy { required: true }).unwrap(),
        )],
        async |_| (),
    );
    let r = run(&a);
    std::fs::write(dir.path().join("tpm-backup"), r.backup()).unwrap();
    drop(r);
    // Another cluster's CA and platform key.
    let other = dir.path().join("other");
    let other_init = [&INIT_N1[..1], &["--name", "x1"], &INIT_N1[3..]].concat();
    ok(torngatd(&other_init, &other, ""));
    let from_other = |f: &'static str| {
        let other = other.clone();
        move |a: &Path| write_private(&a.join(f), &std::fs::read(other.join(f)).unwrap())
    };
    let other_ca = |a: &Path| {
        from_other("pki/ca.pem")(a);
        from_other("pki/ca.key")(a);
    };
    let other_platform = from_other("keys/platform.key");
    let token =
        |text: &'static str| move |a: &Path| write_private(&a.join("admin-token"), text.as_bytes());
    let half_made = |a: &Path| write_private(&a.join("admin-token.new"), &[b'x'; 40]);
    // The backup, the files the change touches (put back after), the change, the refusal.
    type Case<'a> = (&'a str, &'a [&'a str], &'a dyn Fn(&Path), &'a str);
    // A node whose role is not the controller's, with an admin token file that is not a file.
    let as_agent = |a: &Path| {
        let mut cfg = node_json(a);
        cfg["role"] = json("agent");
        write_private(&a.join("node.json"), &serde_json::to_vec(&cfg).unwrap());
        std::fs::remove_file(a.join("admin-token")).unwrap();
        std::fs::create_dir(a.join("admin-token")).unwrap();
    };
    let cases: [Case; 9] = [
        (
            "backup",
            &["pki/ca.pem", "pki/ca.key"],
            &other_ca,
            "pki holds another CA than the backup's",
        ),
        (
            "backup",
            &["keys/platform.key"],
            &other_platform,
            "keys/platform.key is not the backup's platform key",
        ),
        (
            "backup",
            &["identity/node.pem"],
            &|a| std::fs::remove_file(a.join("identity/node.pem")).unwrap(),
            "identity/node.pem: No such file",
        ),
        (
            "backup",
            &["identity/node.pem"],
            &|a| write_private(&a.join("identity/node.pem"), b"not a certificate"),
            "identity/node.pem: ",
        ),
        (
            "backup",
            &["admin-token"],
            &|a| {
                std::fs::remove_file(a.join("admin-token")).unwrap();
                std::fs::create_dir(a.join("admin-token")).unwrap();
            },
            "admin-token: Is a directory",
        ),
        (
            "backup",
            &["admin-token"],
            &token("short"),
            "admin-token: admin token must be at least",
        ),
        (
            "backup",
            &["node.json", "admin-token"],
            &as_agent,
            "admin-token: not a regular file, so it cannot be replaced",
        ),
        (
            "backup",
            &["admin-token.new"],
            &half_made,
            "admin-token.new exists",
        ),
        (
            "tpm-backup",
            &[],
            &|_| (),
            "holds its key in a file while the backup's cluster requires TPMs",
        ),
    ];
    for (file, touched, change, why) in cases {
        let saved: Vec<_> = touched
            .iter()
            .map(|f| (a.join(f), std::fs::read(a.join(f)).ok()))
            .collect();
        change(&a);
        let before = tree(&a);
        assert!(a.join("store").is_dir() && a.join("node.json").is_file());
        refused(
            torngatd_with(
                &restore_args(&dir.path().join(file)),
                &a,
                &format!("{first}\nyes\n"),
            ),
            why,
        );
        assert!(tree(&a) == before, "{why}: nothing moved or written");
        assert!(!a.join(REPLACED).exists(), "{why}: nothing set aside");
        for (p, bytes) in saved {
            if p.is_dir() {
                std::fs::remove_dir(&p).unwrap();
            } else if p.exists() {
                std::fs::remove_file(&p).unwrap();
            }
            if let Some(b) = bytes {
                write_private(&p, &b);
            }
        }
    }
    // Its store names another controller (a voter the backup does not know).
    let other = torngat_members::Record {
        node: torngat_api::Name::new("k7").unwrap(),
        kind: torngat_api::node::MemberKind::Controller,
        state: torngat_api::node::MemberState::Voter,
        address: Some("192.0.2.7:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
        since: time::OffsetDateTime::UNIX_EPOCH,
        keys_sent: Some(time::OffsetDateTime::UNIX_EPOCH),
    };
    in_store(
        &a,
        vec![(
            torngat_members::record_key(7).unwrap(),
            torngat_members::encode(&other).unwrap(),
        )],
        async |_| (),
    );
    let before = tree(&a);
    let o = torngatd_with(
        &restore_args(&dir.path().join("backup")),
        &a,
        &format!("{first}\nno\n"),
    );
    let said = String::from_utf8(o.stderr).unwrap();
    assert!(
        !o.status.success() && said.contains("not restored"),
        "{said}"
    );
    assert!(!said.contains("The old store"), "answered no: {said}");
    assert!(tree(&a) == before, "answered no: nothing moved or written");
    assert!(!a.join(REPLACED).exists(), "answered no: nothing set aside");
    let said = String::from_utf8(
        torngatd_with(
            &restore_args(&dir.path().join("backup")),
            &a,
            &format!("{first}\nyes\n"),
        )
        .stderr,
    )
    .unwrap();
    assert!(
        said.contains("This node is one of the old controllers: the others must be off"),
        "{said}"
    );
    assert!(
        said.contains("The old store names other controllers: k7 (member 7)."),
        "{said}"
    );
    assert_eq!(node_json(&a)["member"]["id"], json(2), "{said}");
}

/// A restore in place cut part-way converges when it is run again: cut after the node's copy was
/// set aside (its store and `section.json` moved, `node.json` as it was), after the restored
/// store was filled and before `node.json` was written, or between the CA's two files (only
/// `pki/ca.pem` there). The rerun finishes: `node.json` the
/// controller's, the node the restored store's voter with its admin token kept; the copies already
/// set aside stay, and the rerun sets aside what it finds as another one.
#[test]
fn a_restore_in_place_cut_part_way_converges_when_run_again() {
    let dir = tempfile::tempdir().unwrap();
    let first = controller_with_backup(dir.path(), "backup");
    let a = dir.path().join("a");
    let args = restore_args(&dir.path().join("backup"));
    let a2 = dir.path().join("a2");
    let a3 = dir.path().join("a3");
    for copy in [&a2, &a3] {
        let copied = Command::new("cp")
            .arg("-a")
            .arg(&a)
            .arg(copy)
            .status()
            .unwrap();
        assert!(copied.success());
    }
    let token = std::fs::read(a.join("admin-token")).unwrap();
    let converged = |d: &Path, copies: usize| {
        let cfg = node_json(d);
        assert_eq!(
            (&cfg["role"], &cfg["controller"], &cfg["member"]["id"]),
            (&json("controller"), &serde_json::Value::Null, &json(2))
        );
        assert_eq!(set_aside(d).len(), copies, "{:?}", set_aside(d));
        let r = run(d);
        assert!(r.token.as_bytes() == &token[..], "the admin token kept");
        r.wait_node();
        let member = r.member();
        assert_eq!(
            (&member["id"], &member["state"]),
            (&json(2), &json("voter"))
        );
    };

    // Cut after the set-aside.
    let uid = std::fs::read_to_string(a.join("store/cluster")).unwrap();
    let uid = uid.split_whitespace().nth(2).unwrap().to_owned();
    let cut = a.join(REPLACED).join(format!("{uid}-20000101T000000Z"));
    std::fs::create_dir_all(&cut).unwrap();
    let section = serde_json::json!({
        "version": 1,
        "member": node_json(&a)["member"],
        "cleared_member": null,
    });
    write_private(
        &cut.join("section.json"),
        &serde_json::to_vec(&section).unwrap(),
    );
    for d in ["store", "member"] {
        if a.join(d).exists() {
            std::fs::rename(a.join(d), cut.join(d)).unwrap();
        }
    }
    ok(torngatd_with(&args, &a, &format!("{first}\nyes\n")));
    assert!(
        cut.join("store").is_dir(),
        "the copy set aside before stays"
    );
    converged(&a, 2);

    // Cut before `node.json`: the whole restore made, `node.json` put back as it was.
    let json_before = std::fs::read(a2.join("node.json")).unwrap();
    ok(torngatd_with(&args, &a2, &format!("{first}\nyes\n")));
    write_private(&a2.join("node.json"), &json_before);
    ok(torngatd_with(&args, &a2, &format!("{first}\nyes\n")));
    converged(&a2, 2);

    // Cut between the CA's two files: `pki/ca.pem` written (the backup's), `pki/ca.key` not. The
    // rerun takes the half pair as the backup's and writes the other file.
    let key = std::fs::read(a3.join("pki/ca.key")).unwrap();
    std::fs::remove_file(a3.join("pki/ca.key")).unwrap();
    ok(torngatd_with(&args, &a3, &format!("{first}\nyes\n")));
    assert!(
        std::fs::read(a3.join("pki/ca.key")).unwrap() == key,
        "the backup's CA key"
    );
    converged(&a3, 1);
}

/// A restore on an empty directory refuses `--name` of another node the backup holds, before
/// anything is written, and takes the backup's controller's own name. A restore in place on a
/// plain node (here one that joined after the backup, whose key the backup does not know: restore
/// says it cannot prove its boot) does not keep an admin token file found there: a stray copy of
/// the old controller's token gets a new token in its place and does not open the restored API.
#[test]
fn a_restore_takes_no_other_node_s_name_and_no_stray_admin_token() {
    let dir = tempfile::tempdir().unwrap();
    let first = controller_with_backup(dir.path(), "before-join");
    let a = dir.path().join("a");
    let r = run(&a);
    r.wait_node();
    let b = dir.path().join("b");
    let token_file = a.join("join-token");
    let join = [
        "join",
        "--controller",
        "127.0.0.1",
        "--join-port",
        port(&r.join),
        "--control-port",
        port(&r.control),
        "--token-file",
        token_file.to_str().unwrap(),
        "--name",
        "n2",
        "--tpm",
        "off",
        "--allow-unsealed-root",
    ];
    ok(torngatd(&join, &b, ""));
    let after_join = dir.path().join("after-join");
    std::fs::write(&after_join, r.backup()).unwrap();
    drop(r);

    let named = |n: &str| [restore_args(&after_join), vec!["--name".into(), n.into()]].concat();
    let c = dir.path().join("c");
    refused(
        torngatd_with(&named("n2"), &c, &format!("{first}\nyes\n")),
        "node n2 is another node of the backup's cluster",
    );
    assert!(!c.exists(), "nothing written");
    let said = ok(torngatd_with(&named("n1"), &c, &format!("{first}\nyes\n")));
    assert!(said.contains("Restored controller n1"), "{said}");

    let stray = std::fs::read_to_string(a.join("admin-token")).unwrap();
    write_private(&b.join("admin-token"), stray.as_bytes());
    let o = torngatd_with(
        &restore_args(&dir.path().join("before-join")),
        &b,
        &format!("{first}\nyes\n"),
    );
    let said = String::from_utf8(o.stderr).unwrap();
    assert!(o.status.success(), "{said}");
    assert!(
        said.contains("Node n2 joined after the backup")
            && said.contains("cannot prove its boot until it joins again")
            && said.contains("The old controllers must be off for good."),
        "{said}"
    );
    let token = std::fs::read_to_string(b.join("admin-token")).unwrap();
    assert!(token != stray, "a new token, the stray one not kept");
    let r = run(&b);
    assert!(r.token == token, "the new token in use");
    r.wait_node();
    assert_eq!(r.send(&stray, "GET", "/v1/platform/nodes", "").0, 401);
}

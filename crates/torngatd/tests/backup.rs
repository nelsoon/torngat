//! Backup and restore of a controller, with the real program.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::Path;
use std::process::{Child, Command, Output, Stdio};
use std::sync::LazyLock;
use std::time::{Duration, Instant};

mod common;

/// The administrator key of the clusters these tests make: `init` and `restore` take its
/// fingerprint ([`torngatd`] adds it).
static KEY: LazyLock<(String, String)> = LazyLock::new(common::admin_key);

/// The cluster uid of the first item's etag in a list the API answered, read with the API's codec,
/// and the uid in the store's `cluster` file of the controller of `data`: the program wires the
/// one in the other.
fn etag_uid(list: &str, data: &Path) -> (torngat_store::ClusterUid, torngat_store::ClusterUid) {
    let v: serde_json::Value = serde_json::from_str(list).unwrap();
    let items = v.as_object().unwrap().values().find_map(|x| x.as_array());
    let etag = items.unwrap()[0]["metadata"]["etag"].as_str().unwrap();
    let inner = etag.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
    let token = torngat_apiserver::revision::RevisionToken::decode(inner).unwrap();
    let file = torngat_store::ClusterUid::read(&common::ctl(data).join("store")).unwrap();
    (token.cluster, file.unwrap())
}

fn json(v: impl serde::Serialize) -> serde_json::Value {
    serde_json::to_value(v).unwrap()
}

/// The real program, `args` on `data`; `init` and `restore` with `--admin-key` of [`KEY`] unless
/// the arguments give one.
fn torngatd(args: &[&str], data: &Path, input: &str) -> Output {
    let needs_key =
        matches!(args.first(), Some(&"init" | &"restore")) && !args.contains(&"--admin-key");
    let key = needs_key.then_some(["--admin-key", KEY.1.as_str()]);
    let args: Vec<&str> = args
        .iter()
        .copied()
        .chain(key.into_iter().flatten())
        .collect();
    torngatd_as_given(&args, data, input)
}

/// The real program, `args` on `data`, as they are.
fn torngatd_as_given(args: &[&str], data: &Path, input: &str) -> Output {
    torngatd_env(args, data, input, &[])
}

/// [`torngatd_as_given`] with `env` added to its environment.
fn torngatd_env(args: &[&str], data: &Path, input: &str, env: &[(&str, &str)]) -> Output {
    let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(common::halves(args))
        .arg("--data")
        .arg(data)
        .envs(env.iter().copied())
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
    /// The API's loopback listeners, and the CA they are verified against (the node's copy).
    api: common::Apis,
    /// The control and join endpoints.
    control: String,
    join: String,
    ca_pem: Vec<u8>,
    /// The administrator's key file it calls the API with.
    key: String,
}

impl Drop for Running {
    fn drop(&mut self) {
        common::stop(&mut self.child);
    }
}

/// The controller on `data`, once its API answered a request made with [`KEY`].
fn run(data: &Path) -> Running {
    run_as(data, &KEY.0)
}

/// [`run`], once its API answered a request made with the key file `key`.
fn run_as(data: &Path, key: &str) -> Running {
    // Its ports are kept for this test program ([`common::free`]): no other process is given one
    // before the daemon binds it. A port taken would not end the daemon: its controller program
    // fails and is started again every 2 s on the same ports, and the API never comes up.
    // The API's network listener cannot be turned off: on a free port, not 8443.
    let free = || common::free().to_string();
    let (api, control, join) = (common::Apis::free(), free(), free());
    let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args([
            "run",
            "--controller-child",
            "--platform-api",
            &api.operators,
            "--control",
            &control,
            "--join",
            &join,
        ])
        .args(["--api-tls", &api.customers])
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
        ca_pem: std::fs::read(data.join("identity/ca.pem")).unwrap(),
        key: key.to_owned(),
    };
    // Up = `GET /v1/version` answered 200 with our key, over TLS verified against our CA. The
    // daemon serves HTTP only once all four of its listeners are bound.
    let end = Instant::now() + Duration::from_secs(30);
    let exited = loop {
        if let Some(status) = r.child.try_wait().unwrap() {
            break Some(status);
        }
        if Instant::now() >= end {
            break None;
        }
        if r.version_ok() && r.child.try_wait().unwrap().is_none() {
            return r;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // What it wrote: its standard error closes once it has stopped, unless its controller
    // program (a child that shares the pipe) outlives it; a second at most for the reader.
    common::stop(&mut r.child);
    let wait = Instant::now() + Duration::from_secs(1);
    while !log.is_finished() && Instant::now() < wait {
        std::thread::sleep(Duration::from_millis(10));
    }
    let said = if log.is_finished() {
        String::from_utf8_lossy(&log.join().unwrap()).into_owned()
    } else {
        "(its standard error not closed yet)".to_owned()
    };
    let api = &r.api.operators;
    assert!(
        exited.is_some(),
        "the API never came up, on API {api}:\n{said}"
    );
    panic!("the daemon exited ({exited:?}) before its API came up, on API {api}:\n{said}");
}

impl Running {
    /// Whether `GET /v1/version` with our key is answered 200 by a server our CA vouches for, and
    /// the customers' side accepts.
    fn version_ok(&self) -> bool {
        let Ok(tcp) = TcpStream::connect(&self.api.operators) else {
            return false;
        };
        // A server that accepts and never answers (not ours) holds no attempt for long.
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(1)));
        let request = "GET /v1/version HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n";
        let name = torngat_pki::PLATFORM_NAME;
        common::over(tcp, name, &self.ca_pem, Some(&self.key), request.as_bytes())
            .is_ok_and(|b| b.starts_with(b"HTTP/1.1 200 "))
            && self.api.up()
    }

    /// A request made with the key file `key` (none: no client certificate).
    fn send(&self, key: Option<&str>, method: &str, path: &str, body: &str) -> (u16, Vec<u8>) {
        let request = format!(
            "{method} {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\
             Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let b = self.api.exchange(&self.ca_pem, key, request.as_bytes());
        let head = b.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
        let text = std::str::from_utf8(&b[..head]).unwrap();
        (text[9..12].parse().unwrap(), b[head + 4..].to_vec())
    }

    fn get(&self, path: &str) -> String {
        let (status, b) = self.send(Some(&self.key), "GET", path, "");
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
        let (status, b) = self.send(Some(&self.key), "POST", path, body);
        assert_eq!(status, 200, "{path} {}", String::from_utf8_lossy(&b));
    }

    fn backup(&self) -> Vec<u8> {
        let (status, b) = self.send(Some(&self.key), "GET", "/v1/platform/backup", "");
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
const VOLUMES: &str = "/v1/orgs/system/projects/web/volumes";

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
        "/v1/platform/organizations?organization_id=acme",
        r#"{"spec": {}}"#,
    );
    r.post("/v1/orgs/system/projects?project_id=web", r#"{"spec": {}}"#);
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
    // Its etags carry the store's cluster uid.
    let (before, file) = etag_uid(&volumes, &a);
    assert_eq!(before, file);
    let backup = r.backup();
    assert_eq!(r.send(None, "GET", "/v1/platform/backup", "").0, 401);
    let file = dir.path().join("backup");
    std::fs::write(&file, &backup).unwrap();
    // None of it can be read.
    let platform = std::fs::read(common::ctl(&a).join("keys/platform.key")).unwrap();
    for secret in [&platform[..], b"acme", b"PRIVATE KEY"] {
        assert!(!backup.windows(secret.len()).any(|w| w == secret));
    }
    // Not while it runs: the daemon holds the state directory.
    refused(
        torngatd(&["new-recovery-code"], &a, ""),
        "torngatd is running on this state directory (stop it first: `systemctl stop torngatd \
         torngat-controller`), or a torngatd join is (wait for it to end)",
    );
    drop(r);

    // The restored machine has another address than the backup's member 1 (which has none), and
    // the administrator another key: it replaces the backup's.
    let (new_key, new_fp) = common::admin_key();
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
        "--peer-address",
        "192.0.2.20",
        "--admin-key",
        &new_fp,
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
    assert!(!common::ctl(&other).join(REPLACED).exists());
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
        std::fs::read(common::ctl(&b).join("keys/platform.key")).unwrap(),
        platform
    );
    let same = |f: &str| {
        std::fs::read(common::file_of(&a, f)).unwrap()
            == std::fs::read(common::file_of(&b, f)).unwrap()
    };
    assert!(same("pki/ca.pem") && same("pki/ca.key"));
    assert!(!same("identity/node.key"));
    // Neither the backup nor the restore has a server key (#144 S2-6e): they are the serving
    // program's, the operators' program's (`platform-api`) and the customers' program's (`api`), which
    // make them at their first start.
    let pairs = ["api", "platform-api", "controller"];
    let pairs = pairs.map(|of| [format!("{of}.key"), format!("{of}.pem")]);
    for f in pairs.as_flattened() {
        assert!(!common::ctl(&b).join("pki").join(f).exists(), "{f}");
    }
    assert!(!common::serving(&b).exists() && !common::tenant(&b).exists());
    assert!(!common::platform(&b).exists());

    let r = run_as(&b, &new_key);
    // The restored controller has a new API key, and a certificate for it from the same CA.
    let tls = |of: &Path, f: &str| {
        let whose = match f.split_once('.').unwrap().0 {
            "api" => common::tenant(of),
            "platform-api" => common::platform(of),
            _ => common::serving(of),
        };
        std::fs::read(whose.join("tls").join(f)).unwrap()
    };
    for f in pairs.as_flattened() {
        assert_ne!(tls(&a, f), tls(&b, f), "{f}");
    }
    let ca = std::fs::read_to_string(common::ctl(&b).join("pki/ca.pem")).unwrap();
    let ca_der = torngat_pki::pem_certs(ca.as_bytes()).unwrap().remove(0);
    let api_der = torngat_pki::pem_certs(&tls(&b, "api.pem"))
        .unwrap()
        .remove(0);
    assert!(torngat_pki::issued_by(&api_der, &ca_der));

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
    // The restored cluster's etags carry its new uid, so none from before the restore is taken.
    let (after, file) = etag_uid(&r.get(VOLUMES), &b);
    assert_eq!(after, file);
    assert_ne!(after, before, "the restore made a new cluster uid");
    assert!(!r.get(TOKENS).contains("created by init"));
    // The backup's key is replaced: refused, as a caller without a key is.
    assert_eq!(r.send(Some(&KEY.0), "GET", TOKENS, "").0, 401);
    assert_eq!(r.send(None, "GET", TOKENS, "").0, 401);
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
    let r = run_as(&b, &new_key);
    std::fs::write(&again, r.backup()).unwrap();
    drop(r);
    let d = dir.path().join("d");
    refused(
        torngatd(&args, &d, &format!("{first}\nyes\n")),
        "wrong recovery code",
    );
    ok(torngatd(&args, &d, &format!("{second}\nyes\n")));
}

/// A backup carries the organizations and the projects with what the platform keeps beside them:
/// after a restore they are as they were, with their uids, a name in use is still in use, and a
/// create sent again with its request id from before the backup answers the same organization. So
/// is the platform's own organization, which `init` made (#553). A customer's project is written into
/// the store, as an administrator's key is not to make one: the record and the state of a project
/// that the API made.
#[test]
fn a_backup_carries_the_tenancy_keyspace() {
    const WEB: &str = "/v1/orgs/system/projects/web";
    const SYSTEM: &str = "/v1/orgs/system";
    // As the operator reads it, and as its create answers: with its cell.
    const WHOLE: &str = "/v1/platform/organizations/acme";
    const TAKEN: &str = "/v1/platform/organizations?organization_id=acme";
    let new = format!("{TAKEN}&request_id=0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b");
    // Revisions start again after a restore, and etags with them.
    let parsed = |s: &str| {
        let mut v: serde_json::Value = serde_json::from_str(s).unwrap();
        v["metadata"].as_object_mut().unwrap().remove("etag");
        v
    };
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let first = code(&ok(torngatd(&INIT_N1, &a, "")));
    let r = run(&a);
    let asked = r#"{"spec": {"display_name": "Acme"}}"#;
    r.post(&new, asked);
    r.post("/v1/orgs/system/projects?project_id=web", r#"{"spec": {}}"#);
    let before = [WEB, WHOLE, SYSTEM].map(|p| parsed(&r.get(p)));
    assert_eq!(before[2]["status"]["phase"], "active");
    drop(r);

    let rows = |org: &str| {
        let record = ["orgs", org, "projects", "web"];
        let state = ["state", "orgs", org, "projects", "web"];
        [&record[..], &state]
            .map(|k| torngat_store::Key::new("tenancy", k.iter().copied()).unwrap())
    };
    let read = async |s: &torngat_store::Store, org: &str| {
        let [record, state] = rows(org);
        let record = s.get(&record).await.unwrap().expect("no record");
        let state = s.get(&state).await.unwrap().expect("no state");
        [record, state].map(|row| String::from_utf8(row.value.to_vec()).unwrap())
    };
    let uid = before[0]["metadata"]["uid"].as_str().unwrap();
    let theirs = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c";
    let customers = in_store(&a, vec![], async |s| {
        let made = read(s, "system").await.map(|row| row.replace(uid, theirs));
        for (key, row) in rows("acme").into_iter().zip(made) {
            let none = torngat_store::Precondition::None;
            s.put(key, row.into_bytes(), none).await.unwrap();
        }
        read(s, "acme").await
    });
    assert!(customers[0].contains(theirs), "{customers:?}");
    let r = run(&a);
    let file = dir.path().join("backup");
    std::fs::write(&file, r.backup()).unwrap();
    drop(r);

    let b = dir.path().join("b");
    let confirmed = format!("{first}\nyes\n");
    ok(torngatd_with(&restore_args(&file), &b, &confirmed));
    let restored = in_store(&b, vec![], async |s| read(s, "acme").await);
    assert_eq!(restored, customers);
    let r = run(&b);
    assert_eq!([WEB, WHOLE, SYSTEM].map(|p| parsed(&r.get(p))), before);
    let create = |path: &str| r.send(Some(&r.key), "POST", path, asked);
    assert_eq!(create(TAKEN).0, 409);
    let (status, again) = create(&new);
    assert_eq!(status, 200);
    assert_eq!(parsed(std::str::from_utf8(&again).unwrap()), before[1]);
}

/// The platform's own organization (#553): `init` itself makes it, before any program serves; and a
/// controller that starts on a cluster without it, as one set up by an earlier release, makes it.
#[test]
fn init_and_a_start_without_it_make_the_platform_organization() {
    const SYSTEM: &str = "/v1/orgs/system";
    let keys = [
        &["organizations", "system"][..],
        &["state", "organizations", "system"],
    ];
    let keys = keys.map(|k| torngat_store::Key::new("tenancy", k.iter().copied()).unwrap());
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    ok(torngatd(&INIT_N1, &a, ""));
    in_store(&a, Vec::new(), async |s| {
        for key in keys {
            assert!(s.get(&key).await.unwrap().is_some(), "{key:?}: not init's");
            let none = torngat_store::Precondition::None;
            s.delete(key, none).await.unwrap();
        }
    });
    let r = run(&a);
    let end = Instant::now() + Duration::from_secs(60);
    while r.send(Some(&r.key), "GET", SYSTEM, "").0 != 200 {
        assert!(Instant::now() < end, "never made");
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// A restore gives a project's key the state that the backup has: from one made after the project's
/// delete, its tombstone, so its key is not given out again; from one made before, the project with
/// its key, live, so the project's delete is sent again after such a restore.
#[test]
fn a_backup_from_before_a_project_s_end_brings_its_key_back() {
    const WEB: &str = "/v1/orgs/system/projects/web";
    const PROJECTS: &str = "/v1/orgs/system/projects?project_id=web";
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let first = code(&ok(torngatd(&INIT_N1, &a, "")));
    let r = run(&a);
    r.post(PROJECTS, r#"{"spec": {}}"#);
    let web: serde_json::Value = serde_json::from_str(&r.get(WEB)).unwrap();
    let uid = web["metadata"]["uid"].as_str().unwrap().to_owned();
    drop(r);
    // The key of a project without a disk, as `Volume.Key` left it; nothing reads its bytes here.
    let at = torngat_store::Key::new("keys", ["projects", &uid]).unwrap();
    let live = serde_json::json!({
        "v": 1, "project": uid, "scope": {"kind": "project", "org": "system", "project": "web"},
        "id": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b", "platform_key": "aa", "wrapped": "c0ffee",
    });
    in_store(
        &a,
        vec![(at.clone(), live.to_string().into())],
        async |_| (),
    );

    let r = run(&a);
    let delete = |r: &Running| {
        r.send(Some(&r.key), "DELETE", &format!("{WEB}?uid={uid}"), "")
            .0
    };
    let backup = |r: &Running, name: &str| {
        let file = dir.path().join(name);
        std::fs::write(&file, r.backup()).unwrap();
        file
    };
    let before = backup(&r, "before");
    assert_eq!(delete(&r), 200);
    let after = backup(&r, "after");
    drop(r);

    let confirmed = format!("{first}\nyes\n");
    let key_in = |data: &Path| {
        let read = async |s: &torngat_store::Store| s.get(&at).await.unwrap().unwrap();
        let v = in_store(data, vec![], read);
        serde_json::from_slice::<serde_json::Value>(&v.value).unwrap()
    };
    let is_gone = |key: &serde_json::Value| key["destroyed"].is_string();
    let c = dir.path().join("c");
    ok(torngatd_with(&restore_args(&after), &c, &confirmed));
    assert!(is_gone(&key_in(&c)));

    let b = dir.path().join("b");
    ok(torngatd_with(&restore_args(&before), &b, &confirmed));
    assert_eq!(key_in(&b), live);
    let r = run(&b);
    assert_eq!(delete(&r), 200);
    drop(r);
    assert!(is_gone(&key_in(&b)));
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
        "--peer-address",
        "192.0.2.10",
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
                Some(&r.key),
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
    // Member 1's address, the one init was given, put in its node's settings too (the same
    // address: its record does not change).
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
            common::ctl(&a).join("store"),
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
            common::ctl(data).join("store"),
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
    let mut names: Vec<String> = match std::fs::read_dir(common::ctl(data).join(REPLACED)) {
        Ok(d) => d
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect(),
        Err(_) => Vec::new(),
    };
    names.sort();
    names
}

/// A restore in place on the cluster's own stopped controller (a single node whose store is lost
/// or wrong): refused without `--admin-key`, before anything is written; with it, it keeps its
/// node key and its identity, takes the key given as its one administrator key (a second key the
/// backup holds does not come back), sets its copy of the store aside (`replaced/<old cluster
/// uid>-<time>/`, with `store/` and `section.json`) and never deletes it, makes the node a new
/// member, and it starts and serves its own agent. A second restore makes a second copy;
/// `member reset --replaced` deletes them, after its confirmation.
#[test]
fn a_restore_in_place_keeps_the_node_and_its_key_and_takes_the_key_given() {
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
    // A second key, in the backup.
    let (spare_key, spare_fp) = common::admin_key();
    r.post(
        "/v1/platform/adminKeys",
        &format!(r#"{{"name":"spare","fingerprint":"{spare_fp}"}}"#),
    );
    assert_eq!(r.send(Some(&spare_key), "GET", TOKENS, "").0, 200);
    let file = dir.path().join("backup");
    std::fs::write(&file, r.backup()).unwrap();
    drop(r);
    let old_uid = std::fs::read_to_string(common::ctl(&a).join("store/cluster")).unwrap();
    let kept = |f: &str| std::fs::read(a.join(f)).unwrap();
    let (key, cert) = (kept("identity/node.key"), kept("identity/node.pem"));
    let args = [
        "restore",
        "--backup",
        file.to_str().unwrap(),
        "--tpm-device",
        "none",
        "--allow-unsealed-root",
    ];
    // Every restore takes the key: in place too, refused before anything is written.
    let before = trees(&a);
    refused(
        torngatd_as_given(&args, &a, &format!("{first}\nyes\n")),
        "--admin-key",
    );
    assert!(trees(&a) == before, "nothing written");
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
    let copy = common::ctl(&a).join(REPLACED).join(&copies[0]);
    assert!(copy.join("store").is_dir() && copy.join("section.json").is_file());
    let section: serde_json::Value =
        serde_json::from_slice(&std::fs::read(copy.join("section.json")).unwrap()).unwrap();
    assert_eq!(section["member"]["id"], json(1));
    assert_ne!(
        std::fs::read_to_string(common::ctl(&a).join("store/cluster")).unwrap(),
        old_uid,
        "a new cluster uid"
    );
    assert_eq!(
        (kept("identity/node.key"), kept("identity/node.pem")),
        (key, cert),
        "the node's key and certificate kept"
    );
    let cfg = node_json(&a);
    assert_eq!(
        (&cfg["role"], &cfg["controller"], &cfg["member"]["id"]),
        (&json("controller"), &serde_json::Value::Null, &json(2))
    );
    // The key given opens the API (`run` waits for a call made with it); the backup's other
    // key is refused.
    let r = run(&a);
    r.wait_node();
    assert_eq!(r.send(Some(&spare_key), "GET", TOKENS, "").0, 401);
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
    assert!(
        common::ctl(&a).join("store").is_dir(),
        "its own store untouched"
    );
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
    // n2 has no member record in the backup, so no address to keep: one is given (Q159).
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
/// confirmation; with both it writes the role of an agent with that address, removes the store
/// and the keys, and the node starts as a plain node (the real program).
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
    for gone in ["store", "pki", "keys/platform.key"] {
        assert!(!common::ctl(&a).join(gone).exists(), "{gone}");
    }
    assert!(a.join("identity/node.key").exists());
    // It runs as a plain node: it does not stop (its agent tries its controller again).
    let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["run", "--controller-child", "--data"])
        .arg(&a)
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    std::thread::sleep(Duration::from_secs(3));
    let status = child.try_wait().unwrap();
    common::stop(&mut child);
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

/// [`tree`] of the node's directory `data` and of its controller's.
fn trees(
    data: &Path,
) -> (
    std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
    std::collections::BTreeMap<std::path::PathBuf, Vec<u8>>,
) {
    (tree(data), tree(&common::ctl(data)))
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
/// that cannot be read, and a key in a file while the backup's cluster requires TPMs: each refused, the node's files (its store, member directory and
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
        move |a: &Path| {
            write_private(
                &common::ctl(a).join(f),
                &std::fs::read(common::ctl(&other).join(f)).unwrap(),
            )
        }
    };
    let other_ca = |a: &Path| {
        from_other("pki/ca.pem")(a);
        from_other("pki/ca.key")(a);
    };
    let other_platform = from_other("keys/platform.key");
    // The backup, the files the change touches (put back after), the change, the refusal.
    type Case<'a> = (&'a str, &'a [&'a str], &'a dyn Fn(&Path), &'a str);
    // A lone CA file that is not the backup's (a cut restore leaves one only), and a leftover
    // temp file of the platform key.
    let lone_other_key = |a: &Path| {
        std::fs::remove_file(common::ctl(a).join("pki/ca.pem")).unwrap();
        from_other("pki/ca.key")(a);
    };
    let lone_other_cert = |a: &Path| {
        std::fs::remove_file(common::ctl(a).join("pki/ca.key")).unwrap();
        from_other("pki/ca.pem")(a);
    };
    let other_platform_and_tmp = |a: &Path| {
        other_platform(a);
        write_private(&common::ctl(a).join("keys/platform.tmp"), b"half");
    };
    let cases: [Case; 8] = [
        (
            "backup",
            &["pki/ca.pem", "pki/ca.key"],
            &lone_other_key,
            "pki holds another CA than the backup's",
        ),
        (
            "backup",
            &["pki/ca.pem", "pki/ca.key"],
            &lone_other_cert,
            "pki holds another CA than the backup's",
        ),
        (
            "backup",
            &["keys/platform.key", "keys/platform.tmp"],
            &other_platform_and_tmp,
            "keys/platform.key is not the backup's platform key",
        ),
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
            "tpm-backup",
            &[],
            &|_| (),
            "holds its key in a file while the backup's cluster requires TPMs",
        ),
    ];
    // The node's identity in its directory, the rest in the controller's.
    let at = |f: &str| match f.starts_with("identity/") {
        true => a.join(f),
        false => common::ctl(&a).join(f),
    };
    for (file, touched, change, why) in cases {
        let saved: Vec<_> = touched
            .iter()
            .map(|f| (at(f), std::fs::read(at(f)).ok()))
            .collect();
        change(&a);
        let before = trees(&a);
        assert!(common::ctl(&a).join("store").is_dir() && a.join("node.json").is_file());
        refused(
            torngatd_with(
                &restore_args(&dir.path().join(file)),
                &a,
                &format!("{first}\nyes\n"),
            ),
            why,
        );
        assert!(trees(&a) == before, "{why}: nothing moved or written");
        assert!(
            !common::ctl(&a).join(REPLACED).exists(),
            "{why}: nothing set aside"
        );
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
    let before = trees(&a);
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
    assert!(trees(&a) == before, "answered no: nothing moved or written");
    assert!(
        !common::ctl(&a).join(REPLACED).exists(),
        "answered no: nothing set aside"
    );
    // Without logs: what the controller half says and what it logs come to the node half on two
    // pipes, so a log line of after the answer may be shown before the note, after `Type yes: `.
    let args = restore_args(&dir.path().join("backup"));
    let mut args: Vec<&str> = args.iter().map(String::as_str).collect();
    args.extend(["--admin-key", KEY.1.as_str()]);
    let input = format!("{first}\nyes\n");
    let o = torngatd_env(&args, &a, &input, &[("RUST_LOG", "off")]);
    let said = String::from_utf8(o.stderr).unwrap();
    assert!(
        said.contains("This node is one of the old controllers: the others must be off"),
        "{said}"
    );
    assert!(
        said.contains("The old store names another controller: k7 (member 7). On it, stop it"),
        "{said}"
    );
    // The answer is piped (no echoed newline): the note still starts its own line (Q518 a).
    assert!(
        said.contains("Type yes: \nThe old store names another controller"),
        "{said}"
    );
    assert_eq!(node_json(&a)["member"]["id"], json(2), "{said}");
}

/// A restore in place cut part-way converges when it is run again: cut after the node's copy was
/// set aside (its store and `section.json` moved, `node.json` as it was), after the restored
/// store was filled and before `node.json` was written, or between the CA's two files (only
/// `pki/ca.pem` there). The rerun finishes: `node.json` the
/// controller's, the node the restored store's voter with the backup's administrator key; the copies already
/// set aside stay, and the rerun sets aside what it finds as another one.
#[test]
fn a_restore_in_place_cut_part_way_converges_when_run_again() {
    let dir = tempfile::tempdir().unwrap();
    let first = controller_with_backup(dir.path(), "backup");
    let a = dir.path().join("a");
    let args = restore_args(&dir.path().join("backup"));
    let a2 = dir.path().join("a2");
    let a3 = dir.path().join("a3");
    // Each copy with its controller's directory (#144 step 1, S1-6).
    for copy in [&a2, &a3] {
        for (from, to) in [
            (a.clone(), copy.to_path_buf()),
            (common::ctl(&a), common::ctl(copy)),
        ] {
            let copied = Command::new("cp")
                .arg("-a")
                .arg(&from)
                .arg(&to)
                .status()
                .unwrap();
            assert!(copied.success());
        }
    }
    let converged = |d: &Path, copies: usize| {
        let cfg = node_json(d);
        assert_eq!(
            (&cfg["role"], &cfg["controller"], &cfg["member"]["id"]),
            (&json("controller"), &serde_json::Value::Null, &json(2))
        );
        assert_eq!(set_aside(d).len(), copies, "{:?}", set_aside(d));
        // The backup's key opens the API (`run` waits for a call made with it).
        let r = run(d);
        r.wait_node();
        let member = r.member();
        assert_eq!(
            (&member["id"], &member["state"]),
            (&json(2), &json("voter"))
        );
    };

    // Cut after the set-aside.
    let uid = std::fs::read_to_string(common::ctl(&a).join("store/cluster")).unwrap();
    let uid = uid.split_whitespace().nth(2).unwrap().to_owned();
    let cut = common::ctl(&a)
        .join(REPLACED)
        .join(format!("{uid}-20000101T000000Z"));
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
        if common::ctl(&a).join(d).exists() {
            std::fs::rename(common::ctl(&a).join(d), cut.join(d)).unwrap();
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
    let key = std::fs::read(common::ctl(&a3).join("pki/ca.key")).unwrap();
    std::fs::remove_file(common::ctl(&a3).join("pki/ca.key")).unwrap();
    ok(torngatd_with(&args, &a3, &format!("{first}\nyes\n")));
    assert!(
        std::fs::read(common::ctl(&a3).join("pki/ca.key")).unwrap() == key,
        "the backup's CA key"
    );
    converged(&a3, 1);
}

/// A restore on an empty directory refuses `--name` of another node the backup holds, before
/// anything is written, and takes the backup's controller's own name. A restore in place on a
/// plain node (here one that joined after the backup, whose key the backup does not know: restore
/// says it cannot prove its boot) makes it the controller, the backup's administrator key in force.
#[test]
fn a_restore_takes_no_other_node_s_name() {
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

    // n2 has no member record in that backup, so no address to keep: without one given the
    // restore is refused before anything is written, the node as it was (Q159).
    let node_json = std::fs::read(b.join("node.json")).unwrap();
    refused(
        torngatd_with(
            &restore_args(&dir.path().join("before-join")),
            &b,
            &format!("{first}\nyes\n"),
        ),
        "needs a peer address",
    );
    assert_eq!(std::fs::read(b.join("node.json")).unwrap(), node_json);
    assert!(!common::ctl(&b).join("store").exists(), "no store made");
    let o = torngatd_with(
        &[
            restore_args(&dir.path().join("before-join")),
            vec!["--peer-address".into(), "192.0.2.20".into()],
        ]
        .concat(),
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
    let r = run(&b);
    r.wait_node();
    assert_eq!(r.send(None, "GET", "/v1/platform/nodes", "").0, 401);
}

/// #144 step 1, S1-7a: the recovery code `new-recovery-code` makes crosses from its controller
/// half to its node half in its own frame only: printed once on standard output, and in nothing
/// either half writes on standard error, their logs at the debug level included.
#[test]
fn the_recovery_code_crosses_only_in_its_own_frame_and_is_never_logged() {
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
    let o = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(common::halves(&["new-recovery-code"]))
        .arg("--data")
        .arg(&a)
        .env("RUST_LOG", "debug")
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&o.stderr).to_lowercase();
    assert!(o.status.success(), "{err}");
    let out = String::from_utf8(o.stdout).unwrap();
    let made = code(&out);
    assert_eq!(out.matches(&made).count(), 1, "{out}");
    assert!(!err.is_empty(), "the logs were captured");
    let bare: String = made.chars().filter(|c| *c != '-').collect();
    for form in [made, bare] {
        assert!(
            !err.contains(&form.to_lowercase()),
            "the code is in the logs"
        );
    }
}
/// `torngatd run` on `data` (the child form), until its standard error holds `want` (30 s at most),
/// then `linger` longer: what it wrote, then it is stopped.
fn run_until_said(data: &Path, want: &str, linger: Duration) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["run", "--controller-child", "--data"])
        .arg(data)
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stderr = child.stderr.take().unwrap();
    let said = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let into = said.clone();
    std::thread::spawn(move || {
        let mut b = [0u8; 4096];
        while let Ok(n @ 1..) = stderr.read(&mut b) {
            into.lock().unwrap().extend_from_slice(&b[..n]);
        }
    });
    let text = || String::from_utf8_lossy(&said.lock().unwrap()).into_owned();
    let end = Instant::now() + Duration::from_secs(30);
    while !text().contains(want) && Instant::now() < end {
        if child.try_wait().unwrap().is_some() {
            std::thread::sleep(Duration::from_millis(200));
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    if text().contains(want) {
        std::thread::sleep(linger);
    }
    common::stop(&mut child);
    text()
}

/// O1 (#144 step 1, S1-7b): an `init` cut between its halves (the controller half done, the node
/// half killed before it wrote its certificates and `node.json`: here the files the node half
/// writes after the controller half's answer removed) leaves no node: `run` has nothing to start
/// and says so, and the next `init` refuses the partial setup and names the two directories to
/// remove (owner's decision S7-8 a); with both removed, `init` runs again.
#[test]
fn an_init_cut_between_its_halves_starts_nothing_and_says_so() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    ok(torngatd(&INIT_N1, &a, ""));
    for f in [
        "node.json",
        "identity/ca.pem",
        "identity/node.pem",
        "roles.json",
        "join-token",
    ] {
        std::fs::remove_file(a.join(f)).unwrap();
    }
    assert!(common::ctl(&a).join("store").is_dir() && a.join("identity/node.key").is_file());
    let said = run_until_said(&a, "run init or join first", Duration::ZERO);
    assert!(said.contains("run init or join first"), "{said}");
    let o = torngatd(&INIT_N1, &a, "");
    let e = String::from_utf8(o.stderr).unwrap();
    assert!(
        !o.status.success()
            && e.contains("holds a partial setup")
            && e.contains(&a.display().to_string())
            && e.contains(&common::ctl(&a).display().to_string()),
        "{e}"
    );
    std::fs::remove_dir_all(&a).unwrap();
    std::fs::remove_dir_all(common::ctl(&a)).unwrap();
    ok(torngatd(&INIT_N1, &a, ""));
}

/// O2a (#144 step 1, S1-7b; M2): a restore in place cut between its halves (the controller half
/// done, a new store of a new cluster uid, the node half killed before `node.json`: here
/// `node.json` put back as it was) leaves `node.json` naming the old cluster: the controller
/// program refuses that store, its cluster check, before it opens it; `restore` run again sets
/// the half-restored store aside and finishes.
#[test]
fn a_restore_in_place_cut_between_its_halves_refuses_to_start_and_is_redone() {
    let dir = tempfile::tempdir().unwrap();
    let first = controller_with_backup(dir.path(), "backup");
    let a = dir.path().join("a");
    let args = restore_args(&dir.path().join("backup"));
    let before = std::fs::read(a.join("node.json")).unwrap();
    ok(torngatd_with(&args, &a, &format!("{first}\nyes\n")));
    write_private(&a.join("node.json"), &before);
    let said = run_until_said(&a, "not of this node's cluster", Duration::ZERO);
    assert!(said.contains("not of this node's cluster"), "{said}");
    ok(torngatd_with(&args, &a, &format!("{first}\nyes\n")));
    let cfg = node_json(&a);
    assert_eq!(
        (&cfg["role"], &cfg["member"]["id"]),
        (&json("controller"), &json(2))
    );
    assert_eq!(set_aside(&a).len(), 2, "{:?}", set_aside(&a));
    let r = run(&a);
    r.wait_node();
    assert_eq!(r.member()["state"], "voter");
}

/// #144 step 1, S1-7b: the recovery code `init` makes crosses from its controller half in its own
/// frame and is printed once on standard output; the code typed for `restore` crosses to its
/// controller half in its own frame; neither is in anything either half writes on standard
/// error, their logs at the debug level included.
#[test]
fn the_recovery_code_of_init_and_restore_is_never_logged() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    let debug = |args: &[&str], data: &Path, input: &str| {
        let mut c = Command::new(env!("CARGO_BIN_EXE_torngatd"))
            .args(common::halves(args))
            .args(["--admin-key", KEY.1.as_str()])
            .arg("--data")
            .arg(data)
            .env("RUST_LOG", "debug")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let _ = c.stdin.take().unwrap().write_all(input.as_bytes());
        c.wait_with_output().unwrap()
    };
    let o = debug(&INIT_N1, &a, "");
    let err = String::from_utf8_lossy(&o.stderr).to_lowercase();
    assert!(o.status.success(), "{err}");
    let out = String::from_utf8(o.stdout).unwrap();
    let made = code(&out);
    assert_eq!(out.matches(&made).count(), 1, "{out}");
    let bare = |c: &str| c.chars().filter(|c| *c != '-').collect::<String>();
    for form in [made.clone(), bare(&made)] {
        assert!(
            !err.contains(&form.to_lowercase()),
            "init: the code in the logs"
        );
    }
    let r = run(&a);
    r.wait_node();
    let file = dir.path().join("backup");
    std::fs::write(&file, r.backup()).unwrap();
    drop(r);
    let args = restore_args(&file);
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let o = debug(&args, &dir.path().join("b"), &format!("{made}\nyes\n"));
    let err = String::from_utf8_lossy(&o.stderr).to_lowercase();
    assert!(o.status.success(), "{err}");
    assert!(
        err.contains("debug"),
        "the logs at the debug level were captured"
    );
    let out = String::from_utf8(o.stdout).unwrap();
    for form in [made.clone(), bare(&made)] {
        let form = form.to_lowercase();
        assert!(!err.contains(&form), "restore: the code in the logs");
        assert!(
            !out.to_lowercase().contains(&form),
            "restore: the code shown"
        );
    }
}

/// #144 step 1, S1-7b (Q16 a), the child form: a controller program that refuses to start because a
/// recovery of the store was cut short ends with its own exit status (78), and the agent relays it
/// as `recovery_cut_short` (the node's status), logged once while the program is started again
/// every 2 s. (Through systemd the agent reads the unit's `ExecMainStatus`: not covered here.)
#[test]
fn a_recovery_cut_short_is_relayed_from_the_program_s_exit_status() {
    let dir = tempfile::tempdir().unwrap();
    let a = dir.path().join("a");
    ok(torngatd(&INIT_N1, &a, ""));
    let cluster = node_json(&a)["member"]["cluster"]
        .as_str()
        .unwrap()
        .to_owned();
    std::fs::write(
        common::ctl(&a).join("recover.json"),
        format!(
            r#"{{"phase":"forced","version":1,"cluster":"{cluster}","id":1,"forced":{{"term":9,"leader":1,"index":99}}}}"#
        ),
    )
    .unwrap();
    let o = Command::new(env!("CARGO_BIN_EXE_torngatd"))
        .args(["controller", "--socket", "/nonexistent", "--data"])
        .arg(common::ctl(&a))
        .stdin(Stdio::null())
        .output()
        .unwrap();
    let e = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(78), "{e}");
    assert!(e.contains("was cut short"), "{e}");
    let relayed = "the controller program refuses to start";
    // Two looks of the agent (every 5 s) and several starts of the program after the first word.
    let said = run_until_said(&a, relayed, Duration::from_secs(12));
    assert!(said.contains("recovery_cut_short"), "{said}");
    assert_eq!(said.matches(relayed).count(), 1, "{said}");
}

//! Runs the real `torngat` binary against the real API server and a real single-node store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::path::Path;
use std::process::Command;

use serde_json::{Value, json};
use torngat_apiserver::{Listener, testing};
use torngat_store::{Key, Precondition};

#[path = "cli/group.rs"]
mod group;
#[path = "cli/operation.rs"]
mod operation;
#[path = "cli/service_account.rs"]
mod service_account;
#[path = "cli/session.rs"]
mod session;
#[path = "cli/upload.rs"]
mod upload;
#[path = "cli/user.rs"]
mod user;

/// The file, in the test's directory, of the CA that [`Env`]'s API is verified against.
const CA: &str = "cluster-ca.pem";

/// What a command says first of a change in the organization `acme`, with the key of [`command`].
const IN_ACME: &str =
    "organization: acme (key in the file given to --key-file or TORNGAT_KEY_FILE)\n";

struct Out {
    code: i32,
    stdout: String,
    stderr: String,
}

impl Out {
    fn json(&self) -> Value {
        serde_json::from_str(&self.stdout).unwrap_or_else(|_| panic!("not JSON: {}", self.stdout))
    }
}

struct Env {
    api: String,
    store: torngat_store::Store,
    dir: tempfile::TempDir,
    /// The API's certificate chain and key (PEM), for another server of the same API
    /// ([`both_names`]).
    api_tls: (String, String),
    /// The cluster CA, for other certificates of the same cluster.
    ca: torngat_pki::Ca,
}

/// A certificate of `ca` for the names of both of the API's sides, which no controller has: most
/// tests here say nothing of the sides, and give one server as `--api` and as `--platform-api`.
/// Those of the names use the cluster's own certificates
/// (`the_cli_refuses_api_torngat_on_the_platform_address`). Its chain and key (PEM).
fn both_names(ca: &torngat_pki::Ca) -> (String, String) {
    let ca_key = rcgen::KeyPair::from_pem(&ca.key_pem()).unwrap();
    let issuer = rcgen::Issuer::from_ca_cert_pem(ca.cert_pem(), ca_key).unwrap();
    let key = rcgen::KeyPair::generate().unwrap();
    let names = [torngat_pki::API_NAME, torngat_pki::PLATFORM_NAME].map(str::to_owned);
    let mut leaf = rcgen::CertificateParams::new(names).unwrap();
    leaf.extended_key_usages = vec![rcgen::ExtendedKeyUsagePurpose::ServerAuth];
    let chain = leaf.signed_by(&key, &issuer).unwrap().pem() + ca.cert_pem();
    (chain, key.serialize_pem())
}

impl Env {
    /// The API as the controller serves it on loopback: TLS, with a certificate from a
    /// new cluster CA, whose certificate is in [`CA`]; both sides on one address ([`both_names`]).
    async fn new() -> Env {
        let dir = tempfile::TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        let ca = torngat_pki::Ca::generate().unwrap();
        std::fs::write(dir.path().join(CA), ca.cert_pem()).unwrap();
        // As `torngatd init` prints it, for `torngat ca download`.
        std::fs::write(dir.path().join("ca-fingerprint"), ca.hash().to_string()).unwrap();
        let api_tls = both_names(&ca);
        let api = serve_api(
            testing::state(&store, dir.path()),
            Listener::Loopback,
            api_tls.0.as_bytes(),
            api_tls.1.as_bytes(),
        )
        .await;
        // The administrator's key file, and one of a key the cluster does not hold.
        write_private(&dir.path().join("key"), testing::admin_key().0.as_bytes());
        let (other, _) = torngat_pki::admin::new_admin_key("other").unwrap();
        write_private(&dir.path().join("other-key"), other.as_bytes());
        // As the controller does.
        let node = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": N1_UID},
            "spec": {"roles": ["compute"]}, "status": {}});
        store
            .put(
                Key::new("platform", ["nodes", "n1"]).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::Absent,
            )
            .await
            .unwrap();
        Env {
            api,
            store,
            dir,
            api_tls,
            ca,
        }
    }

    async fn run(&self, args: &[&str]) -> Out {
        self.exec(args, "key", &self.api).await
    }

    /// Runs the binary, set up through the environment, with the CA of [`Env`]'s API.
    async fn exec(&self, args: &[&str], key_file: &str, api: &str) -> Out {
        self.exec_ca(args, key_file, api, Some(&self.dir.path().join(CA)))
            .await
    }

    /// [`Env::exec`] with the CA file `ca` in the environment, or none (the default).
    async fn exec_ca(&self, args: &[&str], key_file: &str, api: &str, ca: Option<&Path>) -> Out {
        exec_in(self.dir.path(), args, key_file, [api, api], ca).await
    }

    async fn ok(&self, args: &[&str]) -> Out {
        let o = self.run(args).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        o
    }

    /// Makes the organization `org`, whose super admin opens: it can record an identity provider.
    async fn org_with_account(&self, org: &str) {
        self.ok(&["org", "create", org]).await;
        testing::open_super_admin(&self.store, org).await;
    }
}

/// Runs the binary in the directory `dir` (its key file `key_file`, HOME under it), set up
/// through the environment, against the customers' API and the operators' at `apis`, with the CA
/// file `ca` or none (the default).
async fn exec_in(
    dir: &Path,
    args: &[&str],
    key_file: &str,
    apis: [&str; 2],
    ca: Option<&Path>,
) -> Out {
    output(command(dir, args, key_file, apis, ca)).await
}

/// The command of [`exec_in`], not run yet.
fn command(
    dir: &Path,
    args: &[&str],
    key_file: &str,
    apis: [&str; 2],
    ca: Option<&Path>,
) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_torngat"));
    // HOME is the test's: no file of the user's (`~/.config/torngat/ca.pem`) is a default.
    // In the test's directory: a path given as a relative one lands there, never in the tree.
    cmd.args(args)
        .current_dir(dir)
        .env("TORNGAT_API", apis[0])
        .env("TORNGAT_PLATFORM_API", apis[1])
        // Relative to the test's directory, or any text (a key pasted there by mistake).
        .env("TORNGAT_KEY_FILE", key_file)
        .env("HOME", dir.join("home"))
        // No program is found, so that no `torngat login` of a test opens the real browser. A test that is of the
        // browser puts its own program there.
        .env("PATH", dir.join("no-programs"))
        .env_remove("TORNGAT_SESSION")
        .env_remove("TORNGAT_PROJECT");
    match ca {
        Some(ca) => cmd.env("TORNGAT_CA_FILE", ca),
        None => cmd.env_remove("TORNGAT_CA_FILE"),
    };
    cmd
}

/// Runs `cmd` to its end.
async fn output(mut cmd: Command) -> Out {
    let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
        .await
        .unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn cli_against_the_api() {
    let e = Env::new().await;

    // Nodes.
    let o = e.ok(&["node", "list"]).await;
    assert!(o.stdout.starts_with("NAME"), "{}", o.stdout);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    let o = e.ok(&["node", "get", "n1"]).await;
    assert_eq!(o.json()["metadata"]["name"], "n1");
    let o = e.run(&["node", "get", "nope"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.starts_with("error: NOT_FOUND"), "{}", o.stderr);

    // Roles: replaced as given (duplicates once), `none` removes them, unknown names are refused.
    // (Not `controller`: it makes the node a member of the store, whose checks this node, not
    // enrolled, would not pass.)
    for (arg, want) in [
        ("gateway,compute,compute", json!(["compute", "gateway"])),
        ("storage", json!(["storage"])),
        ("none", json!([])),
    ] {
        e.ok(&["node", "set-roles", "n1", arg]).await;
        let o = e.ok(&["node", "get", "n1"]).await;
        assert_eq!(o.json()["spec"]["roles"], want, "{arg}");
    }
    let o = e.ok(&["node", "list"]).await;
    assert!(o.stdout.contains("ROLES"), "{}", o.stdout);
    for bad in ["worker", "compute,", "Compute", ""] {
        let o = e.run(&["node", "set-roles", "n1", bad]).await;
        assert_ne!(o.code, 0, "{bad:?}");
    }
    let o = e.run(&["node", "set-roles", "nope", "compute"]).await;
    assert!(o.stderr.starts_with("error: NOT_FOUND"), "{}", o.stderr);
    let o = e.ok(&["node", "get", "n1"]).await;
    assert_eq!(o.json()["spec"]["roles"], json!([]));

    // The target host version: set, shown beside the running one, cleared with `none`; bad
    // syntax and unknown nodes are refused, and the roles stay as they were.
    e.ok(&["node", "set-host-version", "n1", "2026.2.0"]).await;
    let o = e.ok(&["node", "get", "n1"]).await;
    assert_eq!(o.json()["spec"]["host_version"], "2026.2.0");
    let o = e.ok(&["node", "list"]).await;
    assert!(o.stdout.contains("TARGET"), "{}", o.stdout);
    assert!(o.stdout.contains("2026.2.0"), "{}", o.stdout);
    for bad in ["2026.1", "v2026.2.0", "2026.01.0", "None", ""] {
        let o = e.run(&["node", "set-host-version", "n1", bad]).await;
        assert_ne!(o.code, 0, "{bad:?}");
    }
    let o = e
        .run(&["node", "set-host-version", "nope", "2026.2.0"])
        .await;
    assert!(o.stderr.starts_with("error: NOT_FOUND"), "{}", o.stderr);
    let o = e.ok(&["node", "get", "n1"]).await;
    assert_eq!(o.json()["spec"]["host_version"], "2026.2.0");
    assert_eq!(o.json()["spec"]["roles"], json!([]));
    // Roles keep the target; the target keeps the roles.
    e.ok(&["node", "set-roles", "n1", "storage"]).await;
    e.ok(&["node", "set-roles", "n1", "none"]).await;
    let o = e.ok(&["node", "get", "n1"]).await;
    assert_eq!(o.json()["spec"]["host_version"], "2026.2.0");
    e.ok(&["node", "set-host-version", "n1", "none"]).await;
    let o = e.ok(&["node", "get", "n1"]).await;
    assert!(o.json()["spec"].get("host_version").is_none());

    // Pools and volume types.
    e.ok(&[
        "pool", "create", "n1-data", "--node", "n1", "--driver", "lvm", "--source", "data",
    ])
    .await;
    let o = e.ok(&["pool", "list"]).await;
    assert!(
        o.stdout.contains("n1-data") && o.stdout.contains("lvm"),
        "{}",
        o.stdout
    );
    let o = e.ok(&["pool", "get", "n1-data"]).await;
    assert_eq!(o.json()["spec"]["source"], "data");
    e.ok(&["volume-type", "create", "fast", "--pool", "n1-data"])
        .await;
    let o = e.ok(&["volume-type", "get", "fast"]).await;
    assert_eq!(o.json()["spec"]["pools"], json!(["n1-data"]));

    // A node with a pool is not deleted.
    let o = e.run(&["node", "delete", "n1"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("storage pools"), "{}", o.stderr);

    // Volumes.
    testing::write_project(&e.store, "acme", "web").await;
    let p = ["--project", "acme/web"];
    let run = |rest: &[&'static str]| {
        let mut v: Vec<&str> = p.to_vec();
        v.extend_from_slice(rest);
        v
    };
    e.ok(&run(&[
        "volume",
        "create",
        "data-1",
        "--type",
        "fast",
        "--size-gib",
        "1",
    ]))
    .await;
    e.ok(&run(&["volume", "resize", "data-1", "--size-gib", "2"]))
        .await;
    let o = e.ok(&run(&["volume", "get", "data-1"])).await;
    assert_eq!(o.json()["spec"]["size_gib"], 2);
    let o = e.ok(&run(&["volume", "list", "-o", "json"])).await;
    let list = o.json();
    assert_eq!(list.as_array().unwrap().len(), 1);
    assert_eq!(list[0]["metadata"]["name"], "data-1");
    let o = e.ok(&run(&["volume", "list"])).await;
    assert!(
        o.stdout.contains("data-1") && o.stdout.contains("fast"),
        "{}",
        o.stdout
    );
    e.ok(&run(&["volume", "delete", "data-1"])).await;
    let o = e.ok(&run(&["volume", "list", "-o", "json"])).await;
    // Deleted at once, or marked for deletion until the node lets go of it.
    assert!(
        o.json()
            .as_array()
            .unwrap()
            .iter()
            .all(|v| !v["metadata"]["delete_time"].is_null()),
        "{}",
        o.stdout
    );

    // Instances.
    e.ok(&run(&[
        "instance",
        "create",
        "vm",
        "--vcpus",
        "1",
        "--memory-mib",
        "512",
        "--stopped",
    ]))
    .await;
    let spec = |o: Out| o.json()["spec"]["power_state"].clone();
    assert_eq!(
        spec(e.ok(&run(&["instance", "get", "vm"])).await),
        "stopped"
    );
    // Its create is done once the platform says so, which nothing does here.
    let key = ["orgs", "acme", "projects", "web", "instances", "vm"];
    let key = Key::new("compute", key).unwrap();
    let stored = e.store.get(&key).await.unwrap().unwrap().value;
    let mut stored: Value = serde_json::from_slice(&stored).unwrap();
    let status = stored["status"].as_object_mut().unwrap();
    status.remove("pending_operation");
    let stored = stored.to_string().into_bytes();
    let put = e.store.put(key, stored, Precondition::None);
    put.await.unwrap();
    // Asked, not granted: it is wanted stopped until the platform starts it.
    let start = e.ok(&run(&["instance", "start", "vm"])).await.json();
    assert_eq!(
        (&start["verb"], &start["done"]),
        (&json!("start"), &json!(false))
    );
    assert_eq!(
        spec(e.ok(&run(&["instance", "get", "vm"])).await),
        "stopped"
    );
    let stop = e.ok(&run(&["instance", "stop", "vm"])).await.json();
    assert_eq!(stop["verb"], "stop");
    // The start that it took the place of failed, and so does the wait for it.
    let id = start["id"].as_str().unwrap();
    let o = e.run(&["operation", "wait", id, p[0], p[1]]).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    let why = "failed: CANCELLED: the instance was stopped";
    assert!(o.stderr.contains(why), "{}", o.stderr);
    assert_eq!(
        spec(e.ok(&run(&["instance", "get", "vm"])).await),
        "stopped"
    );
    let o = e.ok(&run(&["instance", "list"])).await;
    assert!(
        o.stdout.contains("vm") && o.stdout.contains("512"),
        "{}",
        o.stdout
    );
    // No node: removed at once, and the answer says so.
    let o = e.ok(&run(&["instance", "delete", "vm"])).await;
    assert!(
        o.stdout
            .starts_with("instance vm removed at once (operation "),
        "{}",
        o.stdout
    );

    // `compute` is not taken away while an instance is on the node.
    e.ok(&run(&[
        "instance",
        "create",
        "onnode",
        "--vcpus",
        "1",
        "--memory-mib",
        "512",
    ]))
    .await;
    let key = Key::new(
        "compute",
        ["orgs", "acme", "projects", "web", "instances", "onnode"],
    )
    .unwrap();
    let cur = e.store.get(&key).await.unwrap();
    let cur = cur.unwrap_or_else(|| panic!("instance key"));
    let mut v: Value = serde_json::from_slice(&cur.value).unwrap();
    v["status"]["node"] = json!("n1");
    v["status"]["node_uid"] = json!(N1_UID);
    e.store
        .put(
            key,
            serde_json::to_vec(&v).unwrap(),
            Precondition::Revision(cur.revision),
        )
        .await
        .unwrap();
    // Which node it is on is the operator's to read: every project's, or --project's.
    let o = e.ok(&run(&["instance", "list"])).await;
    let (head, _) = o.stdout.split_once('\n').unwrap();
    assert_eq!(
        head.split_whitespace().collect::<Vec<_>>(),
        ["NAME", "PHASE", "VCPUS", "MEMORY", "MIB"]
    );
    for args in [
        &["placement", "instances", "--node", "n1"][..],
        &run(&["placement", "instances", "--node", "n1"]),
    ] {
        let o = e.ok(args).await;
        let rows: Vec<Vec<_>> = o
            .stdout
            .lines()
            .map(|l| l.split_whitespace().collect())
            .collect();
        assert_eq!(rows[0], ["PROJECT", "NAME", "PHASE", "NODE"]);
        assert_eq!(rows[1..], [["acme/web", "onnode", "pending", "n1"]]);
    }
    let o = e
        .ok(&["placement", "instances", "--node", "n2", "-o", "json"])
        .await;
    assert_eq!(o.stdout.trim(), "[]");
    let o = e.ok(&["placement", "volumes"]).await;
    assert!(
        o.stdout.starts_with("PROJECT") && o.stdout.contains("POOL"),
        "{}",
        o.stdout
    );
    e.ok(&["node", "set-roles", "n1", "compute"]).await;
    // Taken away also while an instance is on the node (owner's decision Q28 a, #240 RR-6): its
    // removal opens and names the instance; its force waits `--wait`, asked with the typed
    // confirmation, and is cancelled; given back, the removal is cancelled.
    e.ok(&["node", "set-roles", "n1", "storage"]).await;
    let o = e.ok(&["node", "removals"]).await;
    assert!(
        o.stderr.contains(
            "removal 2 of compute (n1): 1 instance(s) hold the node: acme/web/onnode (no disk)"
        ),
        "{}",
        o.stderr
    );
    let force = ["node", "force-remove", "n1", "compute", "--wait", "30m"];
    let o = e.run(&[&force[..], &["--confirm", "n2"]].concat()).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("not confirmed"), "{}", o.stderr);
    assert!(
        o.stderr
            .contains("acme/web/onnode: stopped, then restarts on another node"),
        "{}",
        o.stderr
    );
    let o = e
        .run(&[
            "node",
            "force-remove",
            "n1",
            "compute",
            "--wait",
            "25h",
            "--confirm",
            "n1",
        ])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("a wait of at most 24h"), "{}", o.stderr);
    let o = e.ok(&[&force[..], &["--confirm", "n1"]].concat()).await;
    assert!(
        o.stdout
            .contains("removal 2 of compute (n1): force due at "),
        "{}",
        o.stdout
    );
    let o = e.run(&["node", "set-roles", "n1", "compute,storage"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("cancel the force first"), "{}", o.stderr);
    let o = e.ok(&["node", "cancel-force-remove", "n1"]).await;
    assert!(o.stdout.contains("force cancelled"), "{}", o.stdout);
    e.ok(&["node", "set-roles", "n1", "compute,storage"]).await;
    // On a node: it stays, `deleting`, until its node has stopped it.
    let o = e.ok(&run(&["instance", "delete", "onnode"])).await;
    assert!(
        o.stdout
            .starts_with("instance onnode is being deleted (operation "),
        "{}",
        o.stdout
    );
    let (_, follow) = o.stdout.trim_end().split_once("torngat ").unwrap();
    assert!(follow.starts_with("operation wait "), "{follow}");
    let mut follow: Vec<_> = follow.split(' ').collect();
    follow.extend(["--timeout", "0", "-o", "json"]);
    let o = e.run(&follow).await;
    assert_eq!(o.code, 3, "{follow:?}: {}", o.stderr);
    assert_eq!(o.json()["done"], false, "{follow:?}: {}", o.stdout);
    let o = e.ok(&run(&["instance", "get", "onnode"])).await;
    assert_eq!(o.json()["status"]["phase"], "deleting");
    let o = e.ok(&run(&["instance", "list"])).await;
    assert!(
        o.stdout.contains("onnode") && o.stdout.contains("deleting"),
        "{}",
        o.stdout
    );
    let o = e
        .ok(&run(&["instance", "delete", "onnode", "-o", "json"]))
        .await;
    assert_eq!(o.json()["done"], false, "{}", o.stdout);

    // Raw calls.
    let o = e.ok(&["api", "GET", "/v1/platform/nodes"]).await;
    assert_eq!(o.json()["items"][0]["metadata"]["name"], "n1");

    // A key the cluster does not hold, a missing project, a refused API address.
    let o = e.exec(&["node", "list"], "other-key", &e.api).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("UNAUTHENTICATED"), "{}", o.stderr);
    let o = e.run(&["volume", "list"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--project"), "{}", o.stderr);
    // No plain HTTP, also to the API's own loopback address (which it once took).
    for api in [
        e.api.replace("https://", "http://"),
        "http://10.1.2.3:8080".into(),
    ] {
        let o = e.exec(&["node", "list"], "key", &api).await;
        assert_eq!(o.code, 1, "{api}");
        assert!(o.stderr.contains("https://"), "{api}: {}", o.stderr);
    }
}

/// A page that ends at its bytes has fewer objects than the CLI asks for, and is not the last: the
/// list goes on by its token, and shows every object once.
#[tokio::test(flavor = "multi_thread")]
async fn a_list_goes_on_after_a_page_that_is_short() {
    let e = Env::new().await;
    let mut want = vec!["n1".to_owned()];
    for i in 0..12 {
        let name = format!("o{i:02}");
        let node = json!({"metadata": {"name": name, "scope": {"kind": "platform"},
                "uid": N1_UID, "labels": {"large": "x".repeat(900 << 10)}},
            "spec": {"roles": ["compute"]}, "status": {}});
        let key = Key::new("platform", ["nodes", &name]).unwrap();
        let value = serde_json::to_vec(&node).unwrap();
        let put = e.store.put(key, value, Precondition::Absent);
        put.await.unwrap();
        want.push(name);
    }
    let first = e.ok(&["api", "GET", "/v1/platform/nodes"]).await.json();
    assert!(first["items"].as_array().unwrap().len() < want.len());
    let listed = e.ok(&["node", "list", "-o", "json"]).await.json();
    let listed = listed.as_array().or(listed["items"].as_array()).unwrap();
    let names = listed
        .iter()
        .map(|n| n["metadata"]["name"].as_str().unwrap());
    assert_eq!(names.collect::<Vec<_>>(), want);
    e.store.shutdown().await.unwrap();
}

/// The constraints of an organization are shown and changed: those not given are kept, or taken away with
/// `--replace`, which also sets them again when what is stored cannot be read.
#[tokio::test(flavor = "multi_thread")]
async fn the_limits_of_an_organization_against_the_api() {
    let e = Env::new().await;
    testing::write_project(&e.store, "acme", "web").await;
    let set = |more: &[&'static str]| [&["org", "constraints", "set", "acme"], more].concat();
    let show = ["org", "constraints", "show", "acme"];
    let limits = |vcpus, gib, images, external| {
        json!({
            "compute": {
                "project_images": images,
                "max_instance": {"vcpus": vcpus, "memory_mib": null},
            },
            "storage": {"max_volume_gib": gib},
            "network": {"external_networks": external},
        })
    };
    let none = limits(json!(null), json!(null), "any", true);
    assert_eq!(e.ok(&show).await.json()["spec"], none);
    for (given, want) in [
        (
            &["--max-vcpus", "8", "--external-networks", "false"][..],
            limits(json!(8), json!(null), "any", false),
        ),
        (
            &[
                "--max-volume-gib",
                "100",
                "--project-images",
                "uploads_only",
            ],
            limits(json!(8), json!(100), "uploads_only", false),
        ),
        (
            &["--max-vcpus", "none"],
            limits(json!(null), json!(100), "uploads_only", false),
        ),
        (
            &["--max-volume-gib", "5", "--replace"],
            limits(json!(null), json!(5), "any", true),
        ),
    ] {
        assert_eq!(e.ok(&set(given)).await.json()["spec"], want, "{given:?}");
        assert_eq!(e.ok(&show).await.json()["spec"], want, "{given:?}");
    }
    for bad in [
        &[][..],
        &["--max-vcpus", "many"],
        &["--max-vcpus", "-1"],
        &["--project-images", "mine"],
        &["--external-networks"],
    ] {
        assert_eq!(e.run(&set(bad)).await.code, 2, "{bad:?}");
    }
    let o = e.run(&set(&["--max-vcpus", "0"])).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("INVALID_ARGUMENT"), "{}", o.stderr);
    let key = Key::new("iam", ["orgs", "acme", "constraints"]).unwrap();
    let damaged = e.store.put(key, b"{}".to_vec(), Precondition::None);
    damaged.await.unwrap();
    assert_eq!(e.ok(&show).await.json()["unreadable"], true);
    let o = e.run(&set(&["--max-vcpus", "8"])).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--replace"), "{}", o.stderr);
    // Nothing was made: it is not said that it may have been.
    let create = "--project acme/web instance create vm --vcpus 1 --memory-mib 64";
    let o = e.run(&create.split(' ').collect::<Vec<_>>()).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("UNAVAILABLE"), "{}", o.stderr);
    assert!(o.stderr.contains("nothing was made"), "{}", o.stderr);
    assert!(!o.stderr.contains("may have been made"), "{}", o.stderr);
    let o = e.ok(&set(&["--max-vcpus", "8", "--replace"])).await;
    assert_eq!(o.json()["spec"], limits(json!(8), json!(null), "any", true));
    let create = "--project acme/web instance create vm --vcpus 9 --memory-mib 64";
    let o = e.run(&create.split(' ').collect::<Vec<_>>()).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    let why = "CONSTRAINT_VIOLATED: spec.vcpus is 9: orgs/acme allows at most 8";
    assert!(o.stderr.contains(why), "{}", o.stderr);
}

/// Limits that somebody else changed after they were read are not written over: the answer is the
/// `409`, and the change is not sent again.
#[tokio::test(flavor = "multi_thread")]
async fn limits_changed_meanwhile_are_not_written_over() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let e = Env::new().await;
    testing::write_project(&e.store, "acme", "web").await;
    let set = ["org", "constraints", "set", "acme", "--max-vcpus"];
    e.ok(&[&set[..], &["8"]].concat()).await;
    let puts = std::sync::Arc::new(AtomicUsize::new(0));
    let (store, sent) = (e.store.clone(), puts.clone());
    let app = testing::both_sides(testing::state(&e.store, e.dir.path())).layer(
        axum::middleware::from_fn(
            move |req: axum::extract::Request, next: axum::middleware::Next| {
                let (store, sent) = (store.clone(), sent.clone());
                async move {
                    if req.method() == "PUT" {
                        sent.fetch_add(1, Ordering::SeqCst);
                        // The same limits, set again: a new etag.
                        let key = Key::new("iam", ["orgs", "acme", "constraints"]).unwrap();
                        let now = store.get(&key).await.unwrap().unwrap();
                        let again = store.put(key, now.value.clone(), Precondition::None);
                        again.await.unwrap();
                    }
                    next.run(req).await
                }
            },
        ),
    );
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let api = serve_app(app, Listener::Loopback, chain, key).await;
    // Another address is there to go on to.
    let both = format!("{api},{}", e.api);
    let o = e.exec(&[&set[..], &["9"]].concat(), "key", &both).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("ABORTED"), "{}", o.stderr);
    assert_eq!(puts.load(Ordering::SeqCst), 1, "sent once");
    let kept = e.ok(&["org", "constraints", "show", "acme"]).await.json();
    assert_eq!(kept["spec"]["compute"]["max_instance"]["vcpus"], 8);
}

/// Organizations and projects are made, listed, shown and changed; a create sent again with its
/// request id answers the same organization, and a change keeps the text that was not given.
#[tokio::test(flavor = "multi_thread")]
async fn organizations_and_projects_against_the_api() {
    let e = Env::new().await;
    let id = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";
    let create = [
        "org",
        "create",
        "acme",
        "--display-name",
        "Acme Inc.",
        "--request-id",
        id,
    ];
    let made = e.ok(&create).await.json();
    assert_eq!(e.ok(&create).await.json(), made);
    let uid = made["metadata"]["uid"].as_str().unwrap();
    let o = e.run(&["org", "create", "acme"]).await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr
            .contains("ALREADY_EXISTS: orgs/acme already exists"),
        "{}",
        o.stderr
    );
    for bad in ["a&b", &id[1..], &id.replace('-', "0"), &format!("{id}&a")] {
        let o = e.run(&["org", "create", "x", "--request-id", bad]).await;
        assert_eq!(o.code, 2, "{bad}: {}", o.stderr);
    }
    let text = ["org", "update", "acme", "--description", "since 1949"];
    let changed = e.ok(&text).await.json();
    let spec = json!({"display_name": "Acme Inc.", "description": "since 1949"});
    assert_eq!(changed["spec"], spec);
    let o = e.run(&["org", "update", "acme"]).await;
    assert!(o.stderr.contains("--display-name"), "{}", o.stderr);
    let web = |lasts| ["org", "update", "acme", "--web-session", lasts];
    let longer = e.ok(&web("28800")).await.json();
    assert_eq!(longer["spec"]["web_session_seconds"], 28_800);
    assert_eq!(longer["spec"]["description"], "since 1949");
    let o = e.run(&web("60")).await;
    assert!(o.stderr.contains("web_session_seconds"), "{}", o.stderr);
    assert_eq!(e.run(&web("8h")).await.code, 2);
    let changed = e.ok(&web("unset")).await.json();
    assert_eq!(changed["spec"], spec);
    let both = [&web("28800")[..], &["--cli-session", "900"]].concat();
    let both = e.ok(&both).await.json();
    assert_eq!(both["spec"]["web_session_seconds"], 28_800);
    assert_eq!(both["spec"]["cli_session_seconds"], 900);
    let cli = |lasts| ["org", "update", "acme", "--cli-session", lasts];
    let o = e.run(&cli("60")).await;
    assert!(o.stderr.contains("cli_session_seconds"), "{}", o.stderr);
    let one = e.ok(&cli("unset")).await.json();
    assert_eq!(one["spec"].get("cli_session_seconds"), None);
    assert_eq!(one["spec"]["web_session_seconds"], 28_800);
    let changed = e.ok(&web("unset")).await.json();
    assert_eq!(changed["spec"], spec);
    // The operator's `show` has the cell, which an answer to the organization's own does not.
    let mut shown = e.ok(&["org", "show", "acme"]).await.json();
    let cell = shown["metadata"].as_object_mut().unwrap().remove("cell");
    assert_eq!(cell, Some(json!("c0")));
    assert_eq!(shown, changed);
    let want = format!(
        "NAME  UID{}PHASE   DISPLAY NAME\nacme  {uid}  active  Acme Inc.\n",
        " ".repeat(35)
    );
    assert_eq!(e.ok(&["org", "list"]).await.stdout, want);

    let o = e.run(&["project", "create", "none/web"]).await;
    assert!(
        o.stderr.contains("NOT_FOUND: orgs/none not found"),
        "{}",
        o.stderr
    );
    let made = e.ok(&["project", "create", "acme/web"]).await.json();
    assert_eq!(made["status"]["phase"], "active");
    let text = ["project", "update", "acme/web", "--display-name", "Website"];
    let changed = e.ok(&text).await.json();
    assert_eq!(changed["spec"]["display_name"], "Website");
    let o = e.ok(&["project", "get", "acme/web"]).await.json();
    assert_eq!(o["metadata"], changed["metadata"]);
    let o = e
        .ok(&["project", "list", "--org", "acme", "-o", "json"])
        .await;
    assert_eq!(o.json(), json!([changed]));
    for bad in ["acme", "acme/web/x", "Acme/web", "acme/"] {
        let o = e.run(&["project", "show", bad]).await;
        assert_eq!(o.code, 2, "{bad}: {}", o.stderr);
    }

    // Deleted from the inside out; a project by its uid, read when it is not given.
    let o = e.run(&["org", "delete", "acme", "--confirm", "acme"]).await;
    let why = "FAILED_PRECONDITION: orgs/acme is not empty, delete what is in it first: projects";
    assert!(o.stderr.contains(why), "{}", o.stderr);
    let uid = changed["metadata"]["uid"].as_str().unwrap();
    let by_uid = |uid| ["project", "delete", "acme/web", "--uid", uid];
    for (uid, code) in [(id, 1), ("x&etag=y", 2)] {
        let o = e.run(&by_uid(uid)).await;
        assert_eq!(o.code, code, "{uid}: {}", o.stderr);
    }
    let by_name = ["project", "delete", "acme/web"];
    let o = e.ok(&by_name).await;
    let again = "torngat project delete acme/web --uid";
    assert!(o.stderr.contains(&format!("{again} {uid}")), "{}", o.stderr);
    // Sent again by its name, it cannot say whose clean-up to go on with: it says how to.
    let o = e.run(&by_name).await;
    assert!(o.stderr.contains("NOT_FOUND"), "{}", o.stderr);
    assert!(o.stderr.contains(&format!("{again} UID")), "{}", o.stderr);
    let o = e.run(&by_uid(uid)).await;
    assert!(o.stderr.contains("NOT_FOUND"), "{}", o.stderr);
    e.ok(&["org", "delete", "acme", "--confirm", "acme"]).await;
    let o = e.run(&["org", "create", "acme"]).await;
    assert!(o.stderr.contains("cannot be used again"), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// Folders made in one another, listed with the one each is in, changed and deleted by their uid, against
/// the API itself.
#[tokio::test(flavor = "multi_thread")]
async fn folders_against_the_api() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    let texts = ["--display-name", "Engineering"];
    let eng = [&["folder", "create", "acme/eng"][..], &texts].concat();
    let eng = e.ok(&eng).await.json();
    assert_eq!(eng["spec"]["parent"], Value::Null);
    let team = ["folder", "create", "acme/team", "--parent", "eng"];
    let team = e.ok(&team).await.json();
    assert_eq!(team["spec"]["parent"], "eng");
    let shown = e.ok(&["folder", "show", "acme/team"]).await.json();
    assert_eq!(shown["status"]["ancestors"], json!(["eng"]));

    let uid = |v: &Value| v["metadata"]["uid"].as_str().unwrap().to_owned();
    let space = " ".repeat(35);
    let want = format!(
        "NAME  PARENT  UID{space}PHASE   DISPLAY NAME\n\
         eng   -       {}  active  Engineering\n\
         team  eng     {}  active  \n",
        uid(&eng),
        uid(&team),
    );
    let list = ["folder", "list", "--org", "acme"];
    assert_eq!(e.ok(&list).await.stdout, want);
    let of = |parent| [&list[..], &["--parent", parent, "-o", "json"]].concat();
    let below = e.ok(&of("eng")).await.json();
    assert_eq!(below[0]["metadata"]["name"], "team");
    assert_eq!(below.as_array().unwrap().len(), 1);
    assert_eq!(e.ok(&of("team")).await.json(), json!([]));

    let text = ["folder", "update", "acme/team", "--description", "ours"];
    let changed = e.ok(&text).await.json();
    let spec = json!({"display_name": "", "description": "ours", "parent": "eng"});
    assert_eq!(changed["spec"], spec);
    for bad in [
        &["folder", "show", "acme"][..],
        &["folder", "show", "acme/team/x"],
        &["folder", "create", "acme/x", "--parent", "eng&x=y"],
        &["folder", "list", "--org", "acme", "--parent", "acme/eng"],
        &["project", "create", "acme/x", "--parent", "eng&x=y"],
        &["project", "list", "--org", "acme", "--parent", "acme/eng"],
    ] {
        let o = e.run(bad).await;
        assert_eq!(o.code, 2, "{bad:?}: {}", o.stderr);
    }

    // A project in one, and one in none.
    let api = ["project", "create", "acme/api", "--parent", "team"];
    let api = e.ok(&api).await.json();
    assert_eq!(api["spec"]["parent"], "team");
    let web = e.ok(&["project", "create", "acme/web"]).await.json();
    let want = format!(
        "NAME  PARENT  UID{space}PHASE   DISPLAY NAME\n\
         api   team    {}  active  \n\
         web   -       {}  active  \n",
        uid(&api),
        uid(&web),
    );
    let list = ["project", "list", "--org", "acme"];
    assert_eq!(e.ok(&list).await.stdout, want);
    let of = |parent| [&list[..], &["--parent", parent, "-o", "json"]].concat();
    let below = e.ok(&of("team")).await.json();
    assert_eq!(below[0]["metadata"]["name"], "api");
    assert_eq!(below.as_array().unwrap().len(), 1);
    assert_eq!(e.ok(&of("eng")).await.json(), json!([]));
    for (name, project) in [("acme/api", &api), ("acme/web", &web)] {
        e.ok(&["project", "delete", name, "--uid", &uid(project)])
            .await;
    }

    let o = e.run(&["folder", "delete", "acme/eng"]).await;
    let why = "orgs/acme/folders/eng is not empty, delete what is in it first: folders";
    assert!(o.stderr.contains(why), "{}", o.stderr);
    let by_name = ["folder", "delete", "acme/team"];
    let o = e.ok(&by_name).await;
    let again = "torngat folder delete acme/team --uid";
    let with = format!("{again} {}", uid(&team));
    assert!(o.stderr.contains(&with), "{}", o.stderr);
    let o = e.run(&by_name).await;
    assert!(o.stderr.contains(&format!("{again} UID")), "{}", o.stderr);
    let by_uid = ["folder", "delete", "acme/eng", "--uid", &uid(&eng)];
    e.ok(&by_uid).await;
    e.ok(&["org", "delete", "acme", "--confirm", "acme"]).await;
    e.store.shutdown().await.unwrap();
}

/// A project and a folder are moved once the roles that end and begin to count there were shown and the name
/// was given; else nothing is moved. To where it is already, nothing is asked.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_is_shown_and_confirmed() {
    let e = Env::new().await;
    e.org_with_account("acme").await;
    let corp = ["provider", "create", "acme/corp", "--issuer"];
    let corp = [&corp[..], &["https://idp.example", "--client-id=t"]].concat();
    e.ok(&corp).await;
    for folder in ["acme/a", "acme/b"] {
        e.ok(&["folder", "create", folder]).await;
    }
    e.ok(&["folder", "create", "acme/team", "--parent=a"]).await;
    e.ok(&["project", "create", "acme/web", "--parent=team"])
        .await;
    for (who, on) in [
        ("user:corp/olga", "--org=acme"),
        ("user:corp/ann", "--folder=acme/a"),
        ("user:corp/tom", "--folder=acme/team"),
        ("user:corp/bob", "--folder=acme/b"),
        ("user:corp/wim", "--project=acme/web"),
    ] {
        e.ok(&["access", "grant", "viewer", who, on]).await;
    }
    let ends = |of: &str| format!("These roles no longer count in acme/{of}:\n");
    let begin = |of: &str| format!("These roles begin to count in acme/{of}:\n");
    let named = |text: &str| {
        let all = ["olga", "ann", "tom", "bob", "wim"];
        all.into_iter()
            .filter(|who| text.contains(&format!("user:corp/{who} ")))
            .collect::<Vec<_>>()
    };
    let parent = async |kind: &str, name: &str| {
        let shown = e.ok(&[kind, "show", name]).await.json();
        shown["spec"]["parent"].clone()
    };

    let web = ["project", "move", "acme/web", "--parent=b"];
    for confirm in [&[][..], &["--confirm=api"]] {
        let o = e.run(&[&web[..], confirm].concat()).await;
        assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{}", o.stderr);
        assert!(o.stderr.contains("nothing was done"), "{}", o.stderr);
        let (end, new) = o.stderr.split_once(&begin("web")).unwrap();
        assert!(end.starts_with(&ends("web")), "{end}");
        assert_eq!((named(end), named(new)), (vec!["ann", "tom"], vec!["bob"]));
    }
    assert_eq!(parent("project", "acme/web").await, "team");
    // Its own roles are not shown as new, also where it would come to be in itself, which is refused.
    let below = ["folder", "move", "acme/a", "--parent=team"];
    let o = e.run(&[&below[..], &["--confirm=a"]].concat()).await;
    assert_eq!((o.code, named(&o.stderr)), (1, vec!["tom"]), "{}", o.stderr);
    assert!(o.stderr.contains("into itself"), "{}", o.stderr);
    let o = e.ok(&[&web[..], &["--confirm=web"]].concat()).await;
    assert_eq!(o.json()["spec"]["parent"], "b");
    // Neither shown nor asked again.
    let o = e.ok(&web).await;
    assert_eq!(o.json()["spec"]["parent"], "b");
    assert_eq!(
        o.stderr,
        "The project acme/web is there already: nothing changes.\n"
    );

    let out = [
        "folder",
        "move",
        "acme/team",
        "--no-parent",
        "--confirm=team",
    ];
    let o = e.ok(&out).await;
    assert_eq!(o.json()["spec"]["parent"], Value::Null);
    assert!(o.stderr.starts_with(&ends("team")), "{}", o.stderr);
    assert_eq!(named(&o.stderr), ["ann"]);
    assert!(!o.stderr.contains(&begin("team")), "{}", o.stderr);
    assert_eq!(parent("folder", "acme/team").await, Value::Null);

    for bad in [
        &["project", "move", "acme/web"][..],
        &["project", "move", "acme/web", "--parent=a", "--no-parent"],
        &["folder", "move", "acme/team", "--parent=acme/a"],
    ] {
        let o = e.run(bad).await;
        assert_eq!(o.code, 2, "{bad:?}: {}", o.stderr);
    }
    e.store.shutdown().await.unwrap();
}

type Sent = std::sync::Arc<std::sync::Mutex<Vec<(String, Value)>>>;

/// A server that answers a `GET` of what is under `/v1/orgs/acme/` with its value in `answers`, or with 403
/// where there is none, and refuses every other request with 409. Its URL, and what those had in them.
async fn answers_for_a_move(e: &Env, answers: Value) -> (String, Sent) {
    use axum::http::{Method, StatusCode, Uri};
    let sent = Sent::default();
    let seen = sent.clone();
    let app = move |method: Method, uri: Uri, body: String| {
        let of = uri.path().strip_prefix("/v1/orgs/acme/").unwrap();
        let answer = if method == Method::GET {
            let read = answers.get(of).cloned();
            read.map_or((StatusCode::FORBIDDEN, json!({})), |v| (StatusCode::OK, v))
        } else {
            let body = serde_json::from_str(&body).unwrap();
            seen.lock().unwrap().push((of.to_owned(), body));
            (StatusCode::CONFLICT, json!({}))
        };
        async move { (answer.0, axum::Json(answer.1)) }
    };
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let app = axum::Router::new().fallback(app);
    let api = serve_app(app, Listener::Loopback, chain, key).await;
    (api, sent)
}

/// What a `GET` says of something in the first of `above`, which is in the next, and so on.
fn in_folders(above: &[&str]) -> Value {
    json!({"metadata": {"etag": "\"a\""}, "spec": {"parent": above.first()}, "status": {"ancestors": above}})
}

/// A move is of what was read: its etag is sent, and one that is refused is not sent again. To where it is
/// already nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_is_of_what_was_shown() {
    let e = Env::new().await;
    let answers = json!({"projects/web": in_folders(&["a"])});
    let (api, sent) = answers_for_a_move(&e, answers).await;
    let web = ["project", "move", "acme/web"];
    let o = e
        .exec(&[&web[..], &["--parent=a"]].concat(), "key", &api)
        .await;
    assert_eq!((o.code, o.json()), (0, in_folders(&["a"])), "{}", o.stderr);
    assert_eq!(*sent.lock().unwrap(), []);
    let to = [&web[..], &["--no-parent", "--confirm=web"]].concat();
    let o = e.exec(&to, "key", &api).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{}", o.stderr);
    let body = json!({"parent": null, "etag": "\"a\""});
    let asked = ("projects/web:move".to_owned(), body);
    assert_eq!(*sent.lock().unwrap(), [asked]);
    e.store.shutdown().await.unwrap();
}

/// Which roles end and which begin goes by the folders that it is in before and after: a role that one answer
/// has and another hides does neither. What cannot be read is said, and nothing is shown for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_move_shows_no_role_that_stays() {
    let e = Env::new().await;
    let role = |who: &str, of: Value, applies: Value| {
        json!({
            "metadata": {"uid": who, "node": of},
            "spec": {"role": "viewer",
                "principal": {"kind": "user", "provider": "corp", "id": who}},
            "status": {"applies": applies},
        })
    };
    let folder = |of: &str| json!({"kind": "folder", "org": "acme", "folder": of});
    let olga = role(
        "olga",
        json!({"kind": "organization", "org": "acme"}),
        true.into(),
    );
    let web = json!({"kind": "project", "org": "acme", "project": "web"});
    let wim = role("wim", web, true.into());
    let ann = role("ann", folder("eng"), true.into());
    let tom = role("tom", folder("team"), true.into());
    let bob = role("bob", folder("ops"), true.into());
    // One under a condition can count, one that does not apply does not.
    let cid = role("cid", folder("ops"), Value::Null);
    let off = role("off", folder("ops"), false.into());
    let policy = |of: &[&Value], hidden| json!({"bindings": of, "inherited_hidden": hidden});
    let ends = "These roles no longer count in acme/web:\n";
    let begins = "These roles begin to count in acme/web:\n";
    let unread = |of: &str| {
        format!("note: more roles can end or begin to count: you may not list those on acme/{of}\n")
    };
    let apart = "note: the roles that end or begin to count cannot be compared: \
                 you may not read where acme/web is, or where it goes\n";

    let from_team = json!({
        "projects/web": in_folders(&["team", "eng"]),
        "projects/web/policy": policy(&[&wim, &tom, &ann, &olga], false),
        "folders/team/policy": policy(&[&tom, &ann, &olga], false),
        "folders/eng": in_folders(&[]),
        "folders/eng/policy": policy(&[&ann, &olga], false),
        "folders/ops": in_folders(&["eng"]),
        "folders/ops/policy": policy(&[&bob, &cid, &off, &ann, &olga], false),
    });
    let but = |changes: Value| {
        let mut all = from_team.clone();
        for (of, answer) in changes.as_object().unwrap() {
            all[of] = answer.clone();
        }
        all.as_object_mut().unwrap().retain(|_, v| !v.is_null());
        all
    };
    // As an answer is where roles may be listed on the thing asked about alone.
    let own_only = json!({
        "projects/web/policy": policy(&[&wim], true),
        "folders/team/policy": policy(&[&tom], true),
        "folders/eng/policy": policy(&[&ann], true),
    });
    let mut wrong = Vec::new();
    let old = json!({"status": {"ancestors": null},"spec": {"parent": "team"}, "metadata": {}});
    for (what, answers, to, shown, texts) in [
        (
            "all is read",
            from_team.clone(),
            "ops",
            &["tom", "bob", "cid"][..],
            vec![ends.to_owned(), begins.to_owned()],
        ),
        (
            "the policy of the project is refused",
            but(json!({"projects/web/policy": null})),
            "ops",
            &["tom", "bob", "cid"],
            vec![ends.to_owned(), begins.to_owned()],
        ),
        (
            "no roles are listed above, and it goes up",
            but(own_only),
            "eng",
            &["tom"],
            vec![ends.to_owned()],
        ),
        (
            "nothing of the folder that it leaves",
            but(json!({"folders/team/policy": null, "projects/web/policy": policy(&[&wim], true)})),
            "ops",
            &["bob", "cid"],
            vec![begins.to_owned(), unread("team")],
        ),
        (
            "nothing of the folder that it goes to",
            but(json!({"folders/ops": null, "folders/ops/policy": null})),
            "ops",
            &[],
            vec![apart.to_owned()],
        ),
        (
            "the answer does not say where it is",
            but(json!({"projects/web": old})),
            "ops",
            &[],
            vec![apart.to_owned()],
        ),
        (
            "none of them counts",
            but(json!({"folders/team/policy": policy(&[], false),
                "folders/ops/policy": policy(&[&off, &ann], false)})),
            "ops",
            &[],
            vec!["The same roles count in acme/web after the move.\n".to_owned()],
        ),
    ] {
        let (api, sent) = answers_for_a_move(&e, answers).await;
        let args = ["project", "move", "acme/web", "--parent", to];
        let o = e.exec(&args, "key", &api).await;
        assert_eq!(o.code, 1, "{what}: {}", o.stderr);
        let is_right = |who: &&str| {
            let is_shown = o.stderr.contains(&format!("user:corp/{who} "));
            is_shown == shown.contains(who)
        };
        let is_said = |text: &&str| {
            let wanted = texts.iter().any(|t| t.starts_with(text));
            o.stderr.contains(text) == wanted
        };
        let who = ["olga", "wim", "ann", "tom", "bob", "cid", "off"];
        let all = [ends, begins, apart, &unread("team"), "The same roles count"];
        if !who.iter().all(is_right) || !all.iter().all(is_said) {
            wrong.push(format!("{what}:\n{}", o.stderr));
        }
        assert_eq!(*sent.lock().unwrap(), [], "{what}");
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
    e.store.shutdown().await.unwrap();
}

/// Without a terminal and without `--confirm`, or with another name in it, the delete of an
/// organization is refused before anything is sent, also with the name on standard input; it says
/// that the name is lost, and how to confirm.
#[tokio::test(flavor = "multi_thread")]
async fn an_organization_is_not_deleted_unasked() {
    let e = Env::new().await;
    let got = counter();
    let api = counting(e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes(), got.clone()).await;
    let delete = ["org", "delete", "acme"].map(String::from);
    let confirmed = |name: &str| [&delete[..], &["--confirm".into(), name.into()]].concat();
    for (args, why) in [
        (delete.to_vec(), "give --confirm acme"),
        (
            confirmed("acme2"),
            "--confirm does not name organization acme",
        ),
    ] {
        let o = exec_with(&e, &api, &args, None, b"acme\n").await;
        assert_eq!((o.code, count(&got)), (1, 0), "{}", o.stderr);
        for said in ["never be used again", "nothing was done", why] {
            assert!(o.stderr.contains(said), "{said}: {}", o.stderr);
        }
    }
    let o = exec_with(&e, &api, &confirmed("acme"), None, b"").await;
    assert_eq!((o.code, count(&got)), (0, 1), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// What organizations hold, in a table and one at a time.
#[tokio::test(flavor = "multi_thread")]
async fn the_operator_reads_what_organizations_hold() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    e.ok(&["org", "create", "beta"]).await;
    let o = e.ok(&["quota", "list"]).await;
    let rows: Vec<Vec<&str>> = (o.stdout.lines().skip(1))
        .map(|l| l.split_whitespace().collect())
        .collect();
    let zeros = ["0/20", "0/40", "0/102400", "0/40", "0/2048", "0/20", "0/20"];
    let row = |org, projects| [&[org], &zeros[..], &[projects, "0"]].concat();
    let want = [row("acme", "1/10"), row("beta", "0/10")];
    assert_eq!(rows, want, "{}", o.stdout);
    assert_eq!(o.stderr, "");
    let listed = e.ok(&["quota", "list", "-o", "json"]).await.json();
    for args in [
        &["quota", "get", "acme"][..],
        &["quota", "get", "acme", "--recount"],
    ] {
        assert_eq!(e.ok(args).await.json(), listed[0]);
    }
    assert_eq!(listed[0]["usage"]["projects"], 1);
    // The same figures for the organization's own people, and of one project.
    let own = e.ok(&["org", "quota", "get", "acme"]).await.json();
    for of in ["in_force", "usage"] {
        assert_eq!(own[of], listed[0][of], "{of}");
    }
    let of_project = e.ok(&["project", "quota", "get", "acme/web"]).await.json();
    assert_eq!(of_project["project"], "web");
    assert_eq!(of_project["organization_limits"], own["in_force"]);
    let damaged = Key::new(
        "network",
        ["orgs", "acme", "projects", "web", "networks", "a"],
    );
    let put = (e.store).put(damaged.unwrap(), b"{".to_vec(), Precondition::Absent);
    put.await.unwrap();
    let o = e.ok(&["quota", "list"]).await;
    assert!(
        (o.stderr).starts_with("1 of them have records that the server cannot read"),
        "{}",
        o.stderr
    );
    e.store.shutdown().await.unwrap();
}

/// The operator's limits: set one at a time, the others kept; back to the default, of one or of all; the
/// defaults; and those that cannot be read, said before the table and repaired.
#[tokio::test(flavor = "multi_thread")]
async fn the_operator_sets_the_limits_of_organizations() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    let of = |o: &serde_json::Value| (o["limits"].clone(), o["in_force"]["vcpus"].clone());
    let set = |args: &'static str| {
        let args: Vec<_> = ["quota"].into_iter().chain(args.split(' ')).collect();
        let e = &e;
        async move { of(&e.ok(&args).await.json()) }
    };
    let got = set("set acme --vcpus 4 --projects 0").await;
    assert_eq!(got, (json!({"vcpus": 4, "projects": 0}), json!(4)));
    let got = set("set acme --projects default --images unlimited").await;
    let kept = json!({"vcpus": 4, "images": "unlimited"});
    assert_eq!(got, (kept.clone(), json!(4)));
    let got = set("defaults set --vcpus 7").await;
    assert_eq!(got, (json!({"vcpus": 7}), json!(7)));
    assert_eq!(set("defaults get").await, got);
    assert_eq!(set("get acme").await, (kept, json!(4)));
    assert_eq!(set("reset acme").await, (json!({}), json!(7)));

    // More than it may.
    set("set acme --projects 0").await;
    let o = e.ok(&["quota", "list"]).await;
    let said = "1 of them hold more than they may";
    assert!(o.stderr.starts_with(said), "{}", o.stderr);
    assert!(o.stdout.contains(" 1/0 "), "{}", o.stdout);

    for (key, whose) in [
        (Key::new("quotas", ["orgs", "acme"]), "the limits of acme"),
        (
            Key::new("platform", ["settings", "quotas"]),
            "the default limits",
        ),
    ] {
        let key = key.unwrap();
        let put = e.store.put(key, b"{".to_vec(), Precondition::None);
        put.await.unwrap();
        let o = e.ok(&["quota", "list"]).await;
        let said = format!("WARNING: {whose} cannot be read");
        assert!(o.stderr.starts_with(&said), "{}", o.stderr);
        assert!(o.stdout.contains(" 0/? "), "{}", o.stdout);
        if whose.ends_with("acme") {
            e.ok(&["quota", "reset", "acme"]).await;
        } else {
            let o = e.ok(&["quota", "defaults", "set", "--vcpus", "9"]).await;
            let said = "The limits that were set cannot be read";
            assert!(o.stderr.starts_with(said), "{}", o.stderr);
            // The defaults have no others to follow.
            let shipped = "those not given now are the ones that the platform comes with";
            assert!(o.stderr.contains(shipped), "{}", o.stderr);
        }
        assert_eq!(e.ok(&["quota", "list"]).await.stderr, "");
    }

    for args in [
        &["quota", "set", "acme"][..],
        &["quota", "set", "acme", "--vcpus", "many"],
        &["quota", "defaults", "set"],
    ] {
        assert_eq!(e.run(args).await.code, 2, "{args:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// The limits of a project: set one at a time, the others kept; one or all taken off; and those that
/// cannot be read, said and repaired.
#[tokio::test(flavor = "multi_thread")]
async fn an_organization_sets_the_limits_of_a_project() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    let limits = async |args: &str| {
        let args: Vec<_> = ["project", "quota"]
            .into_iter()
            .chain(args.split(' '))
            .collect();
        e.ok(&args).await.json()["limits"].clone()
    };
    let got = limits("set acme/web --vcpus 4 --networks 0").await;
    assert_eq!(got, json!({"vcpus": 4, "networks": 0}));
    let got = limits("set acme/web --networks none --images 3").await;
    assert_eq!(got, json!({"vcpus": 4, "images": 3}));
    assert_eq!(limits("get acme/web").await, got);
    assert_eq!(limits("reset acme/web").await, json!({}));

    let key = Key::new("quotas", ["projects", "acme", "web"]).unwrap();
    let put = e.store.put(key, b"{".to_vec(), Precondition::None);
    put.await.unwrap();
    let set = ["project", "quota", "set", "acme/web", "--vcpus", "9"];
    let o = e.ok(&set).await;
    let said = "The limits that were set cannot be read: those not given now are none.";
    assert_eq!(o.stderr, format!("{said}\n{IN_ACME}"));
    assert_eq!(limits("get acme/web").await, json!({"vcpus": 9}));

    for args in [
        &["project", "quota", "set", "acme/web"][..],
        &[
            "project",
            "quota",
            "set",
            "acme/web",
            "--vcpus",
            "unlimited",
        ],
        &["project", "quota", "set", "acme/web", "--projects", "1"],
        &["project", "quota", "set", "acme", "--vcpus", "1"],
    ] {
        assert_eq!(e.run(args).await.code, 2, "{args:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// The suspensions of the operator: made only once the name is typed, shown and resumed by the id or by
/// what they are on. What is printed says that the customer reads the reason, what it can still do,
/// and what the nodes reported.
#[tokio::test(flavor = "multi_thread")]
async fn a_customer_is_suspended_and_the_suspension_lifted() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    let web = ["project", "suspend", "acme/web", "--reason", "unpaid"];
    let of_org = ["org", "suspend", "acme", "--reason", "abuse"];
    for (args, what) in [(web, "project web"), (of_org, "organization acme")] {
        let name = what.split(' ').next_back().unwrap();
        for (confirm, why) in [
            (&[][..], format!("give --confirm {name}")),
            (&["--confirm", "other"], format!("does not name {what}")),
        ] {
            let o = e.run(&[&args[..], confirm].concat()).await;
            assert_eq!(o.code, 1, "{}", o.stderr);
            let still =
                "Its people can still read what is in it, and disable an identity provider;";
            for said in ["The customer reads the reason.", still, "is refused.", &why] {
                assert!(o.stderr.contains(said), "{said}: {}", o.stderr);
            }
        }
    }
    let none = e.ok(&["suspension", "list", "-o", "json"]).await.json();
    assert_eq!(none, json!([]));

    let o = e
        .ok(&[&web[..], &["--note", "t1", "--confirm", "web"]].concat())
        .await;
    let made = o.json();
    assert_eq!(
        (&made["reason"], &made["note"]),
        (&json!("unpaid"), &json!("t1"))
    );
    let said = "acme/web is suspended. There is no instance in it.";
    assert!(o.stderr.contains(said), "{}", o.stderr);
    let uid = made["uid"].as_str().unwrap();
    for target in [uid, "acme/web"] {
        let shown = e.ok(&["suspension", "show", target]).await.json();
        assert_eq!(shown, made, "{target}");
    }
    let o = e.run(&["suspension", "show", "acme"]).await;
    assert!(
        o.stderr.contains("no suspension of its own"),
        "{}",
        o.stderr
    );
    e.ok(&[&of_org[..], &["--confirm", "acme"]].concat()).await;
    let o = e.ok(&["suspension", "list", "--org", "acme"]).await;
    let on: Vec<_> = o
        .stdout
        .lines()
        .filter_map(|l| l.split(' ').next())
        .collect();
    assert_eq!(on, ["ON", "acme", "acme/web"]);
    assert!(o.stdout.contains(uid), "{}", o.stdout);

    for (target, said) in [
        ("acme/web", "but acme is still suspended"),
        ("acme", "No other is on acme"),
    ] {
        let o = e
            .ok(&["suspension", "resume", target, "--reason", "paid"])
            .await;
        assert_eq!(o.json()["resumed"]["reason"], "paid", "{target}");
        assert!(o.stderr.contains(said), "{}", o.stderr);
        let id = o.json()["uid"].as_str().unwrap().to_owned();
        let again = format!("torngat suspension resume {id} --reason");
        assert!(o.stderr.contains(&again), "{}", o.stderr);
    }
    for (target, why) in [("acme", "no suspension of its own"), (uid, "NOT_FOUND")] {
        let o = e
            .run(&["suspension", "resume", target, "--reason", "paid"])
            .await;
        assert!(o.stderr.contains(why), "{}", o.stderr);
    }
    // One whose record cannot be read has no id: it is shown and resumed by the names.
    let web = torngat_store::Key::new("holds", ["orgs", "acme", "projects", "web"]).unwrap();
    let put = e.store.put(
        web,
        b"damaged".to_vec(),
        torngat_store::Precondition::Absent,
    );
    put.await.unwrap();
    let o = e.ok(&["suspension", "show", "acme/web"]).await;
    assert!(o.stderr.contains("cannot be read"), "{}", o.stderr);
    e.ok(&["suspension", "resume", "acme/web", "--reason", "damaged"])
        .await;
    let none = e.ok(&["suspension", "list", "-o", "json"]).await.json();
    assert_eq!(none, json!([]));
    let resumed = e
        .ok(&["suspension", "list", "--resumed", "-o", "json"])
        .await;
    assert_eq!(resumed.json().as_array().unwrap().len(), 2);
    e.store.shutdown().await.unwrap();
}

/// Deletes are allowed when a suspension is made or later, by its id or by what it is on, and the command
/// says each time that a deleted disk is erased; one whose record cannot be read is not changed.
#[tokio::test(flavor = "multi_thread")]
async fn a_suspension_is_changed() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    let web = ["project", "suspend", "acme/web", "--reason", "abuse"];
    let made = e.ok(&[&web[..], &["--confirm", "web"]].concat()).await;
    assert_eq!(made.json()["deletes"], "refused");
    let uid = made.json()["uid"].as_str().unwrap().to_owned();
    let erased = "a deleted disk is erased for good";
    assert!(!made.stderr.contains(erased), "{}", made.stderr);
    for (target, deletes) in [("acme/web", "allowed"), (&uid, "refused")] {
        let args = [
            "suspension",
            "change",
            target,
            "--deletes",
            deletes,
            "--reason",
            "t2",
        ];
        let o = e.ok(&args).await;
        let changes = o.json()["changes"].take();
        let last = changes.as_array().unwrap().last().unwrap();
        assert_eq!(
            (&last["to"]["deletes"], &last["reason"]),
            (&json!(deletes), &json!("t2"))
        );
        assert_eq!(
            o.stderr.contains(erased),
            deletes == "allowed",
            "{}",
            o.stderr
        );
        let list = e.ok(&["suspension", "list"]).await.stdout;
        assert!(list.contains(deletes), "{list}");
    }
    let org = [
        "org",
        "suspend",
        "acme",
        "--reason",
        "x",
        "--deletes",
        "allowed",
    ];
    let o = e.ok(&[&org[..], &["--confirm", "acme"]].concat()).await;
    assert_eq!(o.json()["deletes"], "allowed");
    assert!(o.stderr.contains(erased), "{}", o.stderr);
    let key = torngat_store::Key::new("holds", ["orgs", "acme"]).unwrap();
    let put = e
        .store
        .put(key, b"damaged".to_vec(), torngat_store::Precondition::None);
    put.await.unwrap();
    let args = [
        "suspension",
        "change",
        "acme",
        "--deletes",
        "refused",
        "--reason",
        "x",
    ];
    let o = e.run(&args).await;
    assert!(
        o.code == 1 && o.stderr.contains("cannot be read"),
        "{}",
        o.stderr
    );
    e.store.shutdown().await.unwrap();
}

/// A suspension of changes alone is made and changed: the command says that the instances run and that
/// this keeps no evidence, that they start at once when a suspension no longer stops them, and asks for
/// the name before it stops them, also of a suspension named by its id.
#[tokio::test(flavor = "multi_thread")]
async fn a_suspension_s_level_is_changed() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    let web = ["project", "suspend", "acme/web", "--reason", "abuse"];
    let changes = ["--level", "changes", "--confirm", "web"];
    let made = e.ok(&[&web[..], &changes].concat()).await;
    let uid = made.json()["uid"].as_str().unwrap().to_owned();
    assert_eq!(made.json()["level"], "changes");
    let runs = "to keep evidence, use --level stopped";
    for said in [
        "refuses every change in it",
        runs,
        "This suspension stops no instance.",
    ] {
        assert!(made.stderr.contains(said), "{said}: {}", made.stderr);
    }

    let change = |target, rest: &[&'static str]| {
        [&["suspension", "change", target, "--reason", "x"], rest].concat()
    };
    let o = e.run(&change("acme/web", &[])).await;
    assert!(o.code == 2 && o.stderr.contains("--level"), "{}", o.stderr);
    for target in ["acme/web", &uid] {
        for (confirm, why) in [
            (&[][..], "give --confirm web"),
            (&["--confirm", "acme"], "does not name project web"),
        ] {
            let stop = [&["--level", "stopped"], confirm].concat();
            let o = e.run(&change(target, &stop)).await;
            assert_eq!(o.code, 1, "{}", o.stderr);
            for said in ["Suspending project acme/web stops its instances", why] {
                assert!(o.stderr.contains(said), "{said}: {}", o.stderr);
            }
            let now = e.ok(&["suspension", "show", target]).await.json();
            assert_eq!(now["level"], "changes");
        }
        let stop = ["--level", "stopped", "--confirm", "web"];
        let o = e.ok(&change(target, &stop)).await;
        assert_eq!(o.json()["level"], "stopped");
        assert!(!o.stderr.contains(runs), "{}", o.stderr);
        let o = e.ok(&change(target, &["--level", "changes"])).await;
        assert_eq!(o.json()["level"], "changes");
        for said in ["everything in it that should run starts at once", runs] {
            assert!(o.stderr.contains(said), "{said}: {}", o.stderr);
        }
    }
    let o = e.ok(&["suspension", "resume", &uid, "--reason", "x"]).await;
    let said = "No other is on acme/web: this suspension was not stopping any instance.";
    assert!(o.stderr.contains(said), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// A provider is recorded, listed, changed, disabled and deleted; a change keeps what was not given,
/// and what comes too soon says how long to wait.
#[tokio::test(flavor = "multi_thread")]
async fn an_identity_provider_is_recorded_changed_and_deleted() {
    let e = Env::new().await;
    e.org_with_account("acme").await;
    let corp = |command: &'static str, rest: &[&'static str]| {
        let mut args = vec!["provider", command, "acme/corp"];
        args.extend_from_slice(rest);
        args
    };
    let refused = async |args: &[&str], code: i32, why: &str| {
        let o = e.run(args).await;
        assert_eq!(o.code, code, "{args:?}: {}", o.stderr);
        assert!(o.stderr.contains(why), "{args:?}: {}", o.stderr);
    };
    let issuer = ["--issuer", "https://idp.example"];
    refused(&corp("create", &issuer), 1, "give --client-id").await;
    let new = [&issuer[..], &["--client-id", "torngat"]].concat();
    let other = [
        &new[..],
        &["--subject-claim", "oid", "--algorithm", "RS256"],
    ]
    .concat();
    let made = e.ok(&corp("create", &other)).await.json();
    let mut spec = made["spec"].clone();
    assert_eq!(spec["audiences"], json!(["torngat"]));
    assert_eq!(spec["algorithms"], json!(["RS256"]));
    assert_eq!(spec["subject_claim"], "oid");
    let listed = e.ok(&["provider", "list", "--org", "acme"]).await.stdout;
    let want = "NAME  ISSUER               CLIENT IDS  DISABLED\n\
                corp  https://idp.example  torngat     false\n";
    assert_eq!(listed, want);

    // What people sign in with: of the record, the API given and the CA held.
    let o = e.ok(&corp("login-file", &["--redirect-port=8250"])).await;
    let ca = torngat_pki::pem_certs(e.ca.cert_pem().as_bytes()).unwrap();
    let ca = torngat_pki::CaHash::of(&ca[0]).to_string();
    assert_eq!(
        o.json(),
        json!({"version": 1, "apis": [e.api], "ca_fingerprint": ca, "organization": "acme",
            "issuer": "https://idp.example", "client_id": "torngat", "scopes": [],
            "redirect_host": "127.0.0.1", "redirect_ports": [8250]})
    );
    assert!(
        o.stderr.contains(&ca) && o.stderr.contains("of this machine alone"),
        "{}",
        o.stderr
    );

    refused(&corp("update", &[]), 1, "at least one option").await;
    let all = [
        "--client-id=a",
        "--client-id=b",
        "--algorithm=ES256",
        "--algorithm=ML-DSA-65",
        "--groups-claim=",
        "--groups-are-names=true",
        "--max-token-age=600",
        "--scope=profile",
        "--tokens-not-before=2026-12-22T10:00:00Z",
    ];
    let changed = e.ok(&corp("update", &all)).await.json();
    for (field, value) in [
        ("audiences", json!(["a", "b"])),
        ("algorithms", json!(["ES256", "ML-DSA-65"])),
        ("groups_claim", json!("")),
        ("groups_are_names", json!(true)),
        ("max_token_age_seconds", json!(600)),
        ("scopes", json!(["profile"])),
        ("tokens_not_before", json!("2026-12-22T10:00:00Z")),
    ] {
        spec[field] = value;
    }
    assert_eq!(changed["spec"], spec);
    assert_eq!(e.ok(&corp("show", &[])).await.json(), changed);
    refused(&corp("login-file", &[]), 1, "several client ids").await;
    refused(&corp("login-file", &["--client-id=c"]), 1, "none of the").await;
    let o = e.ok(&corp("login-file", &["--client-id=b"])).await.json();
    assert_eq!(
        (&o["client_id"], &o["scopes"]),
        (&json!("b"), &json!(["profile"]))
    );

    // The web interface's is accepted beside those there are, and is not what a person's machine signs
    // in with.
    let web = e.ok(&corp("update", &["--web-client-id=w"])).await.json();
    assert_eq!(web["spec"]["audiences"], json!(["a", "b", "w"]));
    assert_eq!(web["spec"]["web_client_id"], "w");
    refused(
        &corp("update", &["--client-id=a"]),
        1,
        "web_client_id must be",
    )
    .await;
    let two = ["--client-id=a", "--web-client-id=w"];
    let web = e.ok(&corp("update", &two)).await.json();
    assert_eq!(web["spec"]["audiences"], json!(["a", "w"]));
    let o = e.ok(&corp("login-file", &[])).await;
    assert_eq!(o.json()["client_id"], "a");
    assert!(o.stderr.contains("in the file is a,"), "{}", o.stderr);
    let both = ["--web-client-id=w", "--no-web-client-id"];
    refused(&corp("update", &both), 2, "cannot be used with").await;
    let back = ["--client-id=a", "--client-id=b", "--no-web-client-id"];
    let back = e.ok(&corp("update", &back)).await.json();
    assert_eq!(back["spec"], changed["spec"]);

    // Within the minute: only the emergency stop.
    for args in [corp("update", &["--new-keys"]), corp("create", &new)] {
        let why = if args[1] == "create" {
            "ALREADY_EXISTS"
        } else {
            "retry in"
        };
        refused(&args, 1, why).await;
    }
    let ca = e.dir.path().join("provider-ca.pem");
    std::fs::write(&ca, e.ca.cert_pem()).unwrap();
    let ca = format!("--provider-ca={}", ca.display());
    refused(
        &["provider", "update", "acme/corp", &ca],
        1,
        "RESOURCE_EXHAUSTED",
    )
    .await;
    let off = e.ok(&corp("disable", &[])).await.json();
    assert_eq!(off["spec"]["disabled"], true);
    refused(&corp("enable", &[]), 1, "RESOURCE_EXHAUSTED").await;
    refused(&corp("delete", &[]), 1, "RESOURCE_EXHAUSTED").await;
    // Disabled, it waits for nothing.
    let with_ca = e.ok(&["provider", "update", "acme/corp", &ca]).await.json();
    assert_eq!(with_ca["spec"]["ca"], json!(e.ca.cert_pem()));
    let args = corp("update", &["--no-provider-ca", "--new-keys", "--no-scopes"]);
    let without = e.ok(&args).await.json();
    assert_eq!(without["spec"]["scopes"], json!([]));
    assert_eq!(without["spec"]["ca"], Value::Null);
    assert_eq!(without["spec"]["keys_generation"], 1);
    assert_eq!(without["status"]["keys_generation"], 4);

    // A minute later.
    let last = Key::new("iam", ["orgs", "acme", "providerchange"]).unwrap();
    e.store.delete(last, Precondition::None).await.unwrap();
    assert_eq!(e.ok(&corp("delete", &[])).await.json(), json!({}));
    refused(&corp("get", &[]), 1, "NOT_FOUND").await;
    e.store.shutdown().await.unwrap();
}

/// The secret of a provider's web client is read on standard input or in a file, and nowhere else: not as
/// an argument, and no output shows it, whether it was taken or not.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_takes_the_secret_on_stdin_alone() {
    const SECRET: &str = "Zq7~pX2.wL9_vT4";
    let e = Env::new().await;
    let key = torngat_keys::PlatformKey::generate().unwrap();
    let secrets = torngat_controller::provider_secrets::ProviderSecrets::new(
        e.store.clone(),
        std::sync::Arc::new(key),
    );
    let mut state = testing::state(&e.store, e.dir.path());
    let secrets = std::sync::Arc::new(secrets);
    state.seam = state.seam.with_provider_secret_operations(secrets);
    // Only the customers' program may open a secret.
    let seam = state.seam.clone().for_customers();
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let api = serve_api(state, Listener::Loopback, chain, key).await;
    e.org_with_account("acme").await;
    let issuer = "--issuer=https://idp.example";
    let web = "--web-client-id=w";
    e.ok(&["provider", "create", "acme/corp", issuer, web])
        .await;
    let opened = async || {
        let record = Key::new("iam", ["orgs", "acme", "providers", "corp"]).unwrap();
        let at = corp_as_stored(&e.store, record).await;
        let opened = seam.open_provider_secret(at).await;
        opened.ok().map(|secret| secret.expose().to_owned())
    };
    let run = async |args: &[&str], stdin: &[u8]| {
        let args = [&["provider", "web-secret"][..], args].concat();
        let args: Vec<String> = args.into_iter().map(str::to_owned).collect();
        let o = exec_with(&e, &api, &args, None, stdin).await;
        for text in [&o.stdout, &o.stderr] {
            assert!(!text.contains(SECRET), "{args:?}: {text}");
        }
        o
    };
    let set = ["set", "acme/corp"];
    let line = format!("{SECRET}\n");
    let o = run(&set, line.as_bytes()).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["status"]["web_client_secret"], "set");
    // Without the end of the line.
    assert_eq!(opened().await.as_deref(), Some(SECRET));
    let o = run(&["remove", "acme/corp"], b"").await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(opened().await, None);
    let file = e.dir.path().join("secret");
    std::fs::write(&file, &line).unwrap();
    let from_file = ["set", "acme/corp", "--secret-file", file.to_str().unwrap()];
    let o = run(&from_file, b"another").await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(opened().await.as_deref(), Some(SECRET));
    // Spaces are of the secret, at its end too; the end of the line, of either kind, is not.
    let spaced = format!(" {SECRET} {SECRET} ");
    let etag = o.json()["metadata"]["etag"].as_str().unwrap().to_owned();
    let with_etag = ["set", "acme/corp", "--etag", etag.trim_matches('"')];
    let o = run(&with_etag, format!("{spaced}\r\n").as_bytes()).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(opened().await, Some(spaced));
    let another = etag.trim_matches('"').replace(|c: char| c != '0', "0");
    let o = run(&["set", "acme/corp", "--etag", &another], line.as_bytes()).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    let o = run(&set, SECRET.repeat(17).as_bytes()).await;
    assert_eq!(o.code, 0, "255 characters: {}", o.stderr);
    let o = run(&set, line.as_bytes()).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    // Nothing of these is sent, and what was given before stays.
    for (args, stdin, code) in [
        (&["set", "acme/corp", SECRET][..], &b""[..], 2),
        (&["set", "acme/corp", "--secret", SECRET], b"", 2),
        (&set, b"", 1),
        (&set, format!("{SECRET}\n{SECRET}\n").as_bytes(), 1),
        (&set, format!("{SECRET}\n\n").as_bytes(), 1),
        (&set, format!("{SECRET}\t{SECRET}").as_bytes(), 1),
        (&set, format!("{SECRET}é").as_bytes(), 1),
        (&set, b"\xff", 1),
        (&set, b"\n", 1),
        (&set, SECRET.repeat(400).as_bytes(), 1),
        (&["set", "acme/corp", "--secret-file", "none"], b"", 1),
    ] {
        let o = run(args, stdin).await;
        assert_eq!(o.code, code, "{args:?}: {}", o.stderr);
    }
    // With the reason: one character too many.
    let o = run(&set, format!("{}s", SECRET.repeat(17)).as_bytes()).await;
    let why = "1 to 255 printable ASCII characters";
    assert!(o.code == 1 && o.stderr.contains(why), "{}", o.stderr);
    assert_eq!(opened().await.as_deref(), Some(SECRET));
    e.store.shutdown().await.unwrap();
}

/// `acme/corp` as the store has it now.
async fn corp_as_stored(store: &torngat_store::Store, record: Key) -> torngat_seam::ProviderAt {
    torngat_seam::ProviderAt {
        organization: torngat_api::Name::new("acme").unwrap(),
        provider: torngat_api::Name::new("corp").unwrap(),
        revision: store.get(&record).await.unwrap().unwrap().revision,
    }
}

/// `--platform` names the platform's own provider: every command, on its own
/// record, and none of an organization's. One of the two is named, never both.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_of_the_platform_is_recorded_changed_and_deleted() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    let new = ["--issuer=https://idp.example", "--client-id=ops"];
    let of_platform = |command: &'static str| ["provider", command, "--platform", "corp"];
    let made = e.ok(&[&of_platform("create")[..], &new].concat()).await;
    assert_eq!(
        made.json()["metadata"]["scope"],
        json!({"kind": "platform"})
    );
    let listed = e.ok(&["provider", "list", "--platform"]).await.stdout;
    let want = "NAME  ISSUER               CLIENT IDS  DISABLED\n\
                corp  https://idp.example  ops         false\n";
    assert_eq!(listed, want);
    let o = e.ok(&["provider", "list", "--org", "acme"]).await;
    assert!(!o.stdout.contains("corp"), "{}", o.stdout);
    let shorter = [&of_platform("update")[..], &["--max-token-age=600"]].concat();
    let changed = e.ok(&shorter).await.json();
    assert_eq!(changed["spec"]["max_token_age_seconds"], 600);
    let off = e.ok(&of_platform("disable")).await.json();
    assert_eq!(off["spec"]["disabled"], true);
    assert_eq!(e.ok(&of_platform("get")).await.json(), off);
    for command in ["enable", "delete"] {
        let o = e.run(&of_platform(command)).await;
        assert_eq!(o.code, 1, "{command}: {}", o.stdout);
        assert!(o.stderr.contains("RESOURCE_EXHAUSTED"), "{}", o.stderr);
    }
    let last = Key::new("iam", ["platform", "providerchange"]).unwrap();
    e.store.delete(last, Precondition::None).await.unwrap();
    e.ok(&of_platform("delete")).await;
    let o = e.run(&of_platform("disable")).await;
    let said = "the platform's corp is NOT stopped";
    assert!(o.stderr.contains(said), "{}", o.stderr);
    for bad in [
        &["provider", "get", "acme/corp", "--platform", "corp"][..],
        &["provider", "get", "--platform", "acme/corp"],
        &["provider", "get"],
        &["provider", "list", "--org", "acme", "--platform"],
        &["provider", "list"],
        &["provider", "login-file", "--platform", "corp"],
    ] {
        assert_eq!(e.run(bad).await.code, 2, "{bad:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// A new provider's client for the web interface is accepted beside the others; and who records Microsoft's by a name that is another for each client is told, but not refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_new_provider_has_a_client_for_the_web_interface() {
    let e = Env::new().await;
    for org in ["acme", "gamma", "delta"] {
        e.org_with_account(org).await;
    }
    let spec = |web: &str| json!({"audiences": ["a", web], "web_client_id": web});
    let has = |made: &Value, web: &str| {
        let made = &made["spec"];
        let told = json!({"audiences": made["audiences"], "web_client_id": made["web_client_id"]});
        assert_eq!(told, spec(web));
    };
    let twice = "two persons here";
    let given = [
        "--issuer=https://idp.example",
        "--client-id=a",
        "--web-client-id=w",
    ];
    let o = e
        .ok(&[&["provider", "create", "acme/corp"][..], &given].concat())
        .await;
    has(&o.json(), "w");
    assert!(!o.stderr.contains(twice), "{}", o.stderr);

    let issuer = "--issuer=https://login.microsoftonline.com/5a5a/v2.0";
    let of_microsoft = ["provider", "create", "gamma/corp", issuer, "--client-id=a"];
    let o = e.ok(&of_microsoft).await;
    assert!(o.stderr.contains(twice), "{}", o.stderr);
    let web = async |id: &str| {
        let id = format!("--web-client-id={id}");
        e.ok(&["provider", "update", "gamma/corp", &id]).await
    };
    let o = web("a").await;
    assert!(!o.stderr.contains(twice), "the one there is: {}", o.stderr);
    let o = web("w").await;
    has(&o.json(), "w");
    assert!(o.stderr.contains(twice), "{}", o.stderr);
    let by_oid = ["provider", "create", "delta/corp", issuer, "--client-id=a"];
    let o = e
        .ok(&[&by_oid[..], &["--web-client-id=w", "--subject-claim=oid"]].concat())
        .await;
    assert!(!o.stderr.contains(twice), "{}", o.stderr);
    assert!(o.stderr.contains("add --scope profile"), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// The code goes to a new file of its owner alone and nowhere else, and a recovery is confirmed.
#[tokio::test(flavor = "multi_thread")]
async fn a_code_for_the_super_admin_goes_to_a_file() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    let state = async || e.ok(&["org", "super-admin", "acme"]).await.json()["state"].clone();
    assert_eq!(state().await, "none");
    let status = async || {
        let shown = e.ok(&["org", "super-admin-status", "acme"]).await;
        shown.json()
    };
    let nothing = serde_json::json!({"state": "none", "passkey_count": 0});
    assert_eq!(status().await, nothing);
    let dir = tempfile::TempDir::new().unwrap();
    let out = dir.path().join("code");
    let file = out.to_str().unwrap();
    let new = ["org", "super-admin-code", "acme", "--out", file];
    let o = e.ok(&new).await;
    let code = std::fs::read_to_string(&out).unwrap();
    assert!(code.starts_with("torngate1."), "{code}");
    use std::os::unix::fs::PermissionsExt as _;
    let mode = std::fs::metadata(&out).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(!format!("{}{}", o.stdout, o.stderr).contains(code.trim()));
    assert!(status().await["code_expire_time"].is_string(), "it waits");
    // The file stays as it is.
    assert_eq!(e.run(&new).await.code, 1);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), code);

    let out = dir.path().join("recovery");
    let recover = ["org", "super-admin-code", "acme", "--recover", "--out"];
    let recover = [&recover[..], &[out.to_str().unwrap()]].concat();
    let o = e.run(&recover).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(o.stderr.contains("--confirm acme"), "{}", o.stderr);
    assert!(!out.exists(), "no code, no file");
    // Also where there never was an account.
    let confirmed = [&recover[..], &["--confirm=acme"]].concat();
    e.ok(&confirmed).await;
    let another = std::fs::read_to_string(&out).unwrap();
    assert!(
        another.starts_with("torngate1.") && another != code,
        "{another}"
    );
    std::fs::remove_file(&out).unwrap();

    // An answer that is lost, or has no code: the recovery may have taken effect. A refusal did not.
    let mut told = Vec::new();
    for status in [200, 403, 503] {
        let (api, _) = changing_provider(&e, Vec::new(), 9, status).await;
        told.push((e.exec(&confirmed, "key", &api).await, status != 403));
    }
    let got = counter();
    let mute = unanswering(&e, got.clone()).await;
    told.push((e.exec(&confirmed, "key", &mute).await, true));
    assert_eq!(count(&got), 1);
    told.push((e.exec(&confirmed, "key", &nowhere().await).await, false));
    for (n, (o, may_be)) in told.into_iter().enumerate() {
        assert_eq!(o.code, 1, "{n}: {}", o.stderr);
        let said = o.stderr.contains("may be blocked already");
        assert_eq!(said, may_be, "{n}: {}", o.stderr);
        assert!(!out.exists(), "{n}");
    }
    e.store.shutdown().await.unwrap();
}

/// A passkey of the super admin is removed by its name, in any words.
#[tokio::test(flavor = "multi_thread")]
async fn a_passkey_of_the_super_admin_is_removed_by_its_name() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    let remove = ["org", "remove-super-admin-passkey", "acme", "safe, office"];
    let o = e.run(&remove).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("the passkey"), "{}", o.stderr);
    let (api, sent) = changing_provider(&e, Vec::new(), 0, 200).await;
    let o = e.exec(&remove, "key", &api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(*sent.lock().unwrap(), [json!({"name": "safe, office"})]);
    e.store.shutdown().await.unwrap();
}

/// Roles are given, listed and taken back on an organization and on a project; what is wrong on the
/// command line is not sent.
#[tokio::test(flavor = "multi_thread")]
async fn roles_are_given_and_taken_back() {
    let e = Env::new().await;
    e.org_with_account("acme").await;
    e.ok(&["project", "create", "acme/web"]).await;
    let corp = "acme/corp";
    let idp = "https://idp.example";
    e.ok(&["provider", "create", corp, "--issuer", idp, "--client-id=t"])
        .await;
    let access = |rest: &[&'static str], on: &'static str| {
        let mut args = vec!["access"];
        args.extend_from_slice(rest);
        args.extend(on.split(' '));
        args
    };
    const ORG: &str = "--org acme";
    const WEB: &str = "--project acme/web";
    let refused = async |args: &[&str], code: i32, why: &str| {
        let o = e.run(args).await;
        assert_eq!(o.code, code, "{args:?}: {}", o.stderr);
        assert!(o.stderr.contains(why), "{args:?}: {}", o.stderr);
    };

    let o = e
        .ok(&access(&["grant", "admin", "user:corp/ann"], ORG))
        .await;
    assert!(o.stderr.contains("one administrator"), "{}", o.stderr);
    let ann = o.json();
    assert_eq!(
        ann["metadata"]["node"],
        json!({"kind": "organization", "org": "acme"})
    );
    let o = e
        .ok(&access(&["grant", "admin", "user:corp/b/ob"], ORG))
        .await;
    assert_eq!(o.stderr, IN_ACME);
    let bob = o.json()["metadata"]["uid"].as_str().unwrap().to_owned();
    let o = e
        .ok(&access(&["grant", "viewer", "group:corp/ops"], WEB))
        .await;
    assert_eq!(o.stderr, IN_ACME);
    let ops = o.json()["metadata"]["uid"].as_str().unwrap().to_owned();
    refused(
        &access(&["grant", "viewer", "group:corp/ops"], WEB),
        1,
        "ALREADY_EXISTS",
    )
    .await;
    refused(
        &access(&["grant", "viewer", "user:none/ann"], WEB),
        1,
        "INVALID_ARGUMENT",
    )
    .await;
    // No provider is asked whether it names groups by a name: the API says that there is no such group.
    let nobody = "group:local/00000000-0000-0000-0000-000000000007";
    refused(
        &access(&["grant", "viewer", nobody], WEB),
        1,
        "no group of local users",
    )
    .await;

    let own = e.ok(&access(&["list"], WEB)).await.stdout;
    let pad = " ".repeat(34);
    let row = format!("{ops}  viewer  group:corp/ops  orgs/acme/projects/web  yes\n");
    let head = "ROLE    GIVEN TO        ON                      COUNTS\n";
    assert_eq!(own, format!("ID  {pad}{head}{row}"));
    let all = e.ok(&access(&["list", "--inherited"], WEB)).await.stdout;
    assert!(all.contains("user:corp/ann") && all.contains(&ops), "{all}");
    let json = access(&["list", "--inherited", "-o", "json"], WEB);
    let policy = e.ok(&json).await.json();
    assert_eq!(policy["inherited_hidden"], false);
    assert_eq!(policy["bindings"].as_array().unwrap().len(), 3);

    // A group known by its name alone.
    e.ok(&["provider", "update", corp, "--groups-are-names=true"])
        .await;
    let dev = ["grant", "viewer", "group:corp/dev"];
    refused(&access(&dev, WEB), 1, "names groups by name").await;
    let listed = e.ok(&access(&["list"], WEB)).await.stdout;
    assert!(!listed.contains("dev"), "{listed}");
    e.ok(&access(&[&dev[..], &["--confirm", "corp"]].concat(), WEB))
        .await;

    let revoke = |id: &str, on: &[&str]| {
        let args = [&["access", "revoke", id], on].concat();
        args.into_iter().map(str::to_owned).collect::<Vec<_>>()
    };
    let run = async |args: Vec<String>| {
        let args: Vec<_> = args.iter().map(String::as_str).collect();
        e.run(&args).await
    };
    let o = run(revoke(&ops, &["--project", "acme/web"])).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, IN_ACME));
    // An id is one part of the path, whatever is in it.
    for id in [&ops[..], "a/../b?c"] {
        let o = run(revoke(id, &["--project", "acme/web"])).await;
        assert_eq!(o.code, 1, "{id}");
        assert!(o.stderr.contains("NOT_FOUND"), "{id}: {}", o.stderr);
    }
    let o = run(revoke(&bob, &["--org", "acme"])).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stderr.contains("one administrator"), "{}", o.stderr);

    for bad in ["corp/ann", "user:ann", "mail:corp/ann", "user:corp/"] {
        refused(
            &["access", "grant", "viewer", bad, "--org", "acme"],
            2,
            "PROVIDER/ID",
        )
        .await;
    }
    refused(&["access", "list"], 1, "--org").await;
    refused(&["access", "list"], 1, "--folder ORG/FOLDER").await;
    let both = ["access", "list", "--org", "acme", "--project", "acme/web"];
    refused(&both, 1, "not both").await;

    // The project of the environment gives way to --org; one given on the command line does not,
    // though it is the same: nothing is given then.
    let in_web = async |args: &[&str]| {
        let args: Vec<_> = args.iter().map(|a| (*a).to_owned()).collect();
        let var = Some(("TORNGAT_PROJECT", "acme/web"));
        exec_with(&e, &e.api, &args, var, b"").await
    };
    let of_org = ["access", "grant", "auditor", "user:corp/eve", "--org=acme"];
    let same = "--project=acme/web";
    for args in [
        [&of_org[..], &[same]].concat(),
        [&[same], &of_org[..]].concat(),
    ] {
        let o = in_web(&args).await;
        assert_eq!(o.code, 1, "{args:?}: {}", o.stdout);
        assert!(o.stderr.contains("not both"), "{args:?}: {}", o.stderr);
    }
    let o = in_web(&of_org).await;
    assert_eq!(o.json()["metadata"]["node"]["kind"], "organization");
    let o = in_web(&["access", "list"]).await;
    assert!(o.stdout.contains("orgs/acme/projects/web"), "{}", o.stdout);
    assert!(!o.stdout.contains("eve"), "{}", o.stdout);
    let o = e.ok(&["provider", "disable", corp]).await;
    assert!(o.stderr.contains("no administrator"), "{}", o.stderr);

    let roles = e.ok(&["role", "list"]).await.stdout;
    assert!(
        roles.starts_with("NAME") && roles.contains("\nviewer "),
        "{roles}"
    );
    let viewer = e.ok(&["role", "show", "viewer"]).await.json();
    let holds = viewer["permissions"].as_array().unwrap();
    assert!(holds.contains(&json!("compute.instances.get")), "{viewer}");
    refused(&["role", "show", "none"], 1, "NOT_FOUND").await;
    e.store.shutdown().await.unwrap();
}

/// A role is given, shown and taken back on a folder with `--folder`, which is the only place that is
/// named then; a project of the environment gives way to it.
#[tokio::test(flavor = "multi_thread")]
async fn roles_on_a_folder() {
    let e = Env::new().await;
    e.org_with_account("acme").await;
    e.ok(&["project", "create", "acme/web"]).await;
    let idp = "https://idp.example";
    let corp = "acme/corp";
    e.ok(&["provider", "create", corp, "--issuer", idp, "--client-id=t"])
        .await;
    e.ok(&["folder", "create", "acme/eng"]).await;
    e.ok(&["folder", "create", "acme/team", "--parent=eng"])
        .await;
    let in_web = async |args: &[&str]| {
        let args: Vec<_> = args.iter().map(|a| (*a).to_owned()).collect();
        let var = Some(("TORNGAT_PROJECT", "acme/web"));
        let o = exec_with(&e, &e.api, &args, var, b"").await;
        let said = if args[1] == "list" { "" } else { IN_ACME };
        assert_eq!((o.code, o.stderr.as_str()), (0, said), "{args:?}");
        o
    };
    let grant = ["access", "grant", "viewer", "user:corp/ann"];
    let made = in_web(&[&grant[..], &["--folder=acme/eng"]].concat()).await;
    let made = made.json();
    let eng = json!({"kind": "folder", "org": "acme", "folder": "eng"});
    assert_eq!(made["metadata"]["node"], eng);
    let id = made["metadata"]["uid"].as_str().unwrap();

    let shows = async |of: &str, rest: &[&str]| {
        let args = [&["access", "list", of], rest].concat();
        in_web(&args).await.stdout.contains(id)
    };
    assert!(shows("--folder=acme/eng", &[]).await);
    assert!(!shows("--folder=acme/team", &[]).await);
    assert!(shows("--folder=acme/team", &["--inherited"]).await);
    assert!(shows("--folder=acme/eng", &["--role=viewer"]).await);

    for other in ["--org=acme", "--project=acme/web"] {
        let args = [&grant[..], &["--folder=acme/team", other]].concat();
        let o = e.run(&args).await;
        assert_eq!(o.code, 1, "{other}: {}", o.stdout);
        assert!(o.stderr.contains("give one of"), "{other}: {}", o.stderr);
    }
    assert!(!shows("--folder=acme/team", &[]).await);
    let o = e.run(&["access", "list", "--folder=eng"]).await;
    assert_eq!(o.code, 2, "{}", o.stderr);

    in_web(&["access", "revoke", id, "--folder=acme/eng"]).await;
    assert!(!shows("--folder=acme/eng", &[]).await);
    e.store.shutdown().await.unwrap();
}

/// Why somebody has a permission on a folder or a project: the outcome, and what it is made of. What has no
/// answer is refused before anything is sent.
#[tokio::test(flavor = "multi_thread")]
async fn why_somebody_has_a_permission() {
    let e = Env::new().await;
    e.org_with_account("acme").await;
    e.ok(&["project", "create", "acme/web"]).await;
    let (idp, client) = ("--issuer=https://idp.example", "--client-id=t");
    e.ok(&["provider", "create", "acme/corp", idp, client])
        .await;
    e.ok(&["folder", "create", "acme/eng"]).await;
    let grant = [
        "access",
        "grant",
        "viewer",
        "user:corp/ann",
        "--project=acme/web",
    ];
    e.ok(&grant).await;
    let list = ["access", "list", "--project=acme/web", "-o", "json"];
    let id = e.ok(&list).await.json()[0]["metadata"]["uid"].clone();
    let id = id.as_str().unwrap();
    let asks = ["access", "troubleshoot", "--principal=user:corp/ann"];
    let (get, create) = (
        "--permission=network.networks.get",
        "--permission=tenancy.projects.create",
    );
    let not_checked = "Not checked: their sign-in or key; constraints and quotas; the resource itself; what \
                       giving a role takes too; any other permission that a request needs\n";

    let o = e
        .run(&[&asks[..], &[get, "--project=acme/web"]].concat())
        .await;
    let web = "orgs/acme/projects/web";
    let first = format!("allowed: network.networks.get on {web} for user:corp/ann\n");
    let gives = format!("role binding {id}, viewer to user:corp/ann on {web}: gives it\n");
    assert_eq!(
        (o.code, o.stdout),
        (0, first + &gives + not_checked),
        "{}",
        o.stderr
    );

    let of = [create, "--folder=acme/eng", "--no-groups"];
    let o = e.run(&[&asks[..], &of].concat()).await;
    let first = "denied: tenancy.projects.create on orgs/acme/folders/eng for user:corp/ann\n";
    let roles = "Roles that would give it: editor, admin\n";
    assert_eq!(
        (o.code, o.stdout),
        (0, format!("{first}{roles}{not_checked}"))
    );

    let of = [
        create,
        "--org=acme",
        "--group=ops",
        "--group=dev",
        "-o",
        "json",
    ];
    let told = e.ok(&[&asks[..], &of].concat()).await.json();
    assert_eq!(told["access"], "denied");
    assert_eq!(told["principal"]["groups_stated"], true);

    let outsider = "--principal=user:partner:corp/ann";
    for (args, why) in [
        (
            ["access", "troubleshoot", outsider, get, "--org=acme"],
            "administrator of that organization",
        ),
        (
            [asks[0], asks[1], asks[2], get, "--org=acme"],
            "is asked on a project,",
        ),
        (
            [
                "access",
                "troubleshoot",
                "--principal=group:corp/ops",
                get,
                "--org=acme",
            ],
            "Give a user",
        ),
    ] {
        let o = e.run(&args).await;
        assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{args:?}");
        assert!(o.stderr.contains(why), "{args:?}: {}", o.stderr);
    }
    e.store.shutdown().await.unwrap();
}

/// The roles that an organization makes for itself: made, listed with the predefined ones, given by
/// their owner, changed and deleted; what is refused says what to do.
#[tokio::test(flavor = "multi_thread")]
async fn an_organization_s_own_roles() {
    let e = Env::new().await;
    let refused = async |args: &[&str], why: &str| {
        let o = e.run(args).await;
        assert_eq!(o.code, 1, "{args:?}: {}", o.stdout);
        assert!(o.stderr.contains(why), "{args:?}: {}", o.stderr);
    };
    e.org_with_account("acme").await;
    e.ok(&["project", "create", "acme/web"]).await;
    e.ok(&[
        "provider",
        "create",
        "acme/corp",
        "--issuer=https://idp.example",
        "--client-id=t",
    ])
    .await;
    let (get, list) = ("network.networks.get", "network.networks.list");
    let both = format!("--permission={get},{list}");
    let made = ["role", "create", "acme/ops", &both, "--title=Ops"];
    let made = e.ok(&made).await.json();
    assert_eq!(made["owner"], "organization");
    assert_eq!(made["permissions"], json!([get, list]));
    let more = ["role", "create", "acme/ops", "--permission", get];
    refused(&more, "ALREADY_EXISTS").await;
    let typo = "--permission=network.networks.get,network.network.list";
    let typo = ["role", "create", "acme/x", typo];
    refused(&typo, "no such permission: network.network.list").await;

    let rows = e.ok(&["role", "list", "--org=acme"]).await.stdout;
    let names: Vec<Vec<_>> = rows
        .lines()
        .map(|l| l.split_whitespace().take(2).collect())
        .collect();
    assert_eq!(names[0], ["NAME", "OWNER"]);
    assert!(names.contains(&vec!["viewer", "-"]), "{rows}");
    assert!(names.contains(&vec!["ops", "organization"]), "{rows}");
    assert!(!rows.contains("platform."), "{rows}");
    assert_eq!(e.ok(&["role", "show", "acme/ops"]).await.json(), made);
    let viewer = e.ok(&["role", "show", "acme/viewer"]).await.json();
    assert_eq!(viewer, e.ok(&["role", "show", "viewer"]).await.json());

    // By its owner alone, never by its name.
    let grant = [
        "access",
        "grant",
        "ops",
        "user:corp/ann",
        "--project=acme/web",
    ];
    refused(&grant, "INVALID_ARGUMENT").await;
    let given = e
        .ok(&[&grant[..], &["--role-owner=organization"]].concat())
        .await;
    let given = given.json();
    assert_eq!(given["spec"]["role_uid"], made["uid"]);
    let rows = e.ok(&["access", "list", "--project=acme/web"]).await.stdout;
    assert!(rows.contains("ops (organization's)"), "{rows}");
    let of = async |rest: &[&str]| {
        let args = [
            &["access", "list", "--project=acme/web", "--role=ops"],
            rest,
        ]
        .concat();
        e.ok(&args).await.stdout.contains("user:corp/ann")
    };
    assert!(of(&["--role-owner=organization"]).await && !of(&[]).await);
    // Given on the organization it is had in the project too, which only --inherited shows.
    let zed = ["access", "grant", "ops", "user:corp/zed", "--org=acme"];
    let own = "--role-owner=organization";
    let zed = e.ok(&[&zed[..], &[own]].concat()).await.json();
    e.ok(&["access", "grant", "viewer", "user:corp/eve", "--org=acme"])
        .await;
    let who = async |rest: &[&str]| {
        let args = [&["access", "list", "--project=acme/web"], rest].concat();
        let o = e.ok(&args).await;
        let who = ["ann", "zed", "eve"].map(|id| o.stdout.contains(&format!("user:corp/{id}")));
        (who, o.stderr)
    };
    let none = String::new();
    let ops = "--role=ops";
    assert_eq!(who(&[ops, own]).await, ([true, false, false], none.clone()));
    let all = [ops, own, "--inherited"];
    assert_eq!(who(&all).await, ([true, true, false], none.clone()));
    let json = [&all[..], &["-o=json"]].concat();
    let json = [&["access", "list", "--project=acme/web"], &json[..]].concat();
    let policy = e.ok(&json).await.json();
    assert_eq!(policy["bindings"].as_array().unwrap().len(), 2, "{policy}");
    let viewers = who(&["--role=viewer", "--inherited"]).await;
    assert_eq!(viewers, ([false, false, true], none));
    // Without the owner nobody has it, and why is said.
    for rest in [&[ops][..], &[ops, "--inherited"]] {
        let (found, said) = who(rest).await;
        assert_eq!(found, [false; 3], "{rest:?}");
        assert!(
            said.contains("only the predefined role"),
            "{rest:?}: {said}"
        );
    }
    let zed = zed["metadata"]["uid"].as_str().unwrap();
    e.ok(&["access", "revoke", zed, "--org=acme"]).await;
    let with = async |permission: &str| {
        let args = ["role", "list", "--org=acme", "--permission", permission];
        e.ok(&args).await.stdout.contains("ops ")
    };
    assert!(with(get).await && !with("compute.images.list").await);
    let delete = ["role", "delete", "acme/ops"];
    refused(&delete, given["metadata"]["uid"].as_str().unwrap()).await;

    let update = async |rest: &[&str]| {
        let args = [&["role", "update", "acme/ops"], rest].concat();
        e.ok(&args).await.json()
    };
    let images = "compute.images.list";
    let changed = update(&["--add", images, "--remove", get]).await;
    assert_eq!(changed["permissions"], json!([images, list]));
    assert_eq!(
        (&changed["title"], &changed["uid"]),
        (&json!("Ops"), &made["uid"])
    );
    let changed = update(&["--title=", "--permission", get]).await;
    assert_eq!(changed["permissions"], json!([get]));
    assert_eq!(changed["title"], "");
    let typo = ["role", "update", "acme/ops", "--remove", images];
    refused(&typo, "does not hold").await;
    refused(&["role", "update", "acme/ops"], "nothing to change").await;
    let predefined = ["role", "update", "acme/viewer", "--add", images];
    refused(&predefined, "predefined role").await;
    refused(&["role", "delete", "acme/viewer"], "predefined role").await;
    for bad in ["ops", "acme/a/b", "acme/Ops", "/ops"] {
        let o = e.run(&["role", "delete", bad]).await;
        assert_eq!(o.code, 2, "{bad}: {}", o.stderr);
    }

    let id = given["metadata"]["uid"].as_str().unwrap();
    e.ok(&["access", "revoke", id, "--project=acme/web"]).await;
    e.ok(&delete).await;
    refused(&["role", "show", "acme/ops"], "NOT_FOUND").await;
    e.store.shutdown().await.unwrap();
}

/// What is added to a role is added to what it holds when it is written: changed by someone else
/// since it was read, it is read again.
#[tokio::test(flavor = "multi_thread")]
async fn a_role_changed_meanwhile_is_read_again() {
    let e = Env::new().await;
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = sent.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let seen = seen.clone();
        async move {
            use axum::response::IntoResponse as _;
            let reads = req.method() == "GET";
            let body = axum::body::to_bytes(req.into_body(), usize::MAX);
            let body = body.await.unwrap();
            let mut seen = seen.lock().unwrap();
            if reads {
                let (held, etag) = if seen.is_empty() {
                    ("a", "1")
                } else {
                    ("b", "2")
                };
                let role = json!({"owner": "organization", "etag": etag, "permissions": [held],
                                  "inactive_permissions": ["old\u{1b}[2J\nx"]});
                return axum::Json(role).into_response();
            }
            seen.push(serde_json::from_slice::<Value>(&body).unwrap());
            let status = [409, 200, 403][seen.len() - 1];
            let status = axum::http::StatusCode::from_u16(status).unwrap();
            (status, axum::Json(json!({}))).into_response()
        }
    });
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let api = serve_app(app, Listener::Loopback, chain, key).await;
    let args = ["role", "update", "acme/ops", "--add=x.c"];
    let o = e.exec(&args, "key", &api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    // What is set aside is told once, when it is gone, in one line and as no terminal acts on it.
    assert_eq!(
        o.stderr.matches("were taken out").count(),
        1,
        "{}",
        o.stderr
    );
    let said = o.stderr.strip_prefix(IN_ACME).unwrap();
    assert_eq!(said.lines().count(), 1, "{}", o.stderr);
    assert!(!o.stderr.contains('\u{1b}'), "{}", o.stderr);
    let o = e.exec(&args, "key", &api).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(!o.stderr.contains("taken out"), "{}", o.stderr);
    let want = [
        json!({"etag": "1", "permissions": ["a", "x.c"]}),
        json!({"etag": "2", "permissions": ["b", "x.c"]}),
        json!({"etag": "2", "permissions": ["b", "x.c"]}),
    ];
    assert_eq!(*sent.lock().unwrap(), want);
    e.store.shutdown().await.unwrap();
}

/// A role that was deleted and made again while `--add` was tried is another one: what was meant for
/// the first is not sent to it.
#[tokio::test(flavor = "multi_thread")]
async fn a_role_made_again_meanwhile_is_not_changed() {
    let e = Env::new().await;
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = sent.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        use axum::response::IntoResponse as _;
        let mut seen = seen.lock().unwrap();
        seen.push(req.method().to_string());
        let writes = seen.iter().filter(|m| *m == "PATCH").count();
        let answer = if req.method() == "GET" {
            let uid = ["one", "two"][writes];
            axum::Json(json!({"owner": "organization", "uid": uid, "etag": uid,
                              "permissions": ["a"]}))
            .into_response()
        } else {
            let status = [409, 200][writes - 1];
            let status = axum::http::StatusCode::from_u16(status).unwrap();
            (status, axum::Json(json!({}))).into_response()
        };
        async move { answer }
    });
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let api = serve_app(app, Listener::Loopback, chain, key).await;
    let o = e
        .exec(&["role", "update", "acme/ops", "--add=x.c"], "key", &api)
        .await;
    assert_eq!(*sent.lock().unwrap(), ["GET", "PATCH", "GET"]);
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("made again"), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// Deny rules are made, listed and deleted. Neither the organization nor the project of one is ever
/// taken from the variable, and a damaged one is seen and deleted.
#[tokio::test(flavor = "multi_thread")]
async fn deny_rules_are_made_listed_and_deleted() {
    let e = Env::new().await;
    let split = |args: &str| args.split(' ').map(str::to_owned).collect::<Vec<_>>();
    let run = async |args: &str| e.run(&args.split(' ').collect::<Vec<_>>()).await;
    let ok = async |args: &str| {
        let o = run(args).await;
        assert_eq!(o.code, 0, "{args}: {}", o.stderr);
        o
    };
    let refused = async |args: &str, code: i32, why: &str| {
        let o = run(args).await;
        assert_eq!(o.code, code, "{args}: {}", o.stderr);
        assert!(o.stderr.contains(why), "{args}: {}", o.stderr);
    };
    e.org_with_account("acme").await;
    ok("project create acme/prod").await;
    ok("provider create acme/corp --issuer https://idp.example --client-id=t").await;

    let made = "deny-rule create acme/no-deletes --project acme/prod --for all \
                --except group:corp/ops --permission storage.volumes.delete \
                --permission compute.instances.delete";
    let o = ok(made).await;
    let take_back =
        |rule: &str| format!("{IN_ACME}to take it back: torngat deny-rule delete acme/{rule}\n");
    assert_eq!(o.stderr, take_back("no-deletes"));
    let rule = o.json();
    let node = json!({"kind": "project", "org": "acme", "project": "prod"});
    assert_eq!(rule["metadata"]["node"], node);
    assert_eq!(ok("deny-rule show acme/no-deletes").await.json(), rule);
    refused(made, 1, "ALREADY_EXISTS").await;

    // What the rule is on is said on the command line; the variable changes nothing.
    let in_prod = async |args: &str| {
        let var = Some(("TORNGAT_PROJECT", "acme/prod"));
        exec_with(&e, &e.api, &split(args), var, b"").await
    };
    let suspension =
        "deny-rule create acme/suspension --for users --for service_accounts --changes";
    for o in [run(suspension).await, in_prod(suspension).await] {
        assert_eq!(o.code, 1, "{}", o.stdout);
        for named in ["--project ORG/PROJECT", "--whole-org", "nothing was done"] {
            assert!(o.stderr.contains(named), "{named}: {}", o.stderr);
        }
    }
    let both = format!("{suspension} --whole-org --project acme/prod");
    refused(&both, 1, "not both").await;
    let rules = ok("deny-rule list --org acme -o json").await.json();
    assert_eq!(rules.as_array().unwrap().len(), 1);
    let o = in_prod(&format!("{suspension} --whole-org")).await;
    assert_eq!(o.stderr, take_back("suspension"));
    assert_eq!(o.json()["metadata"]["node"]["kind"], "organization");

    let listed = ok("deny-rule list --org acme").await;
    assert_eq!(listed.stderr, "");
    let rows = listed.stdout.lines();
    let rows: Vec<_> = rows
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        rows,
        [
            "NAME ON FOR EXCEPT DENIES STATE",
            "no-deletes orgs/acme/projects/prod all group:corp/ops \
             storage.volumes.delete,compute.instances.delete active",
            "suspension orgs/acme users,service_accounts - changes active",
        ]
    );

    // Not sent, or refused by the API.
    let new = "deny-rule create acme/x";
    for (args, code, why) in [
        (format!("{new} --changes"), 2, "--for"),
        (format!("{new} --for all"), 2, "--permission"),
        (format!("{new} --for ann --changes"), 2, "PROVIDER/ID"),
        (
            format!("{new} --whole-org --for users --except all --changes"),
            1,
            "let everyone through",
        ),
        (
            format!("{new} --for all --changes --project umbrella/prod"),
            1,
            "not of the organization",
        ),
        (
            format!("{new} --whole-org --for all --permission no.such.one"),
            1,
            "no such permission",
        ),
        (
            format!("{new} --for all --permission volumes"),
            2,
            "a permission, such as",
        ),
        ("deny-rule delete suspension".into(), 2, "ORG/RULE"),
        ("deny-rule list".into(), 2, "--org"),
        (
            "deny-rule list --org acme --project acme/prod".into(),
            1,
            "for create only",
        ),
        (
            "deny-rule delete acme/suspension --project acme/prod".into(),
            1,
            "for create only",
        ),
    ] {
        refused(&args, code, why).await;
    }
    // The variable gives a delete no organization either.
    let o = in_prod("deny-rule delete suspension").await;
    assert_eq!(o.code, 2, "{}", o.stdout);
    let rules = ok("deny-rule list --org acme -o json").await.json();
    assert_eq!(rules.as_array().unwrap().len(), 2);

    // Damaged: listed with what to do, and deleted by its name.
    let at = Key::new("iam", ["orgs", "acme", "denyrules", "bad_one"]).unwrap();
    let put = e.store.put(at, b"{}".to_vec(), Precondition::Absent);
    put.await.unwrap();
    let o = ok("deny-rule list --org acme").await;
    let row = o.stdout.lines().find(|l| l.starts_with("bad_one")).unwrap();
    assert!(row.ends_with("unreadable"), "{row}");
    let how = "torngat deny-rule delete acme/bad_one\n";
    assert!(o.stderr.contains(how), "{}", o.stderr);
    for rule in ["bad_one", "suspension", "no-deletes"] {
        let gone = ok(&format!("deny-rule delete acme/{rule}")).await;
        assert_eq!(gone.json(), json!({}));
    }
    refused("deny-rule show acme/suspension", 1, "NOT_FOUND").await;

    // A group known by its name alone, as an exception: said, and the rule is made.
    ok("provider update acme/corp --groups-are-names=true").await;
    let by_name = "a group deleted and made again";
    let new = "deny-rule create acme/by-name --whole-org --changes";
    let o = ok(&format!("{new} --for all --except group:corp/ops")).await;
    assert_eq!(o.stderr.matches(by_name).count(), 1, "{}", o.stderr);
    // First: the reads of the providers after it can take their time.
    assert!(o.stderr.starts_with(&take_back("by-name")), "{}", o.stderr);
    ok("deny-rule delete acme/by-name").await;
    let o = ok(&format!(
        "{new} --for group:corp/ops --except user:corp/ann"
    ))
    .await;
    assert_eq!(o.stderr, take_back("by-name"));

    // An identifier that could be taken for two of the list.
    let odd = [
        "deny-rule",
        "create",
        "acme/odd",
        "--whole-org",
        "--changes",
    ];
    let odd = [&odd[..], &["--for=user:corp/a, b", "--for=user:corp/c"]].concat();
    e.ok(&odd).await;
    let listed = ok("deny-rule list --org acme").await.stdout;
    let who = "\"user:corp/a, b\",user:corp/c ";
    assert!(listed.contains(who), "{listed}");
    refused("deny-rule delete acme/suspension", 1, "NOT_FOUND").await;
    e.store.shutdown().await.unwrap();
}

/// #559: two organizations agree that the people of one come into the other: each says its half, and
/// the list says whether the other does.
#[tokio::test(flavor = "multi_thread")]
async fn organizations_let_people_in_and_out() {
    let e = Env::new().await;
    let run = async |args: &str| e.run(&args.split(' ').collect::<Vec<_>>()).await;
    let ok = async |args: &str| {
        let o = run(args).await;
        assert_eq!(o.code, 0, "{args}: {}", o.stderr);
        o
    };
    let refused = async |args: &str, code: i32, why: &str| {
        let o = run(args).await;
        assert_eq!(o.code, code, "{args}: {}", o.stderr);
        assert!(o.stderr.contains(why), "{args}: {}", o.stderr);
    };
    // Neither the spaces between the columns nor those at the end of a line.
    let table = async |org: &str| {
        let listed = ok(&format!("external-org list --org {org}")).await.stdout;
        let line = |l: &str| l.split_whitespace().collect::<Vec<_>>().join(" ");
        listed.lines().map(line).collect::<Vec<_>>()
    };
    const HEAD: &str = "ORGANIZATION INBOUND OUTBOUND";
    ok("org create acme").await;
    ok("org create partner").await;
    ok("external-org set acme/partner --inbound").await;
    assert_eq!(table("acme").await, [HEAD, "partner waiting no"]);
    ok("external-org set partner/acme --inbound --outbound").await;
    assert_eq!(table("acme").await, [HEAD, "partner agreed no"]);
    assert_eq!(table("partner").await, [HEAD, "acme waiting agreed"]);
    let one = ok("external-org show partner/acme").await.json();
    assert_eq!(one["inbound_state"], "waiting");
    // What is not given is not allowed any more.
    ok("external-org set partner/acme --inbound").await;
    assert_eq!(table("acme").await, [HEAD, "partner waiting no"]);
    ok("external-org delete partner/acme").await;
    refused("external-org get partner/acme", 1, "NOT_FOUND").await;
    refused("external-org set acme/partner", 2, "--inbound").await;
    refused("external-org set partner --inbound", 2, "ORG/OTHER").await;
    refused("external-org set acme/acme --inbound", 1, "not its own").await;
    refused("external-org list", 2, "--org").await;
    refused(
        "external-org list --org acme --project acme/x",
        1,
        "--project",
    )
    .await;
    e.store.shutdown().await.unwrap();
}

/// #561: limits with a formula are made, listed, changed and deleted, with the formula from the
/// command line or a file; a request that one refuses, or that has no answer, says which and how to
/// see it; and when they cannot be read, that nothing was made and how all are deleted.
#[tokio::test(flavor = "multi_thread")]
async fn custom_constraints_are_made_changed_and_deleted() {
    let e = Env::new().await;
    // The stand-in knows no CEL: a formula is false, has no answer or is true by a word in it.
    let program = testing::FormulaProgram::start(e.dir.path().join("formulas"), |asked| {
        if asked["op"] == "check" {
            return testing::FormulaProgram::takes_all(asked);
        }
        let said = asked["formulas"].as_array().unwrap().iter();
        let said = said.map(|f| match f.as_str().unwrap() {
            f if f.contains("vcpus") => json!({"value": false}),
            f if f.contains("labels") => json!({"failed": "missing_key"}),
            _ => json!({"value": true}),
        });
        Some(said.collect())
    });
    let mut state = testing::state(&e.store, e.dir.path());
    state.formulas = program.formulas();
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let api = serve_api(state, Listener::Loopback, chain, key).await;
    let run = async |args: &[&str]| e.exec(args, "key", &api).await;
    let ok = async |args: &[&str]| {
        let o = run(args).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        o
    };
    let refused = async |args: &[&str], code: i32, why: &str| {
        let o = run(args).await;
        assert_eq!(o.code, code, "{args:?}: {}", o.stderr);
        assert!(o.stderr.contains(why), "{args:?}: {}", o.stderr);
        o.stderr
    };
    let limit = |rest: &[&'static str]| [&["custom-constraint"], rest].concat();
    ok(&["org", "create", "acme"]).await;
    ok(&["project", "create", "acme/web"]).await;

    let small = "resource.spec.vcpus <= 8";
    let made = limit(&[
        "create",
        "acme/size",
        "--kind",
        "instance",
        "--expression",
        small,
        "--message",
        "At most 8 vCPUs.",
    ]);
    let o = ok(&made).await;
    let take_back = "to take it back: torngat custom-constraint delete acme/size\n";
    assert_eq!(o.stderr, format!("{IN_ACME}{take_back}"));
    let shown = o.json();
    assert_eq!(shown["on"], json!(["create", "update"]), "both by default");
    assert_eq!(shown["expression"], small);
    assert_eq!(ok(&limit(&["show", "acme/size"])).await.json(), shown);
    refused(&made, 1, "ALREADY_EXISTS").await;

    // From a file, without the space around it, and on several lines.
    let file = e.dir.path().join("team.cel");
    std::fs::write(&file, "\nresource.labels['team']\n  != ''\n\n").unwrap();
    let from_file = ["--expression-file", "team.cel", "--message", "A team."];
    let team = limit(&["create", "acme/team", "--kind=volume", "--on=create"]);
    let team = ok(&[&team[..], &from_file].concat()).await.json();
    assert_eq!(team["expression"], "resource.labels['team']\n  != ''");
    assert_eq!(team["on"], json!(["create"]));
    // As some editors end a line, it is the same formula.
    std::fs::write(&file, "resource.labels['team']\r\n  != ''\r\n").unwrap();
    let again = limit(&["update", "acme/team", "--expression-file=team.cel"]);
    assert_eq!(ok(&again).await.json(), team);
    let listed = ok(&limit(&["list", "--org", "acme"])).await.stdout;
    let rows = listed.lines();
    let rows: Vec<_> = rows
        .map(|l| l.split_whitespace().collect::<Vec<_>>().join(" "))
        .collect();
    assert_eq!(
        rows,
        [
            "NAME KIND ON FORMULA MESSAGE",
            "size instance create,update resource.spec.vcpus <= 8 At most 8 vCPUs.",
            "team volume create resource.labels['team'] != '' A team.",
        ]
    );

    // Refused: with the message, the limit's name and the command that shows it.
    let vm = "--project acme/web instance create vm --vcpus 9 --memory-mib 64";
    let vm: Vec<_> = vm.split(' ').collect();
    let said = refused(&vm, 1, "CONSTRAINT_VIOLATED: At most 8 vCPUs.").await;
    let see = "torngat custom-constraint show acme/size\n";
    assert!(said.contains(see), "{said}");
    let label = "resource.labels['team'] == 'a'";
    let change = limit(&["update", "acme/size", "--expression", label]);
    let changed = ok(&change).await.json();
    assert_eq!(changed["expression"], label);
    for kept in ["on", "message", "kind", "create_time"] {
        assert_eq!(changed[kept], shown[kept], "{kept}");
    }
    let said = refused(&vm, 1, "CONSTRAINT_FAILED: custom/size of orgs/acme").await;
    assert!(said.contains(see), "{said}");
    assert!(said.contains("again does not help"), "{said}");
    assert!(!said.contains("may have been made"), "{said}");
    let change = limit(&["update", "acme/size", "--on=update", "--message=No."]);
    let changed = ok(&change).await.json();
    assert_eq!(
        (&changed["on"], &changed["message"], &changed["expression"]),
        (&json!(["update"]), &json!("No."), &json!(label))
    );
    ok(&vm).await;

    // Tried on one that is there, on one in a file, and as a change of the one to the other.
    let object = json!({"name": "vm", "spec": {"vcpus": 3, "memory_mib": 64}});
    std::fs::write(e.dir.path().join("vm.json"), object.to_string()).unwrap();
    let trial =
        |rest: &[&'static str]| limit(&[&["test", "--org=acme", "--kind=instance"], rest].concat());
    let there = "--existing=web/vm";
    let file = "--object-file=vm.json";
    let given = [file, "--in-project=shop", "--tag=env=prod"];
    for (on, project, cpus) in [
        (&[there][..], "web", [0, 9]),
        (&given, "shop", [0, 3]),
        (&[there, file], "web", [9, 3]),
    ] {
        let formula = "--expression-file=team.cel";
        let said = ok(&trial(&[&[formula], on].concat())).await.json();
        assert_eq!(said["result"], "no_answer", "{on:?}: {said}");
        assert!(said["reason"].is_string(), "{on:?}: {said}");
        let input = &program.asked().pop().unwrap()["input"];
        let of = |object: &str| input[object]["spec"]["vcpus"].clone();
        assert_eq!([of("old"), of("resource")], cpus.map(|n| json!(n)));
        assert_eq!(input["project"]["name"], project);
        let tags = json!({"env": "prod"});
        assert_eq!(input["project"]["tags"] == tags, project == "shop");
    }
    let small = ok(&trial(&[there, "--expression", small])).await.json();
    assert_eq!(small, json!({"result": "false"}));
    let yes = ok(&trial(&[there, "--expression=true"])).await.json();
    assert_eq!(yes, json!({"result": "true"}));
    refused(
        &trial(&["--existing=web/none", "--expression=true"]),
        1,
        "NOT_FOUND",
    )
    .await;

    // Not sent.
    let asked = program.asked().len();
    let key_file = std::fs::read_to_string(e.dir.path().join("key")).unwrap();
    std::fs::write(e.dir.path().join("pasted"), key_file).unwrap();
    let no_file = "--object-file=team.cel";
    for (args, code, why) in [
        (trial(&[there]), 2, "--expression"),
        (trial(&["--expression=true"]), 2, "--object-file"),
        (trial(&["--expression=true", file]), 2, "--in-project"),
        (
            trial(&["--expression=true", there, "--in-project=web"]),
            2,
            "cannot be used with",
        ),
        (
            trial(&["--expression=true", there, "--tag=env=prod"]),
            2,
            "cannot be used with",
        ),
        (
            trial(&[&["--expression=true", "--tag=env=dev"], &given[..]].concat()),
            1,
            "a tag key is given twice",
        ),
        (trial(&["--expression=(", there]), 1, "a bracket"),
        (
            trial(&["--expression=true", there, no_file]),
            1,
            "the file given to --object-file is not JSON",
        ),
        (
            trial(&["--expression=true", there, "--object-file=pasted"]),
            1,
            "holds a private key",
        ),
    ] {
        let said = refused(&args, code, why).await;
        assert!(!said.contains("labels"), "{said}");
    }
    let new = |rest: &[&'static str]| {
        let new = ["create", "acme/x", "--kind=volume", "--message=x"];
        limit(&[&new[..], rest].concat())
    };
    for (args, code, why) in [
        (new(&[]), 2, "--expression"),
        (
            new(&["--expression=true", "--expression-file=team.cel"]),
            2,
            "cannot be used with",
        ),
        (
            new(&["--expression=true", "--on=delete"]),
            2,
            "create or update",
        ),
        (
            new(&["--expression=a = b"]),
            1,
            "character that is not allowed",
        ),
        (new(&["--expression="]), 1, "between 1 and 1024 bytes"),
        (
            new(&["--expression-file=none"]),
            1,
            "cannot read the file given to --expression-file",
        ),
        (new(&["--expression-file=pasted"]), 1, "holds a private key"),
        (limit(&["update", "acme/size"]), 2, "--expression"),
        (limit(&["delete", "size"]), 2, "ORG/CONSTRAINT"),
        (limit(&["list"]), 2, "--org"),
        (
            limit(&["list", "--org=acme", "--project=acme/web"]),
            1,
            "for all the projects",
        ),
        (limit(&["delete-all", "acme"]), 1, "--confirm acme"),
    ] {
        refused(&args, code, why).await;
    }
    assert_eq!(program.asked().len(), asked);
    let all = limit(&["delete-all", "acme", "--confirm", "acme"]);
    refused(&all, 1, "delete each by its name").await;

    // Without the program: nothing is stored, and a delete goes on.
    drop(program);
    for args in [
        new(&["--expression=true"]),
        trial(&["--expression=true", there]),
    ] {
        let said = refused(&args, 1, "cannot be checked now").await;
        assert!(!said.contains("may have been made"), "{said}");
    }
    let gone = ok(&limit(&["delete", "acme/team"])).await;
    assert_eq!(gone.json(), json!({}));
    refused(&limit(&["show", "acme/team"]), 1, "NOT_FOUND").await;

    // They cannot be read: nothing was made, and it is not said that it may have been.
    let at = Key::new("iam", ["orgs", "acme", "customlimits"]).unwrap();
    let damaged = e.store.put(at, b"{}".to_vec(), Precondition::None);
    damaged.await.unwrap();
    let mut other = vm.clone();
    other[4] = "vm2";
    for args in [other, limit(&["list", "--org", "acme"])] {
        let said = refused(
            &args,
            1,
            "the custom constraints of orgs/acme cannot be read",
        )
        .await;
        assert!(
            said.contains("torngat custom-constraint delete-all"),
            "{said}"
        );
        assert!(said.contains("operator"), "{said}");
        assert!(!said.contains("may have been made"), "{said}");
    }
    assert_eq!(ok(&all).await.json(), json!({}));
    let none = ok(&limit(&["list", "--org=acme", "-o", "json"])).await;
    assert_eq!(none.json(), json!([]));
    e.store.shutdown().await.unwrap();
}

/// Tag keys are made with their values, attached to an organization and a project, listed and taken
/// off. All the tags of a place go only once that is confirmed, and what is wrong on the command line
/// is not sent.
#[tokio::test(flavor = "multi_thread")]
async fn tags_are_defined_attached_and_taken_off() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    let run = async |args: &str| {
        let args: Vec<_> = args.split(' ').collect();
        e.run(&args).await
    };
    let ok = async |args: &str| {
        let o = run(args).await;
        let reads = args.contains(" list ") || args.contains(" show ");
        let said = if reads { "" } else { IN_ACME };
        assert_eq!((o.code, o.stderr.as_str()), (0, said), "{args}");
        o
    };
    let refused = async |args: &str, code: i32, why: &str| {
        let o = run(args).await;
        assert_eq!(o.code, code, "{args}: {}", o.stdout);
        assert!(o.stderr.contains(why), "{args}: {}", o.stderr);
    };

    let env = "tag key create acme/env --value prod,dev --description place";
    let env = ok(env).await.json();
    ok("tag key create acme/team").await;
    ok("tag value create acme/env test --description short").await;
    refused("tag value create acme/env test", 1, "ALREADY_EXISTS").await;
    assert_eq!(
        ok("tag key list --org acme").await.stdout,
        "NAME  VALUES         DESCRIPTION\n\
         env   prod,dev,test  place\n\
         team  -              -\n"
    );
    let shown = ok("tag key show acme/env").await.json();
    assert_eq!(shown["values"][2]["description"], "short");

    ok("tag attach env=dev --org acme").await;
    let o = ok("tag attach env=prod --project acme/web").await.json();
    assert_eq!(o["value_uid"], env["values"][0]["uid"]);
    ok("tag value delete acme/env test").await;
    refused(
        "tag value delete acme/env prod",
        1,
        "orgs/acme/projects/web",
    )
    .await;
    refused("tag key delete acme/env", 1, "FAILED_PRECONDITION").await;
    assert_eq!(
        ok("tag list --project acme/web").await.stdout,
        "KEY  VALUE  ON\nenv  prod   orgs/acme/projects/web\n"
    );
    ok("tag detach env --project acme/web").await;
    let inherited = "KEY  VALUE  ON\nenv  dev    orgs/acme\n";
    let listed = ok("tag list --project acme/web").await.stdout;
    assert_eq!(listed, inherited);
    let uid = env["uid"].as_str().unwrap();
    // Of the organization's: the project has none of its own.
    let by_uid = format!("tag detach --key-uid {uid}");
    refused(&format!("{by_uid} --project acme/web"), 1, "NOT_FOUND").await;
    ok(&format!("{by_uid} --org acme")).await;

    // A key that cannot be read has no name to show with its tags.
    ok("tag attach env=prod --org acme").await;
    let at = Key::new("iam", ["orgs", "acme", "tag-keys", "env"]).unwrap();
    let stored = e.store.get(&at).await.unwrap().unwrap().value;
    let put = e.store.put(at.clone(), b"{}".to_vec(), Precondition::None);
    put.await.unwrap();
    let listed = ok("tag list --org acme").await.stdout;
    assert!(listed.contains(&format!("\n{uid}  ")), "{listed}");
    let listed = ok("tag key list --org acme").await.stdout;
    assert!(listed.contains("env   cannot be read"), "{listed}");
    e.store.put(at, stored, Precondition::None).await.unwrap();

    ok("tag attach env=prod --project acme/web").await;
    let of_variable = async |args: &str| {
        let args: Vec<_> = args.split(' ').collect();
        let ca = e.dir.path().join(CA);
        let mut cmd = command(e.dir.path(), &args, "key", [&e.api, &e.api], Some(&ca));
        cmd.env("TORNGAT_PROJECT", "acme/web");
        output(cmd).await
    };
    // It takes the place of `prod`, in a project that the command line does not show.
    let o = of_variable("tag attach env=dev").await;
    let said = "attaching env=dev to orgs/acme/projects/web (project of TORNGAT_PROJECT)\n";
    assert_eq!((o.code, o.stderr), (0, format!("{said}{IN_ACME}")));
    let o = of_variable("tag attach env=prod --org acme").await;
    assert_eq!((o.code, o.stderr.as_str()), (0, IN_ACME));

    // The project of the variable alone is not one to empty, whatever is confirmed.
    let o = of_variable("tag detach --all --confirm web").await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("--project ORG/PROJECT"), "{}", o.stderr);
    let here = "orgs/acme/projects/web";
    let listed = of_variable("tag list").await.stdout;
    assert!(listed.contains(here), "{listed}");
    let of_project = "tag detach --all --project acme/web";
    refused(of_project, 1, &format!("all the tags of {here}")).await;
    ok(&format!("{of_project} --confirm web")).await;
    assert!(
        !ok("tag list --project acme/web")
            .await
            .stdout
            .contains(here)
    );

    let all = "tag detach --all --org acme";
    refused(all, 1, "nothing was done").await;
    refused(all, 1, "all the tags of orgs/acme\n").await;
    refused(&format!("{all} --confirm web"), 1, "nothing was done").await;
    assert!(ok("tag list --org acme").await.stdout.contains("prod"));
    ok(&format!("{all} --confirm acme")).await;
    assert!(!ok("tag list --org acme").await.stdout.contains("prod"));
    ok("tag key delete acme/env").await;

    for bad in [
        "tag attach env --org acme",
        "tag attach =prod --org acme",
        "tag key create env",
        "tag detach --org acme",
        "tag detach env --all --org acme",
        "tag detach env --confirm acme --org acme",
        "tag detach --key-uid x --org acme",
    ] {
        assert_eq!(run(bad).await.code, 2, "{bad}");
    }
    refused("tag list", 1, "--org").await;
    refused("tag list --org acme --project acme/web", 1, "not both").await;
    e.store.shutdown().await.unwrap();
}

/// `disable` sends no etag, so that a change made meanwhile never holds the stop back; `enable` and
/// `update` send the one they read. `delete --etag` names the record, with or without its quotes.
#[tokio::test(flavor = "multi_thread")]
async fn only_the_emergency_stop_of_a_provider_sends_no_etag() {
    let e = Env::new().await;
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let seen = sent.clone();
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let seen = seen.clone();
        async move {
            if req.method() != "GET" {
                // The query, or the custom method.
                let query = req.uri().query().unwrap_or_default().to_owned();
                let query = query + req.uri().path().split_once(':').map_or("", |(_, m)| m);
                let body = axum::body::to_bytes(req.into_body(), 4096).await.unwrap();
                let body = serde_json::from_slice(&body).unwrap_or(Value::Null);
                seen.lock().unwrap().push((query, body));
            }
            axum::Json(json!({"metadata": {"etag": "\"Ab-_9\""},
                              "spec": {"disabled": false, "later": 1, "keys_generation": 7}}))
        }
    });
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let api = serve_app(app, Listener::Loopback, chain, key).await;
    for args in [
        &["disable", "acme/corp"][..],
        &["disable", "acme/corp", "--acknowledge-lock-out"],
        &["enable", "acme/corp"],
        &["update", "acme/corp", "--max-token-age=600"],
        &["update", "acme/corp", "--new-keys"],
        &["delete", "acme/corp", "--etag=Ab-_9"],
        &["delete", "acme/corp", "--etag=\"Ab-_9\""],
    ] {
        let o = e.exec(&[&["provider"], args].concat(), "key", &api).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
    }
    let etag = "\"Ab-_9\"";
    let none = String::new;
    let named = || "etag=%22Ab-_9%22".to_owned();
    let with_etag = |spec: Value| (none(), json!({"etag": etag, "spec": spec}));
    let want = [
        ("disable".into(), json!({"acknowledge_lock_out": false})),
        ("disable".into(), json!({"acknowledge_lock_out": true})),
        ("enable".into(), json!({"etag": etag})),
        with_etag(json!({"max_token_age_seconds": 600})),
        with_etag(json!({"keys_generation": 8})),
        (named(), Value::Null),
        (named(), Value::Null),
    ];
    assert_eq!(*sent.lock().unwrap(), want);
    let bad = ["provider", "delete", "acme/corp", "--etag=a&b"];
    assert_eq!(e.exec(&bad, "key", &api).await.code, 2);
    e.store.shutdown().await.unwrap();
}

/// An API with a provider that changes: each read finds the next of `specs` (then the last one
/// again), and the first `refusals` changes are answered `status`. Its URL, and the changes sent.
async fn changing_provider(
    e: &Env,
    specs: Vec<Value>,
    refusals: usize,
    status: u16,
) -> (String, std::sync::Arc<std::sync::Mutex<Vec<Value>>>) {
    use axum::http::StatusCode;
    let sent = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
    let (reads, seen) = (counter(), sent.clone());
    let specs = std::sync::Arc::new(specs);
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let (reads, seen, specs) = (reads.clone(), seen.clone(), specs.clone());
        async move {
            if req.method() == "GET" {
                let read = reads.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let spec = &specs[read.min(specs.len() - 1)];
                let object = json!({"metadata": {"etag": "\"a\""}, "spec": spec});
                return (StatusCode::OK, axum::Json(object));
            }
            let body = axum::body::to_bytes(req.into_body(), 4096).await.unwrap();
            let body: Value = serde_json::from_slice(&body).unwrap();
            let mut seen = seen.lock().unwrap();
            seen.push(body);
            let refused = seen.len() <= refusals;
            let code = if refused { status } else { 200 };
            let error = json!({"error": {"status": "X", "message": "refused"}});
            (StatusCode::from_u16(code).unwrap(), axum::Json(error))
        }
    });
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    (serve_app(app, Listener::Loopback, chain, key).await, sent)
}

/// Who can help when the last administrator cannot sign in, or there is none for good: the super admin
/// while it opens, else the platform's operator alone. Who may not read of the account is told of both.
#[tokio::test(flavor = "multi_thread")]
async fn a_warning_of_few_administrators_says_who_can_help() {
    use axum::http::StatusCode;
    let e = Env::new().await;
    let none = "warning: this organization has no administrator for good: ";
    let one = "warning: this organization has one administrator; if that sign-in is lost, ";
    let account = "its super admin can ";
    let operator = "only the platform's operator can ";
    let either = "its super admin, if it opens, or the platform's operator can ";
    let admin = json!({"spec": {"role": "admin", "principal": {"kind": "user"}},
                       "status": {"applies": true}});
    for (admins, state, said) in [
        (
            0,
            Some("open"),
            format!("{none}{account}give the role back\n"),
        ),
        (1, Some("open"), format!("{one}{account}restore access\n")),
        (
            0,
            Some("blocked"),
            format!("{none}{operator}give the role back\n"),
        ),
        (1, Some("none"), format!("{one}{operator}restore access\n")),
        (0, None, format!("{none}{either}give the role back\n")),
        (1, None, format!("{one}{either}restore access\n")),
        (2, Some("open"), String::new()),
    ] {
        let items = vec![admin.clone(); admins];
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let (status, told) = match (req.method().as_str(), req.uri().path(), state) {
                ("GET", "/v1/orgs/acme/superAdmin", None) => (StatusCode::FORBIDDEN, json!({})),
                ("GET", "/v1/orgs/acme/superAdmin", _) => (StatusCode::OK, json!({"state": state})),
                ("GET", "/v1/orgs/acme/roleBindings", _) => {
                    (StatusCode::OK, json!({"items": items}))
                }
                _ => (StatusCode::OK, json!({})),
            };
            async move { (status, axum::Json(told)) }
        });
        let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
        let api = serve_app(app, Listener::Loopback, chain, key).await;
        let revoke = ["access", "revoke", "x", "--org=acme"];
        let o = e.exec(&revoke, "key", &api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(o.stderr, format!("{IN_ACME}{said}"), "{admins} {state:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// Whoever takes their own role away, or their group's, when it is the last `admin` for good, confirms it by
/// the organization's name. Nobody else is asked, nor for another role.
#[tokio::test(flavor = "multi_thread")]
async fn one_s_own_last_admin_role_is_confirmed() {
    let e = Env::new().await;
    let admin = |uid: &str, kind: &str, id: &str, applies: bool| {
        json!({"metadata": {"uid": uid},
               "spec": {"role": "admin", "principal": {"kind": kind, "provider": "corp", "id": id}},
               "status": {"applies": applies}})
    };
    let ann = |org: &str, groups: Value| {
        json!({"kind": "user", "organization": org, "provider": "corp",
               "provider_uid": uuid::Uuid::from_u128(1), "subject": "ann", "groups": groups,
               "groups_are_names": false, "until": "2027-01-01T00:00:00Z"})
    };
    let me = ann("acme", json!(["dev"]));
    let (silent, guest) = (ann("acme", json!(null)), ann("partner", json!(["dev"])));
    let key = json!({"kind": "admin_key", "name": "ops"});
    let mine = admin("x", "user", "ann", true);
    let ops = admin("x", "group", "ops", true);
    let mut viewer = mine.clone();
    viewer["spec"]["role"] = json!("viewer");
    let bea = |applies| Some(admin("y", "user", "bea", applies));
    for (who, one, other, asks) in [
        (&me, &mine, None, true),
        (&me, &admin("x", "group", "dev", true), None, true),
        (&silent, &ops, None, true),
        (&me, &mine, bea(false), true),
        (&me, &mine, bea(true), false),
        (&me, &ops, None, false),
        (&me, &admin("x", "user", "bea", true), None, false),
        (&me, &admin("x", "user", "ann", false), None, false),
        (&me, &viewer, None, false),
        (&guest, &mine, None, false),
        (&key, &mine, None, false),
    ] {
        let gone = counter();
        let (who, one, seen) = (who.clone(), one.clone(), gone.clone());
        let items: Vec<_> = [Some(one.clone()), other].into_iter().flatten().collect();
        let said = format!("{who} {items:?}");
        let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
            let told = match (req.method().as_str(), req.uri().path()) {
                ("GET", "/v1/orgs/acme/whoami") => who.clone(),
                ("GET", "/v1/orgs/acme/roleBindings/x") => one.clone(),
                ("GET", _) => json!({"items": items}),
                _ => {
                    seen.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    json!({})
                }
            };
            async move { axum::Json(told) }
        });
        let (chain, tls_key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
        let api = serve_app(app, Listener::Loopback, chain, tls_key).await;
        let revoke = async |more: &[&str]| {
            let args = [&["access", "revoke", "x", "--org=acme"], more].concat();
            e.exec(&args, "key", &api).await
        };
        let o = revoke(&[]).await;
        assert_eq!(o.code, i32::from(asks), "{said}: {}", o.stderr);
        assert_eq!(count(&gone), usize::from(!asks), "{said}");
        if asks {
            assert!(o.stderr.contains("--confirm acme"), "{}", o.stderr);
            assert_eq!(revoke(&["--confirm=other"]).await.code, 1, "{said}");
            assert_eq!(count(&gone), 0, "{said}");
            assert_eq!(revoke(&["--confirm=acme"]).await.code, 0, "{said}");
            assert_eq!(count(&gone), 1, "{said}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// The condition is sent as it was typed: without it the role would count always, and the answer
/// would look like a success.
#[tokio::test(flavor = "multi_thread")]
async fn access_grant_sends_its_condition() {
    let e = Env::new().await;
    let (api, sent) = changing_provider(&e, vec![json!({})], 0, 200).await;
    let formula = "resource.tags['env']  == \"dev\"";
    let grant = ["access", "grant", "editor", "user:corp/ann"];
    let grant = [&grant[..], &["--project=acme/web"]].concat();
    let titled = ["--condition", formula, "--condition-title", "Dev"];
    for under in [&[][..], &titled[..2], &titled] {
        let o = e.exec(&[&grant[..], under].concat(), "key", &api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
    }
    let ann = json!({"kind": "user", "provider": "corp", "id": "ann"});
    let mut want = vec![json!({"spec": {"role": "editor", "principal": ann}}); 3];
    want[1]["spec"]["condition"] = json!({"title": "", "formula": formula});
    want[2]["spec"]["condition"] = json!({"title": "Dev", "formula": formula});
    assert_eq!(*sent.lock().unwrap(), want);
    e.store.shutdown().await.unwrap();
}

/// As [`access_grant_sends_its_condition`]: without it the rule would refuse always.
#[tokio::test(flavor = "multi_thread")]
async fn deny_rule_create_sends_its_condition() {
    let e = Env::new().await;
    let (api, sent) = changing_provider(&e, vec![json!({})], 0, 200).await;
    let formula = "resource.tags['env']  == \"prod\"";
    let create = ["deny-rule", "create", "acme/r", "--whole-org", "--for=all"];
    let create = [&create[..], &["--changes"]].concat();
    let titled = ["--condition", formula, "--condition-title", "Prod"];
    for under in [&[][..], &titled[..2], &titled] {
        let o = e.exec(&[&create[..], under].concat(), "key", &api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
    }
    let sent = std::mem::take(&mut *sent.lock().unwrap());
    let conditions: Vec<_> = sent.iter().map(|b| b["spec"].get("condition")).collect();
    let untitled = json!({"title": "", "formula": formula});
    let titled = json!({"title": "Prod", "formula": formula});
    assert_eq!(conditions, [None, Some(&untitled), Some(&titled)]);
    for body in &sent {
        assert_eq!(body["spec"]["sets"], json!(["changes"]), "{body}");
    }
    e.store.shutdown().await.unwrap();
}

/// `enable` is of the provider as it was read: one that changed meanwhile is not enabled, and is to
/// be looked at first.
#[tokio::test(flavor = "multi_thread")]
async fn a_provider_that_changed_meanwhile_is_not_enabled() {
    let e = Env::new().await;
    let specs = vec![json!({"disabled": true})];
    let (api, sent) = changing_provider(&e, specs, 1, 409).await;
    let enable = ["provider", "enable", "acme/corp"];
    let o = e.exec(&enable, "key", &api).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    let said = "acme/corp was not enabled. It changed: look at it, then run this again";
    assert!(o.stderr.contains(said), "{}", o.stderr);
    let enabled = json!({"etag": "\"a\""});
    assert_eq!(*sent.lock().unwrap(), std::slice::from_ref(&enabled));
    let o = e.exec(&enable, "key", &api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(*sent.lock().unwrap(), [enabled.clone(), enabled]);
    e.store.shutdown().await.unwrap();
}

/// A `--tokens-not-before` earlier than the time it replaces is taken, with a note: it takes a
/// sign-out back. The time that counts is the one replaced, not one read before a `409`.
#[tokio::test(flavor = "multi_thread")]
async fn a_sign_out_taken_back_is_said() {
    let e = Env::new().await;
    let (ten, before, later) = (
        json!("2026-12-22T10:00:00Z"),
        // 09:00 UTC.
        json!("2026-12-22T11:00:00+02:00"),
        json!("2026-12-22T11:00:00Z"),
    );
    for (stored, refusals, noted) in [
        (vec![Value::Null], 0, false),
        (vec![before.clone()], 0, false),
        (vec![ten.clone()], 0, false),
        (vec![later.clone()], 0, true),
        (vec![before.clone(), later.clone()], 1, true),
        (vec![later, before], 1, false),
    ] {
        let specs = stored.iter().map(|t| json!({"tokens_not_before": t}));
        let (api, sent) = changing_provider(&e, specs.collect(), refusals, 409).await;
        let option = format!("--tokens-not-before={}", ten.as_str().unwrap());
        let args = ["provider", "update", "acme/corp", &option];
        let o = e.exec(&args, "key", &api).await;
        assert_eq!(o.code, 0, "{stored:?}: {}", o.stderr);
        let said = o.stderr.contains("note: this takes a sign-out back");
        assert_eq!(said, noted, "{stored:?}: {}", o.stderr);
        let sent = sent.lock().unwrap();
        assert_eq!(sent.len(), refusals + 1);
        assert_eq!(sent[refusals]["spec"]["tokens_not_before"], ten);
    }
    e.store.shutdown().await.unwrap();
}

/// `disable` reads nothing first and sends no version, so no change made meanwhile is in its way (the
/// API tries again itself). A refusal says that the provider is not stopped, or, when the answer does
/// not tell, that it is not known to be.
#[tokio::test(flavor = "multi_thread")]
async fn a_failed_emergency_stop_says_whether_the_provider_is_stopped() {
    let e = Env::new().await;
    for (status, said) in [
        (200, None),
        (400, Some("acme/corp is NOT stopped")),
        (409, Some("acme/corp is NOT stopped")),
        (403, Some("acme/corp is NOT stopped")),
        (500, Some("acme/corp is not known to be stopped")),
        (503, Some("acme/corp is not known to be stopped")),
    ] {
        let specs = vec![json!({"disabled": false})];
        let (api, sent) = changing_provider(&e, specs, 9, status).await;
        let o = e.exec(&["provider", "disable", "acme/corp"], "key", &api);
        let o = o.await;
        assert_eq!(o.code, i32::from(said.is_some()), "{status}: {}", o.stderr);
        assert!(o.stderr.contains(said.unwrap_or("")), "{}", o.stderr);
        let want = json!({"acknowledge_lock_out": false});
        assert_eq!(*sent.lock().unwrap(), [want], "{status}");
    }
    // Sent, and the connection closed with no answer.
    let got = counter();
    let mute = unanswering(&e, got.clone()).await;
    let o = e.exec(&["provider", "disable", "acme/corp"], "key", &mute);
    let o = o.await;
    assert_eq!((o.code, count(&got)), (1, 1), "{}", o.stdout);
    let said = "acme/corp is not known to be stopped";
    assert!(o.stderr.contains(said), "{}", o.stderr);
    let nowhere = nowhere().await;
    let o = e.exec(&["provider", "disable", "acme/corp"], "key", &nowhere);
    let o = o.await;
    assert!(
        o.stderr.contains("acme/corp is NOT stopped"),
        "{}",
        o.stderr
    );
    e.store.shutdown().await.unwrap();
}

/// What the command line itself refuses of a provider: nothing is sent. A private key in the file
/// for `--provider-ca` is not shown.
#[tokio::test(flavor = "multi_thread")]
async fn what_the_provider_command_refuses_is_not_sent() {
    let e = Env::new().await;
    let got = counter();
    let api = counting(e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes(), got.clone()).await;
    let run = async |args: &[&str]| e.exec(args, "key", &api).await;
    for (command, bad) in [
        ("get", "acme"),
        ("get", "acme/corp/x"),
        ("delete", "Acme/corp"),
        ("disable", "acme/"),
    ] {
        let o = run(&["provider", command, bad]).await;
        assert_eq!(o.code, 2, "{bad}: {}", o.stderr);
    }
    for bad in [
        "--tokens-not-before=tomorrow",
        "--algorithm=HS256",
        "--max-token-age=long",
        "--groups-are-names=maybe",
    ] {
        let o = run(&["provider", "update", "acme/corp", bad]).await;
        assert_eq!(o.code, 2, "{bad}: {}", o.stderr);
    }
    let both = [
        "provider",
        "update",
        "acme/corp",
        "--no-scopes",
        "--scope=x",
    ];
    assert_eq!(run(&both).await.code, 2);
    let key = &e.api_tls.1;
    std::fs::write(
        e.dir.path().join("both.pem"),
        format!("{}{key}", e.ca.cert_pem()),
    )
    .unwrap();
    for (file, why) in [("both.pem", "private key"), ("none.pem", "cannot read")] {
        let ca = format!("--provider-ca={file}");
        let o = run(&["provider", "update", "acme/corp", &ca]).await;
        assert_eq!(o.code, 1, "{file}: {}", o.stderr);
        assert!(o.stderr.contains(why), "{file}: {}", o.stderr);
        let mut secret = key.lines().filter(|l| !l.starts_with("---"));
        assert!(secret.all(|l| !o.stderr.contains(l)), "{}", o.stderr);
    }
    assert_eq!(count(&got), 0, "sent to the API");
    e.store.shutdown().await.unwrap();
}

/// With no option, the client is set up for the controller itself: at its loopback address, over
/// TLS, verified against the node's own copy of the cluster CA.
#[tokio::test(flavor = "multi_thread")]
async fn the_defaults_are_the_controllers_own_listener_and_ca() {
    let e = Env::new().await;
    let o = e.ok(&["--help"]).await;
    for default in [
        "[default: https://127.0.0.1:8443]",
        "~/.config/torngat/ca.pem if it exists",
        "/var/lib/torngat/identity/ca.pem",
    ] {
        assert!(o.stdout.contains(default), "{default}: {}", o.stdout);
    }
    // Without --ca-file or TORNGAT_CA_FILE: ~/.config/torngat/ca.pem if it exists (as `torngat
    // ca download` writes it), else the node's copy.
    let o = e.exec_ca(&["node", "list"], "key", &e.api, None).await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr.contains("/var/lib/torngat/identity/ca.pem"),
        "{}",
        o.stderr
    );
    // `trust` writes it there and says that no option is needed.
    let fp = std::fs::read_to_string(e.dir.path().join("ca-fingerprint")).unwrap();
    let o = e
        .exec_ca(
            &["ca", "download", "--ca-fingerprint", &fp],
            "missing",
            &e.api,
            None,
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stdout.contains(".config/torngat/ca.pem") && o.stdout.contains("no option needed"),
        "{}",
        o.stdout
    );
    assert!(!o.stdout.contains("--ca-file"), "{}", o.stdout);
    let o = e.exec_ca(&["node", "list"], "key", &e.api, None).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    // The behaviour does not depend on the default file, which a controller has: the CA that
    // TORNGAT_CA_FILE names is the one used, and --ca-file beats it. The one in the environment
    // is absent here: its error names the option, never the path given (that no request is sent
    // when the CA cannot be used is asserted by
    // `over_tls_the_server_is_verified_against_the_cluster_ca`); the flag's, the cluster's, is used.
    let from_env = e.dir.path().join("from-env.pem");
    let o = e
        .exec_ca(&["node", "list"], "key", &e.api, Some(&from_env))
        .await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr
            .contains("the file given to --ca-file or TORNGAT_CA_FILE"),
        "{}",
        o.stderr
    );
    assert!(!o.stderr.contains("from-env.pem"), "{}", o.stderr);
    let flag = e.dir.path().join(CA);
    let o = e
        .exec_ca(
            &["--ca-file", flag.to_str().unwrap(), "node", "list"],
            "key",
            &e.api,
            Some(&from_env),
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn version_of_client_and_server() {
    use torngat_api::version::{LONG, NAME, VERSION};
    let e = Env::new().await;

    let o = e.ok(&["version"]).await;
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{}", o.stdout);
    assert!(lines[0].contains("VERSION"), "{}", o.stdout);
    for (line, who) in lines[1..].iter().zip(["client", "server"]) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        assert_eq!(cols, [who, VERSION, NAME], "{}", o.stdout);
    }
    let o = e.ok(&["-o", "json", "version"]).await;
    let expect = json!({"version": VERSION, "name": NAME});
    assert_eq!(o.json(), json!({"client": expect, "server": expect}));

    let o = e.ok(&["--version"]).await;
    assert_eq!(o.stdout.trim(), format!("torngat {LONG}"));

    // With a key the cluster does not hold, a key file that is not one, or none: the client's
    // version, and no failure.
    std::fs::write(e.dir.path().join("bad"), "wrong\n").unwrap();
    for key in ["other-key", "bad", "missing"] {
        let o = e.exec(&["-o", "json", "version"], key, &e.api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(o.json(), json!({"client": expect, "server": null}));
        assert!(o.stderr.contains("not known"), "{}", o.stderr);
    }
}

/// The version is the operators' API's, where every controller answers an administrator's key, a standby one
/// too (#571): the customers' is not asked, which refuses that key (Q839).
#[tokio::test(flavor = "multi_thread")]
async fn the_version_is_the_operators() {
    use torngat_api::version::{NAME, VERSION};
    let e = Env::new().await;
    let gone = nowhere().await;
    let refusing = e
        .api_failing(std::sync::Arc::new(|_, _, _| Some(401)))
        .await;
    let ca = e.dir.path().join(CA);
    let version = async |apis| {
        let args = ["-o", "json", "version"];
        let o = exec_in(e.dir.path(), &args, "key", apis, Some(&ca)).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        (o.json()["server"].clone(), o.stderr)
    };
    let (server, said) = version([&gone, &e.api]).await;
    assert_eq!(server, json!({"version": VERSION, "name": NAME}), "{said}");
    let (server, said) = version([&refusing, &e.api]).await;
    assert_eq!(server, json!({"version": VERSION, "name": NAME}), "{said}");
    let (server, said) = version([&e.api, &refusing]).await;
    assert_eq!(server, json!(null));
    assert!(said.contains("UNAUTHENTICATED"), "{said}");
    let (server, said) = version([&e.api, &gone]).await;
    assert_eq!(server, json!(null));
    assert!(said.contains(gone.trim_start_matches("https://")), "{said}");
}

/// #553: what is asked of the platform's own organization goes to `--platform-api`, and nothing of
/// it to `--api`; every other organization's stays there. So is an operation, whose path says its
/// organization: one side is asked for it, and that side alone is told of.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_sends_the_platform_organization_to_the_operators_address() {
    use torngat_apiserver::routes::Side;
    let e = Env::new().await;
    torngat_apiserver::ensure_platform_organization(&e.store)
        .await
        .unwrap();
    testing::write_project(&e.store, "acme", "web").await;
    let served = async |side| {
        let app = testing::router_of(side, testing::state(&e.store, e.dir.path()));
        let (chain, key) = &e.api_tls;
        serve_app(app, Listener::Loopback, chain.as_bytes(), key.as_bytes()).await
    };
    let (customers, operators) = (served(Side::Tenant).await, served(Side::Platform).await);
    let ca = e.dir.path().join(CA);
    let run = async |args: &[&str], platform: &str| {
        let apis = [customers.as_str(), platform];
        exec_in(e.dir.path(), args, "key", apis, Some(&ca)).await
    };
    let at = |org, id| format!("/v1/orgs/{org}/projects/web/operations/{id}");
    let operation = async |org| at(org, testing::write_operation(&e.store, org).await);
    for args in [
        &["api", "GET", "/v1/orgs/system"][..],
        &["project", "create", "system/tools"],
        &["project", "create", "system/web"],
        &["api", "GET", "/v1/orgs/acme"],
        &["api", "GET", &operation("acme").await],
    ] {
        let o = run(args, &operators).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
    }
    // Neither side answers for the other.
    let o = run(&["api", "GET", "/v1/orgs/system"], &customers).await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("on the operators' API"), "{}", o.stderr);
    let [of_acme, of_the_platform] = ["acme", "system"].map(|org| at(org, uuid::Uuid::now_v7()));
    for none in [&of_acme, &of_the_platform] {
        let o = run(&["api", "GET", none], &operators).await;
        assert_ne!(o.code, 0);
        assert_eq!(o.stderr.matches("not found").count(), 1, "{}", o.stderr);
    }
    // A side that does not answer is told of for what is its own, and holds up nothing of the other's.
    let (gone, of_system) = (nowhere().await, operation("system").await);
    let without = async |args: &[&str]| {
        let apis = [gone.as_str(), operators.as_str()];
        exec_in(e.dir.path(), args, "key", apis, Some(&ca)).await
    };
    let o = without(&["api", "GET", &of_system]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let address = gone.trim_start_matches("https://");
    for (o, is_gone_s) in [
        (without(&["api", "GET", &of_acme]).await, true),
        (without(&["api", "GET", &of_the_platform]).await, false),
        (run(&["api", "GET", &of_acme], &gone).await, false),
        (run(&["api", "GET", &of_the_platform], &gone).await, true),
    ] {
        assert_ne!(o.code, 0);
        assert_eq!(o.stderr.contains(address), is_gone_s, "{}", o.stderr);
        assert_eq!(o.stderr.contains("not found"), !is_gone_s, "{}", o.stderr);
    }
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn the_level_is_shown_and_held_through_the_api() {
    let e = Env::new().await;
    let o = e.ok(&["level", "show"]).await;
    assert_eq!(o.json(), json!({"level": "2026.1", "hold": false}));
    let o = e.ok(&["level", "hold"]).await;
    assert_eq!(o.json(), json!({"level": "2026.1", "hold": true}));
    let o = e.ok(&["level", "show"]).await;
    assert_eq!(o.json(), json!({"level": "2026.1", "hold": true}));
    let o = e.ok(&["level", "unhold"]).await;
    assert_eq!(o.json(), json!({"level": "2026.1", "hold": false}));
    // A key the cluster does not hold is refused.
    let o = e.exec(&["level", "show"], "other-key", &e.api).await;
    assert_ne!(o.code, 0);
    e.store.shutdown().await.unwrap();
}

/// #74, #167: `node register`, `node registrations`, `node unregister` and `node set-labels`
/// through the API. A member role is refused, so is a name that exists (with the way to change
/// it); labels of a node that exists are replaced, and `none` removes them.
#[tokio::test(flavor = "multi_thread")]
async fn nodes_are_registered_and_labelled_through_the_api() {
    let e = Env::new().await;
    let o = e
        .ok(&[
            "node", "register", "n5", "--roles", "compute", "--label", "rack=r12",
        ])
        .await;
    assert_eq!(o.json()["roles"], json!(["compute"]));
    assert_eq!(o.json()["labels"], json!({"rack": "r12"}));
    let o = e.ok(&["node", "register", "n6"]).await;
    assert_eq!(o.json()["roles"], json!([]));
    let o = e.ok(&["node", "registrations"]).await;
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert_eq!(lines.len(), 3, "{}", o.stdout);
    assert!(lines[0].starts_with("NAME"), "{}", o.stdout);
    assert!(
        lines[1].starts_with("n5 ")
            && lines[1].contains("compute")
            && lines[1].contains("rack=r12")
    );
    assert!(
        lines[2].starts_with("n6 ") && lines[2].contains("none"),
        "{}",
        o.stdout
    );
    let o = e
        .run(&["node", "register", "n7", "--roles", "controller"])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("controller"), "{}", o.stderr);
    let o = e
        .run(&["node", "register", "n8", "--label", "a=1", "--label", "a=2"])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("given twice"), "{}", o.stderr);
    let o = e.run(&["node", "register", "n1"]).await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("torngat node set-roles"), "{}", o.stderr);
    e.ok(&["node", "unregister", "n6"]).await;
    let o = e.ok(&["node", "registrations", "-o", "json"]).await;
    assert_eq!(o.json().as_array().map(Vec::len), Some(1), "{}", o.stdout);

    let o = e
        .ok(&["node", "set-labels", "n1", "rack=r1", "zone=a"])
        .await;
    assert_eq!(
        o.json()["metadata"]["labels"],
        json!({"rack": "r1", "zone": "a"})
    );
    assert_eq!(o.json()["spec"]["roles"], json!(["compute"]));
    let o = e.ok(&["node", "set-labels", "n1", "none"]).await;
    assert!(o.json()["metadata"].get("labels").is_none(), "{}", o.stdout);
    let o = e.run(&["node", "set-labels", "n1", "Bad=x"]).await;
    assert_ne!(o.code, 0);
    e.store.shutdown().await.unwrap();
}

/// #257: a label refused by the API is not repeated: not its key (a padded base64 line of a key
/// given as `K=`, its padding taken as the value), and not the key of a value refused (a key in
/// hex is a valid label key).
#[tokio::test(flavor = "multi_thread")]
async fn a_refused_label_is_not_repeated() {
    let e = Env::new().await;
    let line = "o8hBaJm3nWq7fXr2Kd9LpE5ZsYtU1vGcHx4iMbN6eQ";
    let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a";
    let long = "v".repeat(256);
    for (label, secret, says) in [
        (format!("{line}=="), line, "label key"),
        (format!("{hex}={long}"), hex, "label value"),
    ] {
        let o = e.run(&["node", "set-labels", "n1", &label]).await;
        assert_ne!(o.code, 0, "{}", o.stdout);
        assert!(o.stderr.contains(says), "{}", o.stderr);
        let said = format!("{}{}", o.stdout, o.stderr).to_lowercase();
        for part in secret.as_bytes().windows(8) {
            let part = String::from_utf8_lossy(part).to_lowercase();
            assert!(!said.contains(&part), "{label} printed {part:?}: {said}");
        }
    }
    let o = e.ok(&["node", "get", "n1"]).await;
    assert!(o.json()["metadata"].get("labels").is_none(), "{}", o.stdout);
    e.store.shutdown().await.unwrap();
}

/// #167 PR 5: `node ineligible` and `node eligible`, for the node and with `--role compute`, through
/// the API; `node list` shows the node's own placement. `set-roles`, `set-labels` and
/// `set-host-version` send the spec back and keep a placement; `set-roles` that takes `compute`
/// away loses its entry with the role, on the server.
#[tokio::test(flavor = "multi_thread")]
async fn set_roles_keeps_a_placement() {
    let e = Env::new().await;
    let o = e.ok(&["node", "ineligible", "n1"]).await;
    assert_eq!(o.json()["spec"]["placement"], "ineligible");
    let o = e
        .ok(&["node", "ineligible", "n1", "--role", "compute"])
        .await;
    assert_eq!(
        o.json()["spec"]["role_placement"],
        json!({"compute": "ineligible"})
    );
    let o = e.ok(&["node", "list"]).await;
    let lines: Vec<&str> = o.stdout.lines().collect();
    assert!(lines[0].contains("PLACEMENT"), "{}", o.stdout);
    assert!(lines[1].contains("ineligible"), "{}", o.stdout);
    // Only for compute, and only while the node holds it.
    let o = e
        .run(&["node", "ineligible", "n1", "--role", "storage"])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("only compute"), "{}", o.stderr);

    let o = e.ok(&["node", "set-roles", "n1", "compute,storage"]).await;
    assert_eq!(o.json()["spec"]["placement"], "ineligible");
    assert_eq!(
        o.json()["spec"]["role_placement"],
        json!({"compute": "ineligible"})
    );
    let o = e.ok(&["node", "set-labels", "n1", "rack=r1"]).await;
    assert_eq!(o.json()["spec"]["placement"], "ineligible");
    e.ok(&["node", "set-host-version", "n1", "2026.2.0"]).await;
    let o = e.ok(&["node", "get", "n1"]).await;
    assert_eq!(
        o.json()["spec"]["role_placement"],
        json!({"compute": "ineligible"})
    );
    // `compute` taken away: its entry goes with it; the node's stays.
    let o = e.ok(&["node", "set-roles", "n1", "storage"]).await;
    assert_eq!(o.json()["spec"]["placement"], "ineligible");
    assert!(
        o.json()["spec"].get("role_placement").is_none(),
        "{}",
        o.stdout
    );
    let o = e
        .run(&["node", "ineligible", "n1", "--role", "compute"])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("does not hold compute"), "{}", o.stderr);

    let o = e.ok(&["node", "eligible", "n1"]).await;
    assert!(o.json()["spec"].get("placement").is_none(), "{}", o.stdout);
    e.ok(&["node", "set-roles", "n1", "compute"]).await;
    e.ok(&["node", "ineligible", "n1", "--role", "compute"])
        .await;
    let o = e.ok(&["node", "eligible", "n1", "--role", "compute"]).await;
    assert!(
        o.json()["spec"].get("role_placement").is_none(),
        "{}",
        o.stdout
    );
    let o = e.ok(&["node", "list"]).await;
    let row = o.stdout.lines().nth(1).unwrap();
    assert!(
        row.contains(" eligible ") && !row.contains("ineligible"),
        "{row}"
    );
    e.store.shutdown().await.unwrap();
}

/// #167: `default-node-roles show` and `default-node-roles set` through the API; a member role is refused
/// by it, and the setting is as it was.
#[tokio::test(flavor = "multi_thread")]
async fn the_new_nodes_setting_is_shown_and_set_through_the_api() {
    let e = Env::new().await;
    let roles = |o: &Out| o.json()["roles"].clone();
    let o = e.ok(&["default-node-roles", "show"]).await;
    assert_eq!(roles(&o), json!([]));
    let o = e
        .ok(&["default-node-roles", "set", "storage,compute"])
        .await;
    assert_eq!(roles(&o), json!(["compute", "storage"]));
    let o = e.ok(&["default-node-roles", "show"]).await;
    assert_eq!(roles(&o), json!(["compute", "storage"]));
    let o = e
        .run(&["default-node-roles", "set", "compute,controller"])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("controller"), "{}", o.stderr);
    let o = e.ok(&["default-node-roles", "show"]).await;
    assert_eq!(roles(&o), json!(["compute", "storage"]));
    let o = e.ok(&["default-node-roles", "set", "none"]).await;
    assert_eq!(roles(&o), json!([]));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread")]
async fn images_and_networks_against_the_api() {
    let e = Env::new().await;
    fn in_project<'a>(rest: &[&'a str]) -> Vec<&'a str> {
        let mut v = vec!["--project", "acme/web"];
        v.extend_from_slice(rest);
        v
    }
    let hex = "ab".repeat(32);
    testing::write_project(&e.store, "acme", "web").await;

    // Images are kept in a volume type.
    e.ok(&[
        "pool", "create", "n1-data", "--node", "n1", "--driver", "lvm", "--source", "data",
    ])
    .await;
    e.ok(&["volume-type", "create", "fast", "--pool", "n1-data"])
        .await;
    let o = e
        .ok(&[
            "image",
            "--platform",
            "import",
            "debian",
            "--url",
            "https://cloud.example/debian.qcow2",
            "--sha256",
            &hex,
            "--type",
            "fast",
            "--description",
            "Debian 13",
        ])
        .await;
    let op = o.json();
    assert_eq!(
        (&op["verb"], &op["done"]),
        (&json!("create"), &json!(false))
    );
    let o = e.ok(&["image", "--platform", "show", "debian"]).await;
    let img = o.json();
    assert_eq!(img["spec"]["volume_type"], "fast");
    assert_eq!(img["status"]["pending_operation"], op["id"]);
    assert_eq!(img["spec"]["description"], "Debian 13");
    assert_eq!(img["spec"]["source"]["checksum"]["sha256"], hex);
    let o = e.ok(&["image", "--platform", "list"]).await;
    assert!(o.stdout.starts_with("NAME"), "{}", o.stdout);
    assert!(
        o.stdout.contains("debian") && o.stdout.contains("fast"),
        "{}",
        o.stdout
    );
    // What every project may use: not an image that is not imported yet.
    let o = e
        .ok(&["catalog", "images", "--org", "acme", "-o", "json"])
        .await;
    assert_eq!(o.json(), json!([]));
    let o = e
        .run(&["catalog", "images", "debian", "--org", "acme"])
        .await;
    assert!(
        o.code == 1 && o.stderr.contains("NOT_FOUND"),
        "{}",
        o.stderr
    );
    let o = e.run(&["catalog", "images"]).await;
    assert!(o.code == 2 && o.stderr.contains("--org"), "{}", o.stderr);
    let o = e.ok(&["catalog", "volume-types", "--org", "acme"]).await;
    let row: Vec<_> = o
        .stdout
        .lines()
        .nth(1)
        .unwrap()
        .split_whitespace()
        .collect();
    assert_eq!(row, ["fast", "no"]);
    // The platform's image is not the project's.
    let o = e.ok(&in_project(&["image", "list", "-o", "json"])).await;
    assert_eq!(o.json().as_array().unwrap().len(), 0);
    let o = e.run(&["image", "list"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--project"), "{}", o.stderr);
    let sha512 = "cd".repeat(64);
    e.ok(&in_project(&[
        "image",
        "import",
        "mine",
        "--url",
        "https://cloud.example/mine.raw",
        "--sha512",
        &sha512,
        "--type",
        "fast",
    ]))
    .await;
    let o = e.ok(&in_project(&["image", "list", "-o", "json"])).await;
    assert_eq!(o.json()[0]["metadata"]["name"], "mine");
    // Checked before the request is sent.
    let o = e
        .run(&in_project(&[
            "image",
            "import",
            "bad",
            "--url",
            "http://cloud.example/x",
            "--sha256",
            &hex,
            "--type",
            "fast",
        ]))
        .await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("https"), "{}", o.stderr);
    // On no node: gone at once. The one of the platform is said to be on a node, and stays.
    let o = e.ok(&in_project(&["image", "delete", "mine"])).await;
    let said = "image mine removed at once (operation ";
    assert!(o.stdout.starts_with(said), "{}", o.stdout);
    let key = Key::new("images", ["images", "debian"]).unwrap();
    let stored = e.store.get(&key).await.unwrap().unwrap();
    let mut image: Value = serde_json::from_slice(&stored.value).unwrap();
    image["status"]["node"] = json!("n1");
    let put = (e.store).put(key, image.to_string().into(), Precondition::None);
    put.await.unwrap();
    let o = e.ok(&["image", "--platform", "delete", "debian"]).await;
    let said = "image debian is being deleted (operation ";
    assert!(o.stdout.starts_with(said), "{}", o.stdout);
    let follow = "follow it with: torngat api GET /v1/platform/operations/";
    assert!(o.stdout.contains(follow), "{}", o.stdout);
    let o = e.run(&["image", "--platform", "show", "debian"]).await;
    // Deleted at once, or marked for deletion until its volumes are gone.
    assert!(
        (o.code == 1 && o.stderr.contains("NOT_FOUND"))
            || (o.code == 0 && o.json()["metadata"]["delete_time"].is_string()),
        "{}{}",
        o.stdout,
        o.stderr
    );

    // Host networks.
    e.ok(&[
        "network",
        "--kind",
        "host",
        "create",
        "n1-provider",
        "--node",
        "n1",
        "--uplink",
        "eno2",
        "--vlan",
        "100",
        "--role",
        "provider",
        "--physnet",
        "physnet1",
    ])
    .await;
    let o = e.ok(&["network", "--kind", "host", "list"]).await;
    assert!(
        o.stdout.contains("n1-provider") && o.stdout.contains("eno2"),
        "{}",
        o.stdout
    );
    let o = e
        .ok(&["network", "--kind", "host", "show", "n1-provider"])
        .await;
    assert_eq!(o.json()["spec"]["physnet"], "physnet1");
    assert_eq!(o.json()["spec"]["mtu"], 1500);
    let o = e
        .run(&[
            "network", "--kind", "host", "create", "x", "--node", "n1", "--uplink", "eno3",
            "--role", "provider",
        ])
        .await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("physnet"), "{}", o.stderr);

    // Provider networks.
    e.ok(&[
        "network",
        "--kind",
        "provider",
        "create",
        "public",
        "--physnet",
        "physnet1",
        "--vlan",
        "200",
        "--cidr",
        "203.0.113.0/24",
        "--gateway",
        "203.0.113.1",
        "--first",
        "203.0.113.10",
        "--last",
        "203.0.113.200",
        "--pool-scope",
        "external",
        "--tenants",
        "--dns",
        "203.0.113.53",
    ])
    .await;
    let o = e.ok(&["network", "--kind", "provider", "list"]).await;
    assert!(
        o.stdout.contains("public") && o.stdout.contains("203.0.113.0/24"),
        "{}",
        o.stdout
    );
    let o = e
        .ok(&["network", "--kind", "provider", "get", "public"])
        .await;
    assert_eq!(o.json()["spec"]["pool"]["gateway"], "203.0.113.1");
    assert_eq!(o.json()["spec"]["tenants"], true);
    let o = e
        .ok(&["catalog", "networks", "public", "--org", "acme"])
        .await;
    assert_eq!(o.json()["spec"], json!({"pool": {"scope": "external"}}));

    // Networks of a project: private, and on a provider network.
    e.ok(&in_project(&[
        "network",
        "create",
        "lan",
        "--cidr",
        "192.0.2.0/24",
    ]))
    .await;
    e.ok(&in_project(&[
        "network",
        "create",
        "wan",
        "--provider-network",
        "public",
    ]))
    .await;
    let o = e.ok(&in_project(&["network", "list"])).await;
    assert!(
        o.stdout.contains("lan") && o.stdout.contains("192.0.2.0/24") && o.stdout.contains("wan"),
        "{}",
        o.stdout
    );
    let o = e.ok(&in_project(&["network", "list", "-o", "json"])).await;
    assert_eq!(o.json().as_array().unwrap().len(), 2);
    let o = e.ok(&in_project(&["network", "show", "lan"])).await;
    assert_eq!(o.json()["spec"]["private"]["cidr"], "192.0.2.0/24");
    let o = e.run(&["network", "list"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--project"), "{}", o.stderr);

    // A provider network that a project's network names is not deleted.
    let o = e
        .run(&["network", "--kind", "provider", "delete", "public"])
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    e.ok(&in_project(&["network", "delete", "wan"])).await;
    e.ok(&in_project(&["network", "delete", "lan"])).await;
    let o = e.ok(&in_project(&["network", "list", "-o", "json"])).await;
    assert_eq!(o.json().as_array().unwrap().len(), 0);
    e.ok(&["network", "--kind", "provider", "delete", "public"])
        .await;
    e.ok(&["network", "--kind", "host", "delete", "n1-provider"])
        .await;
    let o = e
        .ok(&["network", "--kind", "host", "list", "-o", "json"])
        .await;
    assert_eq!(o.json().as_array().unwrap().len(), 0);
}

#[tokio::test(flavor = "multi_thread")]
async fn renewal_tokens_go_to_a_new_private_file_never_to_the_screen() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new().await;
    let out = e.dir.path().join("renewal-token");
    let out_s = out.to_str().unwrap();
    let ikey = Key::new("platform", ["nodeidentities", "n1"]).unwrap();
    let identity = || async {
        let v = e.store.get(&ikey).await.unwrap()?;
        Some(serde_json::from_slice::<torngat_pki::NodeIdentity>(&v.value).unwrap())
    };

    // Refused (no identity): no file left behind.
    let o = e
        .run(&["node", "renewal-token", "n1", "--out", out_s])
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("FAILED_PRECONDITION"), "{}", o.stderr);
    assert!(!out.exists());
    // The token is never taken from or put on the command line.
    let o = e.run(&["node", "renewal-token", "n1"]).await;
    assert_eq!(o.code, 2, "--out is required");

    let ident = torngat_pki::NodeIdentity {
        spki_sha256: "00".repeat(32),
        key_storage: torngat_pki::KeyStorage::File,
        issue_time: time::OffsetDateTime::UNIX_EPOCH,
        not_after: time::OffsetDateTime::UNIX_EPOCH,
        ek_sha256: None,
        renewal_token: None,
        ak_sha256: None,
        node_uid: "0193a5b0-7e00-7000-8000-000000000001".parse().ok(),
    };
    e.store
        .put(
            ikey.clone(),
            serde_json::to_vec(&ident).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let o = e
        .ok(&[
            "node",
            "renewal-token",
            "n1",
            "--out",
            out_s,
            "--ttl-seconds",
            "3600",
        ])
        .await;
    let text = std::fs::read_to_string(&out).unwrap();
    let token = torngat_pki::RenewalToken::parse(&text).unwrap();
    assert_eq!(token.node().as_str(), "n1");
    let mode = std::fs::metadata(&out).unwrap().permissions().mode() & 0o777;
    assert_eq!(mode, 0o600);
    let secret = torngat_pki::hex(token.secret());
    assert!(!o.stdout.contains(&secret) && !o.stderr.contains(&secret));
    // Named by its option: a path the user gave is never printed.
    assert!(
        o.stdout.contains("the file given to --out") && o.stdout.contains("torngatd renew"),
        "{}",
        o.stdout
    );
    assert!(!o.stdout.contains(out_s) && !o.stderr.contains(out_s));
    let rec = identity().await.unwrap().renewal_token.unwrap();
    assert!(rec.admits(token.secret(), rec.create_time));
    assert_eq!(rec.expire_time - rec.create_time, time::Duration::hours(1));

    // An existing file is never overwritten, and costs no token.
    let o = e
        .run(&["node", "renewal-token", "n1", "--out", out_s])
        .await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("exists"), "{}", o.stderr);
    assert_eq!(std::fs::read_to_string(&out).unwrap(), text);
    assert_eq!(identity().await.unwrap().renewal_token, Some(rec));
}

/// `state` served as `torngatd run` serves the API on `listener` (the controller's TLS listener),
/// presenting `chain` (PEM, leaf first) for `key`. Its URL.
async fn serve_api(
    state: torngat_apiserver::AppState,
    listener: Listener,
    chain: &[u8],
    key: &[u8],
) -> String {
    serve_app(
        torngat_apiserver::testing::both_sides(state),
        listener,
        chain,
        key,
    )
    .await
}

/// [`serve_api`] of `app`: the API's router with a layer of the test's around it.
async fn serve_app(app: axum::Router, listener: Listener, chain: &[u8], key: &[u8]) -> String {
    let slot = std::sync::Arc::new(torngat_controller::CertSlot::from_pem(chain, key).unwrap());
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", l.local_addr().unwrap());
    let conns =
        torngat_controller::tls::api_incoming(l, slot, torngat_controller::Stop::never()).unwrap();
    tokio::spawn(testing::serve_tls_app(conns, app, listener));
    url
}

/// Picks the requests a test makes fail: from the method, the path and the fingerprint of the
/// caller's key, the status to answer instead of serving it.
type Fails = std::sync::Arc<dyn Fn(&str, &str, Option<String>) -> Option<u16> + Send + Sync>;

impl Env {
    /// Another server of [`Env`]'s API (the same store) that answers the requests `fails` picks
    /// with that status and the API's error body, as if the store did not answer (`503`) or the
    /// key were refused (`401`). Its URL.
    async fn api_failing(&self, fails: Fails) -> String {
        self.api_failing_after(fails, None).await
    }

    /// [`Env::api_failing`], each `503` with `Retry-After: <retry_after>` when given: as a
    /// controller that knows no leader answers, before any handler.
    async fn api_failing_after(&self, fails: Fails, retry_after: Option<&'static str>) -> String {
        use axum::extract::Request;
        use axum::middleware::Next;
        use axum::response::IntoResponse;
        let app = torngat_apiserver::testing::both_sides(testing::state(&self.store, self.dir.path())).layer(
            axum::middleware::from_fn(move |req: Request, next: Next| {
                let fails = fails.clone();
                async move {
                    let key = req
                        .extensions()
                        .get::<torngat_apiserver::ClientKey>()
                        .and_then(|k| k.0)
                        .map(|f| f.to_string());
                    match fails(req.method().as_str(), req.uri().path(), key) {
                        Some(code) => {
                            let status = if code == 401 { "UNAUTHENTICATED" } else { "UNAVAILABLE" };
                            let body = json!({"error": {"code": code, "message": "made to fail by the test", "status": status}});
                            let mut resp = (
                                axum::http::StatusCode::from_u16(code).unwrap(),
                                axum::Json(body),
                            )
                                .into_response();
                            if let Some(after) = retry_after.filter(|_| code == 503) {
                                resp.headers_mut().insert(
                                    axum::http::header::RETRY_AFTER,
                                    axum::http::HeaderValue::from_static(after),
                                );
                            }
                            resp
                        }
                        None => next.run(req).await,
                    }
                }
            }),
        );
        serve_app(
            app,
            Listener::Loopback,
            self.api_tls.0.as_bytes(),
            self.api_tls.1.as_bytes(),
        )
        .await
    }
}

/// The API on the network, over TLS as `torngatd serve` serves it, presenting `chain`
/// for `key`. Its URL.
async fn tls_api(e: &Env, chain: &[u8], key: &[u8]) -> String {
    let state = testing::state(&e.store, e.dir.path());
    serve_api(state, Listener::Network, chain, key).await
}

impl Env {
    /// `torngat --ca-file <ca> node list` against `api` (the option, not the environment).
    async fn list_over_tls(&self, api: &str, ca: &str) -> Out {
        let ca = self.dir.path().join(ca);
        let ca = ca.to_str().unwrap();
        self.exec_ca(&["--ca-file", ca, "node", "list"], "key", api, None)
            .await
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn over_tls_the_server_is_verified_against_the_cluster_ca() {
    use torngat_pki::{Ca, ServerRole};
    let e = Env::new().await;
    let ca = Ca::generate().unwrap();
    std::fs::write(e.dir.path().join("ca.pem"), ca.cert_pem()).unwrap();
    let serve = |issued: torngat_pki::Issued| {
        let e = &e;
        async move {
            let key = issued.key_pem.clone().unwrap();
            tls_api(e, issued.chain_pem.as_bytes(), key.as_bytes()).await
        }
    };
    let api = serve(ca.issue_server(ServerRole::Platform).unwrap()).await;

    // Verified against the CA file: it works, also through the environment.
    let o = e.list_over_tls(&api, "ca.pem").await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    let ca_pem = e.dir.path().join("ca.pem");
    let o = e
        .exec_ca(&["node", "list"], "key", &api, Some(&ca_pem))
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);

    // No CA file given: this machine's (`/var/lib/torngat/identity/ca.pem`), absent here or
    // another cluster's, so refused before anything is sent, never plain HTTP instead.
    let o = e.exec_ca(&["node", "list"], "key", &api, None).await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr.contains("/var/lib/torngat/identity/ca.pem"),
        "{}",
        o.stderr
    );
    // A CA file that is missing, or holds something else: named by its option, not its path.
    let o = e.list_over_tls(&api, "nope.pem").await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr.contains("the file given to --ca-file"),
        "{}",
        o.stderr
    );
    assert!(!o.stderr.contains("nope.pem"), "{}", o.stderr);
    std::fs::write(e.dir.path().join("junk.pem"), "junk").unwrap();
    let o = e.list_over_tls(&api, "junk.pem").await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr.contains("the file given to --ca-file")
            && o.stderr.contains("expected the cluster CA certificate"),
        "{}",
        o.stderr
    );
    assert!(!o.stderr.contains("junk.pem"), "{}", o.stderr);

    // Another cluster's CA: refused in TLS.
    let other = Ca::generate().unwrap();
    std::fs::write(e.dir.path().join("other.pem"), other.cert_pem()).unwrap();
    let o = e.list_over_tls(&api, "other.pem").await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("no request was sent"), "{}", o.stderr);

    // The cluster's other certificates are not the API's: a node's (client authentication only,
    // `<node>.node.torngat`) and the controller's (`controller.torngat`).
    let node = serve(
        ca.issue_node(&torngat_api::Name::new("api").unwrap())
            .unwrap(),
    )
    .await;
    let controller = serve(ca.issue_controller().unwrap()).await;
    for url in [node, controller] {
        let o = e.list_over_tls(&url, "ca.pem").await;
        assert_eq!(o.code, 1, "{url}");
        assert!(o.stderr.contains("no request was sent"), "{}", o.stderr);
    }
    e.store.shutdown().await.unwrap();
}

/// #571: the server that has the customers' certificate of this very cluster is refused where a
/// request for the operators' API goes: nothing is sent, and the message says as whom it was
/// verified; the same server is taken for a customers' request.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_refuses_api_torngat_on_the_platform_address() {
    let (customers, operators) = names_taken(torngat_pki::ServerRole::Api).await;
    assert!(customers.is_ok(), "{customers:?}");
    let said = operators.unwrap_err();
    assert!(said.contains("verified as platform.torngat"), "{said}");
}

/// #571: the reverse, for a customers' request at the operators' server.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_refuses_platform_torngat_on_the_customers_address() {
    let (customers, operators) = names_taken(torngat_pki::ServerRole::Platform).await;
    assert!(operators.is_ok(), "{operators:?}");
    let said = customers.unwrap_err();
    assert!(said.contains("verified as api.torngat"), "{said}");
}

/// A customers' request and an operators', made to one server that has this cluster's certificate
/// of `role` alone: what the CLI said of each if it failed, having sent nothing.
async fn names_taken(role: torngat_pki::ServerRole) -> (Result<(), String>, Result<(), String>) {
    let e = Env::new().await;
    let issued = e.ca.issue_server(role).unwrap();
    let (chain, key) = (issued.chain_pem.as_bytes(), issued.key_pem.unwrap());
    let got = counter();
    let api = counting(chain, key.as_bytes(), got.clone()).await;
    let made = async |path: &str| {
        let before = count(&got);
        let o = e.exec(&["api", "GET", path], "key", &api).await;
        assert_eq!(count(&got) - before, usize::from(o.code == 0), "{path}");
        if o.code == 0 {
            return Ok(());
        }
        assert!(o.stderr.contains("no request was sent"), "{}", o.stderr);
        Err(o.stderr)
    };
    let customers = made("/v1/orgs/acme/projects").await;
    let operators = made("/v1/platform/nodes").await;
    e.store.shutdown().await.unwrap();
    (customers, operators)
}

/// The CA file holds exactly one certificate: the operator checks the fingerprint of one, so a
/// second root added to the file (before or after it) would be trusted unchecked. Refused before
/// anything is sent.
/// The CLI and the API's listener (the controller's TLS) settle on the hybrid key exchange
/// X25519 + ML-KEM-768 (`torngat_pki::tls`), on every connection of a command.
#[tokio::test(flavor = "multi_thread")]
async fn over_tls_the_cli_and_the_api_negotiate_the_hybrid_key_exchange() {
    use std::sync::{Arc, Mutex};
    use tokio_stream::StreamExt;
    use torngat_pki::{Ca, ServerRole};
    let e = Env::new().await;
    let ca = Ca::generate().unwrap();
    std::fs::write(e.dir.path().join("ca.pem"), ca.cert_pem()).unwrap();
    let issued = ca.issue_server(ServerRole::Platform).unwrap();
    let key = issued.key_pem.unwrap();
    let slot = Arc::new(
        torngat_controller::CertSlot::from_pem(issued.chain_pem.as_bytes(), key.as_bytes())
            .unwrap(),
    );
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", l.local_addr().unwrap());
    let groups = Arc::new(Mutex::new(Vec::new()));
    let seen = groups.clone();
    let conns = torngat_controller::tls::api_incoming(l, slot, torngat_controller::Stop::never())
        .unwrap()
        .map(move |c| {
            if let Ok(s) = &c {
                let group = s.get_ref().1.negotiated_key_exchange_group();
                seen.lock().unwrap().push(group.map(|g| g.name()));
            }
            c
        });
    let state = testing::state(&e.store, e.dir.path());
    tokio::spawn(torngat_apiserver::serve_tls(
        conns,
        torngat_apiserver::routes::Side::Platform,
        state,
        Listener::Network,
    ));

    let o = e.list_over_tls(&url, "ca.pem").await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let groups = groups.lock().unwrap();
    assert!(!groups.is_empty());
    assert!(
        groups
            .iter()
            .all(|g| *g == Some(rustls::NamedGroup::X25519MLKEM768)),
        "{groups:?}"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn over_tls_a_ca_file_with_two_certificates_is_refused() {
    use tokio::io::AsyncReadExt;
    use torngat_pki::{Ca, ServerRole};
    let e = Env::new().await;
    let ca = Ca::generate().unwrap();
    let rogue = Ca::generate().unwrap();
    // A server of the rogue CA, listening where the client is sent.
    let issued = rogue.issue_server(ServerRole::Platform).unwrap();
    let key = issued.key_pem.clone().unwrap();
    let rogue_api = tls_api(&e, issued.chain_pem.as_bytes(), key.as_bytes()).await;
    // And a bare listener that records whatever reaches it.
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let recorder = format!("https://{}", l.local_addr().unwrap());
    let got = tokio::spawn(async move {
        let mut got = Vec::new();
        while let Ok(Ok((mut c, _))) =
            tokio::time::timeout(std::time::Duration::from_secs(2), l.accept()).await
        {
            let _ = c.read_to_end(&mut got).await;
        }
        got
    });
    for (name, pems) in [
        ("first.pem", [ca.cert_pem(), rogue.cert_pem()]),
        ("second.pem", [rogue.cert_pem(), ca.cert_pem()]),
    ] {
        std::fs::write(e.dir.path().join(name), pems.concat()).unwrap();
        for api in [&rogue_api, &recorder] {
            let o = e.list_over_tls(api, name).await;
            assert_eq!(o.code, 1, "{name}: {}", o.stdout);
            assert!(
                o.stderr.contains("the file given to --ca-file")
                    && o.stderr.contains("holds 2 certificates"),
                "{}",
                o.stderr
            );
            assert!(!o.stderr.contains(name), "{}", o.stderr);
        }
    }
    assert!(got.await.unwrap().is_empty(), "nothing was sent");
    e.store.shutdown().await.unwrap();
}

/// A certificate for the API's name but for client authentication only (as a node's is) is
/// refused for its extended key usage alone: the same certificate for server authentication
/// passes.
#[tokio::test(flavor = "multi_thread")]
async fn over_tls_a_certificate_without_server_authentication_is_refused() {
    use rcgen::{
        BasicConstraints, CertificateParams, ExtendedKeyUsagePurpose, IsCa, Issuer, KeyPair,
        KeyUsagePurpose,
    };
    let e = Env::new().await;
    let ca_key = KeyPair::generate().unwrap();
    let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
    p.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
    p.key_usages = vec![KeyUsagePurpose::KeyCertSign];
    let ca_pem = p.self_signed(&ca_key).unwrap().pem();
    std::fs::write(e.dir.path().join("ca.pem"), &ca_pem).unwrap();
    let issuer = Issuer::new(p, ca_key);
    for (eku, works) in [
        (ExtendedKeyUsagePurpose::ClientAuth, false),
        (ExtendedKeyUsagePurpose::ServerAuth, true),
    ] {
        let key = KeyPair::generate().unwrap();
        let mut leaf = CertificateParams::new(vec![torngat_pki::PLATFORM_NAME.to_owned()]).unwrap();
        leaf.extended_key_usages = vec![eku.clone()];
        let chain = leaf.signed_by(&key, &issuer).unwrap().pem() + &ca_pem;
        let api = tls_api(&e, chain.as_bytes(), key.serialize_pem().as_bytes()).await;
        let o = e.list_over_tls(&api, "ca.pem").await;
        assert_eq!(o.code == 0, works, "{eku:?}: {}", o.stderr);
    }
    e.store.shutdown().await.unwrap();
}

/// An https:// URL to a server that does not speak TLS: refused, and no request crosses the
/// connection.
#[tokio::test(flavor = "multi_thread")]
async fn over_tls_no_request_is_sent_without_a_verified_handshake() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let e = Env::new().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    std::fs::write(e.dir.path().join("ca.pem"), ca.cert_pem()).unwrap();
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let api = format!("https://{}", l.local_addr().unwrap());
    let got = tokio::spawn(async move {
        let (mut c, _) = l.accept().await.unwrap();
        let mut got = vec![0u8; 4096];
        let n = c.read(&mut got).await.unwrap_or(0);
        got.truncate(n);
        let _ = c
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
            .await;
        // Whatever comes until the client gives up.
        let mut rest = Vec::new();
        let _ =
            tokio::time::timeout(std::time::Duration::from_secs(5), c.read_to_end(&mut rest)).await;
        got.extend_from_slice(&rest);
        got
    });
    let o = e.list_over_tls(&api, "ca.pem").await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("no request was sent"), "{}", o.stderr);
    let got = got.await.unwrap();
    assert!(!got.is_empty(), "the client spoke TLS");
    let path = b"/v1/platform/nodes";
    assert!(
        !got.windows(path.len()).any(|w| w == path),
        "the request crossed the connection"
    );
    e.store.shutdown().await.unwrap();
}

/// `torngat boot add-signer` / `remove-signer` (key rotation): a certificate file (PEM or DER)
/// into one list of the boot setting, a certificate file or its SHA-256 out of one; the other
/// lists are kept.
#[tokio::test(flavor = "multi_thread")]
async fn boot_signers_are_added_and_removed() {
    let e = Env::new().await;
    let ca = torngat_pki::Ca::generate().unwrap();
    let pem = e.dir.path().join("signer.pem");
    std::fs::write(&pem, ca.cert_pem()).unwrap();
    let der = e.dir.path().join("signer.der");
    std::fs::write(&der, ca.cert_der()).unwrap();
    let hash = torngat_pki::hex_sha256(ca.cert_der());
    let other_ca = torngat_pki::Ca::generate().unwrap();
    let other_pem = e.dir.path().join("other.pem");
    std::fs::write(&other_pem, other_ca.cert_pem()).unwrap();
    let other = torngat_pki::hex_sha256(other_ca.cert_der());

    // No setting yet: required (as TPMs are), nothing accepted, said plainly.
    let o = e.run(&["boot", "show"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["boot"], json!([]));
    assert!(
        o.stderr.contains("every join would be refused"),
        "{}",
        o.stderr
    );
    // While required, a change that leaves it refusing every join is refused: filled in while
    // not required.
    let o = e
        .run(&["boot", "add-signer", "db", "--cert", pem.to_str().unwrap()])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("every join"), "{}", o.stderr);
    let o = e.run(&["boot", "set-required", "false"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["required"], json!(false));
    let o = e
        .run(&["boot", "add-signer", "db", "--cert", pem.to_str().unwrap()])
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["db"], json!([hash]));
    let o = e
        .run(&[
            "boot",
            "add-signer",
            "boot",
            "--cert",
            other_pem.to_str().unwrap(),
        ])
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["boot"], json!([other]));
    assert_eq!(o.json()["db"], json!([hash]), "the other lists are kept");
    // Twice: refused, nothing changed.
    let o = e
        .run(&["boot", "add-signer", "db", "--cert", der.to_str().unwrap()])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("already accepted"), "{}", o.stderr);
    // A file that is not a certificate; a hash that is not one (`remove-signer`; `add-signer`
    // takes no hash: `add_signer_takes_only_a_certificate_file`).
    let junk = e.dir.path().join("junk");
    std::fs::write(&junk, b"junk").unwrap();
    let o = e
        .run(&[
            "boot",
            "add-signer",
            "kek",
            "--cert",
            junk.to_str().unwrap(),
        ])
        .await;
    assert_ne!(o.code, 0);
    let o = e
        .run(&["boot", "remove-signer", "kek", "--sha256", "AB"])
        .await;
    assert_ne!(o.code, 0);
    assert!(o.stderr.contains("64 lowercase hex"), "{}", o.stderr);
    // Removed by its DER file.
    let o = e
        .run(&[
            "boot",
            "remove-signer",
            "db",
            "--cert",
            der.to_str().unwrap(),
        ])
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["db"], json!([]));
    let o = e
        .run(&["boot", "remove-signer", "db", "--sha256", &other])
        .await;
    assert!(o.stderr.contains("is not accepted"), "{}", o.stderr);
    // Required again once every list accepts what boots.
    for (list, cert) in [("pk", &pem), ("kek", &der), ("db", &other_pem)] {
        let o = e
            .run(&["boot", "add-signer", list, "--cert", cert.to_str().unwrap()])
            .await;
        assert_eq!(o.code, 0, "{}", o.stderr);
    }
    let o = e.run(&["boot", "set-required", "true"]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["required"], json!(true));
    assert!(!o.stderr.contains("note:"), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// A certificate made with openssl for these tests (P-256, self-signed, `CN=torngat test signer`),
/// and the SHA-256 of its DER encoding as `openssl x509 -outform DER | sha256sum` gives it.
const KNOWN_SIGNER: &str = "-----BEGIN CERTIFICATE-----
MIIBlDCCATmgAwIBAgIUShMH57M+NhLXqtWTD7z7IxHMEykwCgYIKoZIzj0EAwIw
HjEcMBoGA1UEAwwTdG9ybmdhdCB0ZXN0IHNpZ25lcjAgFw0yNjEyMjAxMDA0MzFa
GA8yMTI2MTEyNjEwMDQzMVowHjEcMBoGA1UEAwwTdG9ybmdhdCB0ZXN0IHNpZ25l
cjBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABMebyqgit9r25v0VshVqbUvx5NKS
5+YVjcRmZBqQTc6Twa68xj+Zk+GvK8+TUXmGsUJz1sWKUp0N5gBg9axjz3GjUzBR
MB0GA1UdDgQWBBQeo6IzLVPAGsqGZCcce+DgS5NqOzAfBgNVHSMEGDAWgBQeo6Iz
LVPAGsqGZCcce+DgS5NqOzAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kA
MEYCIQDF2ovQ+Tww9kcGI/u1NBQmChkaX8nb3Zyp31YSy4NrGwIhAM8Jsrvr0fgU
jo+n7VGJLW2UV6npcIl8UX6QlMqDfdQ5
-----END CERTIFICATE-----
";
const KNOWN_SIGNER_SHA256: &str =
    "1d28603033d34a85f0ae850ffb7534a70c30448b6319c393d72df29f4c8c6b6e";

/// Q451 c (#257): `torngat boot add-signer` takes a certificate file only and lists it by the
/// SHA-256 of its DER encoding, computed by the CLI (PEM and DER give the same); `--sha256` is an
/// unknown argument, refused by the parser (exit 2) before anything is sent, its value not shown.
#[tokio::test(flavor = "multi_thread")]
async fn add_signer_takes_only_a_certificate_file() {
    let e = Env::new().await;
    let pem = e.dir.path().join("known.pem");
    std::fs::write(&pem, KNOWN_SIGNER).unwrap();
    let der = e.dir.path().join("known.der");
    let [der_bytes] =
        <[Vec<u8>; 1]>::try_from(torngat_pki::pem_certs(KNOWN_SIGNER.as_bytes()).unwrap()).unwrap();
    std::fs::write(&der, der_bytes).unwrap();
    e.ok(&["boot", "set-required", "false"]).await;
    let o = e
        .ok(&["boot", "add-signer", "db", "--cert", pem.to_str().unwrap()])
        .await;
    assert_eq!(o.json()["db"], json!([KNOWN_SIGNER_SHA256]));
    let o = e
        .ok(&["boot", "add-signer", "kek", "--cert", der.to_str().unwrap()])
        .await;
    assert_eq!(o.json()["kek"], json!([KNOWN_SIGNER_SHA256]));

    // A SHA-256 given: refused by the parser, nothing sent, the value never printed.
    let got = counter();
    let api = counting(e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes(), got.clone()).await;
    let hex = "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08";
    let command = ["boot", "add-signer", "boot"].map(String::from);
    for given in [
        vec!["--sha256".into(), hex.into()],
        vec![format!("--sha256={hex}")],
    ] {
        let args = [&command[..], &given].concat();
        let o = exec_with(&e, &api, &args, None, b"").await;
        assert_eq!(o.code, 2, "{args:?}: {}", o.stderr);
        assert!(o.stderr.contains("unexpected argument"), "{}", o.stderr);
        let said = format!("{}{}", o.stdout, o.stderr).to_lowercase();
        assert!(!said.contains(hex), "{args:?} printed the value: {said}");
    }
    assert_eq!(count(&got), 0, "sent to the API");
    // Without --cert: refused, a certificate file is required.
    let o = e.run(&["boot", "add-signer", "boot"]).await;
    assert_eq!(o.code, 2, "{}", o.stderr);
    assert!(o.stderr.contains("--cert"), "{}", o.stderr);
    let o = e.ok(&["boot", "show"]).await;
    assert_eq!(o.json()["boot"], json!([]), "nothing added");
    e.store.shutdown().await.unwrap();
}

/// Writes `bytes` to a new private file (0600), as `torngat admin-key new` does.
fn write_private(path: &Path, bytes: &[u8]) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::write(path, bytes).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
}

/// The names and fingerprints of the keys the cluster holds, read with the key file "key".
async fn keys_held(e: &Env, key: &str) -> Vec<(String, String)> {
    let o = e
        .exec(&["-o", "json", "admin-key", "list"], key, &e.api)
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    o.json()["keys"]
        .as_array()
        .unwrap()
        .iter()
        .map(|k| {
            (
                k["name"].as_str().unwrap().to_owned(),
                k["fingerprint"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

/// `admin-key new` writes a new private file and prints the fingerprint alone; never over a file
/// already there. `fingerprint` reads it back; `add`, `list` and `remove` change and show what
/// the cluster holds, never the key the call is made with (so never the last), and with
/// `--fingerprint` only that key.
#[tokio::test(flavor = "multi_thread")]
async fn admin_keys_are_made_here_and_managed_through_the_api() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new().await;
    let o = e.exec(&["admin-key", "new"], "new-key", &e.api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let fp = o.stdout.trim().to_owned();
    assert!(
        fp.starts_with("torngatk1-sha256:") && fp.len() == 81,
        "{fp}"
    );
    let file = e.dir.path().join("new-key");
    assert_eq!(
        std::fs::metadata(&file).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let text = std::fs::read_to_string(&file).unwrap();
    assert!(!o.stdout.contains("PRIVATE") && !o.stderr.contains("PRIVATE"));
    let o = e.exec(&["admin-key", "new"], "new-key", &e.api).await;
    assert_ne!(o.code, 0, "an existing file is never overwritten");
    assert_eq!(std::fs::read_to_string(&file).unwrap(), text);
    let o = e
        .exec(&["admin-key", "fingerprint"], "new-key", &e.api)
        .await;
    assert_eq!(o.stdout.trim(), fp, "{}", o.stderr);

    // Not the cluster's yet.
    let o = e.exec(&["node", "list"], "new-key", &e.api).await;
    assert!(o.stderr.contains("UNAUTHENTICATED"), "{}", o.stderr);
    e.ok(&["admin-key", "add", "laptop", &fp]).await;
    let o = e.exec(&["node", "list"], "new-key", &e.api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = e.ok(&["admin-key", "list"]).await;
    assert!(
        o.stdout.contains("laptop") && o.stdout.contains(&fp),
        "{}",
        o.stdout
    );
    // Not with the key the request is made with; with --fingerprint, only that key.
    let o = e.run(&["admin-key", "remove", "test"]).await;
    assert!(
        o.code != 0 && o.stderr.contains("the key this request was made with"),
        "{}",
        o.stderr
    );
    let test = testing::admin_key().1.to_string();
    let o = e
        .exec(
            &["admin-key", "remove", "test", "--fingerprint", &fp],
            "new-key",
            &e.api,
        )
        .await;
    assert!(o.code != 0 && o.stderr.contains("ABORTED"), "{}", o.stderr);
    assert_eq!(keys_held(&e, "new-key").await.len(), 2, "nothing removed");
    let o = e
        .exec(
            &["admin-key", "remove", "test", "--fingerprint", &test],
            "new-key",
            &e.api,
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = e
        .exec(&["admin-key", "remove", "laptop"], "new-key", &e.api)
        .await;
    assert!(o.stderr.contains("FAILED_PRECONDITION"), "{}", o.stderr);
    assert_eq!(keys_held(&e, "new-key").await, [("laptop".into(), fp)]);
    e.store.shutdown().await.unwrap();
}

/// `admin-key replace` cut at any step and run again goes on from what the cluster holds, and
/// never leaves it without a key: cut after the new key was added, and cut after the old one was
/// removed (the old key then refused) (edge 9). A new key file that holds the old key is refused.
/// A step that fails ends the run with an error that says which keys are kept, and leaves a key
/// that opens the API: the new key not added (step 1 refused, or the old key refused and the new
/// one not held), the call with the new key failing (the store does not answer), the old key not
/// removed (step 3). A new key refused once (a controller whose list is up to a second old) is
/// tried again.
#[tokio::test(flavor = "multi_thread")]
async fn a_cut_replacement_never_leaves_no_key() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    let e = Env::new().await;
    let make = async |file: &str| {
        let o = e.exec(&["admin-key", "new"], file, &e.api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        o.stdout.trim().to_owned()
    };
    let old = testing::admin_key().1.to_string();
    let replace_at = async |old_file: &str, new_file: &str, name: &str, api: &str| {
        let new = e.dir.path().join(new_file);
        e.exec(
            &[
                "admin-key",
                "replace",
                "--new-key-file",
                new.to_str().unwrap(),
                "--name",
                name,
            ],
            old_file,
            api,
        )
        .await
    };
    let replace =
        async |old_file: &str, new_file: &str| replace_at(old_file, new_file, "next", &e.api).await;
    let pair = |n: &str, f: &str| (n.to_owned(), f.to_owned());
    let o = replace("key", "key").await;
    assert!(o.stderr.contains("same key"), "{}", o.stderr);

    // Cut after step 1: the new key added, the old one still there.
    let a = make("a").await;
    e.ok(&["admin-key", "add", "next", &a]).await;
    let o = replace("key", "a").await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(!o.stderr.contains("Added"), "{}", o.stderr);
    assert_eq!(keys_held(&e, "a").await, [("next".into(), a.clone())]);

    // Cut after step 3: the old key (a) already removed. Run again: the old key is refused, the
    // new one works, and nothing is left to remove.
    let b = make("b").await;
    let o = e.exec(&["admin-key", "add", "b", &b], "a", &e.api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = e.exec(&["admin-key", "remove", "next"], "b", &e.api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = replace("a", "b").await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stderr.contains("old key is refused"), "{}", o.stderr);
    assert_eq!(keys_held(&e, "b").await, [("b".into(), b.clone())]);

    // A whole run: added, called, the old one removed.
    let c = make("c").await;
    let o = replace("b", "c").await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(keys_held(&e, "c").await, [("next".into(), c.clone())]);
    assert_ne!(old, b);

    // Step 1 refused (a name already taken): the new key is not added; the old one is kept.
    let d = make("d").await;
    let o = replace_at("c", "d", "next", &e.api).await;
    assert_ne!(o.code, 0);
    assert!(
        o.stderr.contains("the new key was not added") && o.stderr.contains("nothing changed"),
        "{}",
        o.stderr
    );
    assert_eq!(keys_held(&e, "c").await, [pair("next", &c)]);

    // Step 1 without a known outcome (the store does not answer): it may have been added.
    let api = e
        .api_failing(Arc::new(|m: &str, p: &str, _: Option<String>| {
            (m == "POST" && p == "/v1/platform/adminKeys").then_some(503)
        }))
        .await;
    let o = replace_at("c", "d", "d", &api).await;
    assert_ne!(o.code, 0);
    assert!(
        o.stderr
            .contains("the new key may or may not have been added")
            && o.stderr.contains("run this again"),
        "{}",
        o.stderr
    );
    assert_eq!(keys_held(&e, "c").await, [pair("next", &c)]);

    // Step 2 fails (the store does not answer the new key's call): both keys kept, the error
    // says so and names the new one.
    let fails_for = |key: String, method: &'static str| -> Fails {
        Arc::new(move |m: &str, p: &str, k: Option<String>| {
            (m == method && p.starts_with("/v1/platform/adminKeys") && k.as_ref() == Some(&key))
                .then_some(503)
        })
    };
    let api = e.api_failing(fails_for(d.clone(), "GET")).await;
    let o = replace_at("c", "d", "d", &api).await;
    assert_ne!(o.code, 0);
    assert!(
        o.stderr
            .contains("the old key is kept, and the new one is listed as d"),
        "{}",
        o.stderr
    );
    assert_eq!(keys_held(&e, "c").await, [pair("next", &c), pair("d", &d)]);

    // Step 3 refused (here `409`, a change meanwhile): both keys kept, and a run again finishes.
    let refuses_delete = |key: String| -> Fails {
        Arc::new(move |m: &str, p: &str, k: Option<String>| {
            (m == "DELETE" && p.starts_with("/v1/platform/adminKeys") && k.as_ref() == Some(&key))
                .then_some(409)
        })
    };
    let api = e.api_failing(refuses_delete(d.clone())).await;
    let o = replace_at("c", "d", "d", &api).await;
    assert_ne!(o.code, 0);
    assert!(
        o.stderr.contains("the old key (next) was not removed")
            && o.stderr.contains("both keys are kept; run this again"),
        "{}",
        o.stderr
    );
    assert_eq!(keys_held(&e, "c").await, [pair("next", &c), pair("d", &d)]);
    // Step 3 without a known outcome (`503`, sent to no other address): it may have been
    // removed, and the message says so rather than that both are kept.
    let api = e.api_failing(fails_for(d.clone(), "DELETE")).await;
    let o = replace_at("c", "d", "d", &api).await;
    assert_ne!(o.code, 0);
    assert!(
        o.stderr
            .contains("the old key (next) may or may not have been removed")
            && o.stderr.contains("run this again"),
        "{}",
        o.stderr
    );
    assert!(!o.stderr.contains("both keys are kept"), "{}", o.stderr);
    assert_eq!(keys_held(&e, "c").await, [pair("next", &c), pair("d", &d)]);
    let o = replace_at("c", "d", "d", &e.api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(keys_held(&e, "d").await, [pair("d", &d)]);

    // The old key refused and the new one never added: an error that says neither opens the
    // API; nothing changed.
    let f = make("f").await;
    let o = replace_at("other-key", "f", "f", &e.api).await;
    assert_ne!(o.code, 0);
    assert!(
        o.stderr.contains("The old key is refused") && o.stderr.contains("neither key opens"),
        "{}",
        o.stderr
    );
    assert!(!o.stderr.contains("the old key is kept"), "{}", o.stderr);
    assert_eq!(keys_held(&e, "d").await, [pair("d", &d)]);

    // The new key refused once at step 2: tried again, the run finishes.
    let refused = Arc::new(AtomicBool::new(false));
    let api = {
        let (refused, f) = (refused.clone(), f.clone());
        e.api_failing(Arc::new(move |m: &str, _: &str, k: Option<String>| {
            (m == "GET" && k.as_ref() == Some(&f) && !refused.swap(true, Ordering::SeqCst))
                .then_some(401)
        }))
        .await
    };
    let o = replace_at("d", "f", "f", &api).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(refused.load(Ordering::SeqCst), "refused once");
    assert_eq!(keys_held(&e, "f").await, [pair("f", &f)]);
    e.store.shutdown().await.unwrap();
}

/// `trust` keeps a certificate of the API's chain only when its fingerprint is the one given: for
/// another fingerprint, or a malformed one, nothing is written; for the CA's (as `torngatd init`
/// prints it), the CA, which then verifies the API (edge 13). It replaces a file that holds
/// another CA, or no CA, only with `--force`.
#[tokio::test(flavor = "multi_thread")]
async fn a_ca_is_kept_only_under_its_fingerprint() {
    let e = Env::new().await;
    let ca_pem = std::fs::read(e.dir.path().join(CA)).unwrap();
    let ca_der = torngat_pki::pem_certs(&ca_pem).unwrap().remove(0);
    let ca = std::fs::read_to_string(e.dir.path().join("ca-fingerprint")).unwrap();
    let out = e.dir.path().join("trusted.pem");
    let out_s = out.to_str().unwrap();
    let other = torngat_pki::CaHash([7; 32]).to_string();
    for (fp, why) in [
        (
            other.as_str(),
            "presented no certificate whose fingerprint is",
        ),
        ("sha256:00", "--ca-fingerprint"),
        ("torngatk1-sha256:00", "--ca-fingerprint"),
    ] {
        let o = e
            .exec_ca(
                &["ca", "download", "--ca-fingerprint", fp, "--out", out_s],
                "missing",
                &e.api,
                None,
            )
            .await;
        assert_ne!(o.code, 0, "{fp}");
        assert!(o.stderr.contains(why), "{fp}: {}", o.stderr);
        assert!(!out.exists(), "{fp}: nothing written");
    }
    let o = e
        .exec_ca(
            &["ca", "download", "--ca-fingerprint", &ca, "--out", out_s],
            "missing",
            &e.api,
            None,
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    // Elsewhere than the default file: the option to give it.
    assert!(
        o.stdout.contains("--ca-file or TORNGAT_CA_FILE"),
        "{}",
        o.stdout
    );
    assert_eq!(
        torngat_pki::pem_certs(&std::fs::read(&out).unwrap()).unwrap(),
        std::slice::from_ref(&ca_der)
    );
    let o = e
        .exec_ca(&["node", "list"], "key", &e.api, Some(&out))
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    // The same CA again: kept. Another CA (a cluster made again) or a file that is not one CA
    // certificate: refused without --force, the file as it was; replaced with it.
    let trust = async |extra: &[&str]| {
        let args = [
            &["ca", "download", "--ca-fingerprint", &ca, "--out", out_s][..],
            extra,
        ]
        .concat();
        e.exec_ca(&args, "missing", &e.api, None).await
    };
    let o = trust(&[]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let another = torngat_pki::Ca::generate().unwrap();
    for held in [
        another.cert_pem().as_bytes().to_vec(),
        b"not a certificate".to_vec(),
    ] {
        std::fs::write(&out, &held).unwrap();
        let o = trust(&[]).await;
        assert_ne!(o.code, 0);
        assert!(o.stderr.contains("--force"), "{}", o.stderr);
        assert_eq!(std::fs::read(&out).unwrap(), held, "kept as it was");
        let o = trust(&["--force"]).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!(
            torngat_pki::pem_certs(&std::fs::read(&out).unwrap()).unwrap(),
            std::slice::from_ref(&ca_der),
            "the cluster's CA"
        );
    }
    e.store.shutdown().await.unwrap();
}

/// Where a [`redirector`] sends a request, from its path and query: the `Location` it answers.
type To = std::sync::Arc<dyn Fn(&str) -> String + Send + Sync>;

/// A server of the API's certificate that answers every request `307` to `to` of its path and
/// query, before reading its body, and counts the requests it got. Its URL.
async fn redirector(
    e: &Env,
    to: To,
    got: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> String {
    let app = axum::Router::new().fallback(move |req: axum::extract::Request| {
        let to = to.clone();
        let got = got.clone();
        async move {
            got.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            let path = req.uri().path_and_query().map_or("/", |p| p.as_str());
            (
                axum::http::StatusCode::TEMPORARY_REDIRECT,
                [(axum::http::header::LOCATION, to(path))],
            )
        }
    });
    serve_app(
        app,
        Listener::Loopback,
        e.api_tls.0.as_bytes(),
        e.api_tls.1.as_bytes(),
    )
    .await
}

/// A server, presenting `chain` for `key`, that counts the requests it gets and answers each one
/// `200 {}`. Its URL.
async fn counting(
    chain: &[u8],
    key: &[u8],
    got: std::sync::Arc<std::sync::atomic::AtomicUsize>,
) -> String {
    let app = axum::Router::new().fallback(move || {
        let got = got.clone();
        async move {
            got.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            axum::Json(json!({}))
        }
    });
    serve_app(app, Listener::Loopback, chain, key).await
}

fn counter() -> std::sync::Arc<std::sync::atomic::AtomicUsize> {
    std::sync::Arc::default()
}

fn count(c: &std::sync::atomic::AtomicUsize) -> usize {
    c.load(std::sync::atomic::Ordering::SeqCst)
}

/// An `https://` address where nothing listens.
async fn nowhere() -> String {
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    format!("https://{}", l.local_addr().unwrap())
}

/// A server of the API's certificate that reads each request's head and closes the connection
/// without an answer, counting the requests. Its URL.
async fn unanswering(e: &Env, got: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> String {
    closing(e, got, "").await
}

/// [`unanswering`], after sending `begun`, the beginning of an answer.
async fn closing(
    e: &Env,
    got: std::sync::Arc<std::sync::atomic::AtomicUsize>,
    begun: &'static str,
) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let config = testing::server_config(&e.api_tls.0, &e.api_tls.1);
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://{}", l.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = l.accept().await else {
                return;
            };
            let (config, got) = (config.clone(), got.clone());
            tokio::spawn(async move {
                let Ok(mut tls) = tokio_rustls::TlsAcceptor::from(config).accept(tcp).await else {
                    return;
                };
                let mut head = Vec::new();
                let mut b = [0u8; 1024];
                while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                    match tls.read(&mut b).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => head.extend_from_slice(&b[..n]),
                    }
                }
                got.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let _ = tls.write_all(begun.as_bytes()).await;
                let _ = tls.flush().await;
            });
        }
    });
    url
}

/// The join tokens the store holds.
async fn join_tokens(e: &Env) -> usize {
    e.store
        .list(
            &torngat_store::Prefix::new("platform", ["jointokens"]).unwrap(),
            None,
            100,
        )
        .await
        .unwrap()
        .len()
}

/// Case 4: two controllers that each name the other as the leader (an election): the CLI stops
/// after 3 redirects, 4 requests in all, and says the cluster has no leader.
#[tokio::test(flavor = "multi_thread")]
async fn redirects_are_bounded() {
    let e = Env::new().await;
    let other = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let (a_got, b_got) = (counter(), counter());
    let to_b = other.clone();
    let a = redirector(
        &e,
        std::sync::Arc::new(move |p| format!("{}{p}", to_b.lock().unwrap())),
        a_got.clone(),
    )
    .await;
    let to_a = a.clone();
    let b = redirector(
        &e,
        std::sync::Arc::new(move |p| format!("{to_a}{p}")),
        b_got.clone(),
    )
    .await;
    *other.lock().unwrap() = b;
    let o = e.exec(&["node", "list"], "key", &a).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(
        o.stderr.contains("the cluster has no leader now"),
        "{}",
        o.stderr
    );
    assert_eq!(count(&a_got) + count(&b_got), 4);
    e.store.shutdown().await.unwrap();
}

/// #256: a `307` is answered before any handler, so nothing was done where the redirects went:
/// after 3 of them, the CLI tries its next address, which answers. A write is made there once.
#[tokio::test(flavor = "multi_thread")]
async fn after_its_redirects_the_cli_tries_the_next_address() {
    let e = Env::new().await;
    let other = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
    let (a_got, b_got) = (counter(), counter());
    let to_b = other.clone();
    let a = redirector(
        &e,
        std::sync::Arc::new(move |p| format!("{}{p}", to_b.lock().unwrap())),
        a_got.clone(),
    )
    .await;
    let to_a = a.clone();
    let b = redirector(
        &e,
        std::sync::Arc::new(move |p| format!("{to_a}{p}")),
        b_got.clone(),
    )
    .await;
    *other.lock().unwrap() = b;
    let both = format!("{a},{}", e.api);
    let o = e.exec(&["node", "list"], "key", &both).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    assert_eq!(count(&a_got) + count(&b_got), 4);
    let body = e.dir.path().join("token.json");
    std::fs::write(&body, json!({"ttl_seconds": 3600}).to_string()).unwrap();
    let o = e
        .exec(
            &[
                "api",
                "POST",
                "/v1/platform/joinTokens",
                "--data",
                body.to_str().unwrap(),
            ],
            "key",
            &both,
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(count(&a_got) + count(&b_got), 8);
    assert_eq!(join_tokens(&e).await, 1);
    e.store.shutdown().await.unwrap();
}

/// Case 5: a redirect is followed only to `https://`, the same path and query, and a server that
/// the cluster CA verifies as `platform.torngat`: to plain HTTP, another path, a user name, a
/// server of another CA's API, or a node's certificate of this CA, it is not followed, or stops in
/// TLS, and nothing is sent there. To the API, it is followed and the key is proved again there.
#[tokio::test(flavor = "multi_thread")]
async fn a_redirect_is_followed_only_to_the_api() {
    use torngat_pki::{Ca, ServerRole};
    let e = Env::new().await;
    let other_ca = Ca::generate().unwrap();
    let foreign = other_ca.issue_server(ServerRole::Platform).unwrap();
    let foreign_got = counter();
    let foreign = counting(
        foreign.chain_pem.as_bytes(),
        foreign.key_pem.unwrap().as_bytes(),
        foreign_got.clone(),
    )
    .await;
    let plain_got = counter();
    let plain = counting(
        e.api_tls.0.as_bytes(),
        e.api_tls.1.as_bytes(),
        plain_got.clone(),
    )
    .await;
    let plain_http = plain.replacen("https://", "http://", 1);
    let plain_host = plain.trim_start_matches("https://").to_owned();
    for (to, why) in [
        (
            std::sync::Arc::new(move |p: &str| format!("{plain_http}{p}")) as To,
            "plain HTTP",
        ),
        (
            std::sync::Arc::new({
                let plain = plain.clone();
                move |_: &str| format!("{plain}/v1/platform/backup")
            }),
            "another path",
        ),
        (
            std::sync::Arc::new({
                let plain = plain.clone();
                move |p: &str| format!("{plain}{p}?x=1")
            }),
            "another query",
        ),
        (
            std::sync::Arc::new(move |p: &str| format!("https://user@{plain_host}{p}")),
            "a user name",
        ),
        (
            std::sync::Arc::new(|p: &str| p.to_owned()),
            "a relative address",
        ),
        // #256: a name, even one that resolves to the API's own address, is neither looked up
        // nor reached: only an IP address.
        (
            std::sync::Arc::new({
                let named = plain.replacen("127.0.0.1", "localhost", 1);
                move |p: &str| format!("{named}{p}")
            }),
            "a host name",
        ),
    ] {
        let a = redirector(&e, to, counter()).await;
        let o = e.exec(&["node", "list"], "key", &a).await;
        assert_eq!(o.code, 1, "{why}: {}", o.stdout);
        assert!(o.stderr.contains("not followed"), "{why}: {}", o.stderr);
        assert_eq!(count(&plain_got), 0, "{why}: sent there");
    }
    // Another CA's API, or a node's certificate of this cluster's CA: the handshake fails there,
    // nothing is sent.
    let node =
        e.ca.issue_node(&torngat_api::Name::new("n1").unwrap())
            .unwrap();
    let node_got = counter();
    let node = counting(
        node.chain_pem.as_bytes(),
        node.key_pem.unwrap().as_bytes(),
        node_got.clone(),
    )
    .await;
    for target in [foreign, node] {
        let a = redirector(
            &e,
            std::sync::Arc::new(move |p| format!("{target}{p}")),
            counter(),
        )
        .await;
        let o = e.exec(&["node", "list"], "key", &a).await;
        assert_eq!(o.code, 1, "{}", o.stdout);
        assert!(o.stderr.contains("no request was sent"), "{}", o.stderr);
    }
    assert_eq!(count(&foreign_got) + count(&node_got), 0);
    // The cluster's API: followed, and the administrator's key is proved there again.
    let api = e.api.clone();
    let a = redirector(
        &e,
        std::sync::Arc::new(move |p| format!("{api}{p}")),
        counter(),
    )
    .await;
    let o = e.exec(&["node", "list"], "key", &a).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    let o = e.exec(&["node", "list"], "other-key", &a).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("UNAUTHENTICATED"), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// Case 10: the leader a controller sends the request to cannot be reached from here: nothing was
/// sent to it, so the next address is tried (another controller may lead by then); when none
/// answers, the error names the leader's address and says that this machine must reach every
/// controller's API.
#[tokio::test(flavor = "multi_thread")]
async fn an_unreachable_leader_is_named() {
    let e = Env::new().await;
    let gone = nowhere().await;
    let host = gone.trim_start_matches("https://").to_owned();
    let to = gone.clone();
    let a = redirector(
        &e,
        std::sync::Arc::new(move |p| format!("{to}{p}")),
        counter(),
    )
    .await;
    let o = e.exec(&["node", "list"], "key", &a).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains(&host), "{}", o.stderr);
    assert!(
        o.stderr.contains("port 8444) of every controller"),
        "{}",
        o.stderr
    );
    // Nothing was sent: the next address is tried, and answers.
    let api = e.api.clone();
    let o = e
        .exec(&["node", "list"], "key", &format!("{a},{api}"))
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    // A write too, made once.
    let body = e.dir.path().join("token.json");
    std::fs::write(&body, json!({"ttl_seconds": 3600}).to_string()).unwrap();
    let o = e
        .exec(
            &[
                "api",
                "POST",
                "/v1/platform/joinTokens",
                "--data",
                body.to_str().unwrap(),
            ],
            "key",
            &format!("{a},{api}"),
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(join_tokens(&e).await, 1);
    // No address answers: the leader is still named.
    let o = e
        .exec(
            &["node", "list"],
            "key",
            &format!("{a},{}", nowhere().await),
        )
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains(&host), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// Case 6, the CLI's side: with several addresses, it tries the next one when one cannot be
/// reached, answers `503` with `Retry-After` (no leader) or to a read, or `429` (held back before
/// any handler), and stops at any other answer; when none answers, the
/// error gives each address's failure. Given in the environment or with --api again.
#[tokio::test(flavor = "multi_thread")]
async fn the_cli_moves_on_at_a_503_or_an_unreachable_address() {
    let e = Env::new().await;
    let gone = nowhere().await;
    let busy = e
        .api_failing(std::sync::Arc::new(|_, _, _| Some(503)))
        .await;
    let refusing = e
        .api_failing(std::sync::Arc::new(|_, _, _| Some(401)))
        .await;
    let api = e.api.clone();
    let o = e
        .exec(&["node", "list"], "key", &format!("{gone},{busy},{api}"))
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    let o = e
        .exec(
            &[
                "--platform-api",
                &busy,
                "--platform-api",
                &api,
                "node",
                "list",
            ],
            "key",
            &gone,
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    // Any other answer is the answer.
    let o = e
        .exec(&["node", "list"], "key", &format!("{refusing},{api}"))
        .await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("UNAUTHENTICATED"), "{}", o.stderr);
    // None answers: each one's failure.
    let o = e
        .exec(&["node", "list"], "key", &format!("{gone},{busy}"))
        .await;
    assert_eq!(o.code, 1);
    let gone_host = gone.trim_start_matches("https://");
    assert!(o.stderr.contains(gone_host), "{}", o.stderr);
    assert!(o.stderr.contains("UNAVAILABLE"), "{}", o.stderr);
    // A write: a `503` with `Retry-After` (no leader, nothing done) is passed over; a `503`
    // without it may be an unknown outcome: the answer, never sent elsewhere.
    let no_leader = e
        .api_failing_after(std::sync::Arc::new(|_, _, _| Some(503)), Some("1"))
        .await;
    let body = e.dir.path().join("token.json");
    std::fs::write(&body, json!({"ttl_seconds": 3600}).to_string()).unwrap();
    let post = |apis: String| {
        let body = body.to_str().unwrap().to_owned();
        let e = &e;
        async move {
            e.exec(
                &["api", "POST", "/v1/platform/joinTokens", "--data", &body],
                "key",
                &apis,
            )
            .await
        }
    };
    let o = post(format!("{busy},{api}")).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(
        o.stderr.contains("UNAVAILABLE") && o.stderr.contains("may have been made"),
        "{}",
        o.stderr
    );
    assert_eq!(join_tokens(&e).await, 0, "not sent to the next address");
    let o = post(format!("{gone},{no_leader},{api}")).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(join_tokens(&e).await, 1, "made once");
    // `429`: this address is held back before any handler, nothing was done there.
    let held_back = e
        .api_failing(std::sync::Arc::new(|_, _, _| Some(429)))
        .await;
    let o = post(format!("{held_back},{api}")).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(join_tokens(&e).await, 2, "made once more");
    let o = e
        .exec(&["node", "list"], "key", &format!("{held_back},{api}"))
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// A change sent and not answered (the connection closed under it) may have been made: the
/// error says so, and it is sent to no other address. A read so failed says nothing of the kind.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_sent_and_not_answered_may_have_been_made() {
    let e = Env::new().await;
    let got = counter();
    let mute = unanswering(&e, got.clone()).await;
    let api = e.api.clone();
    let body = e.dir.path().join("token.json");
    std::fs::write(&body, json!({"ttl_seconds": 3600}).to_string()).unwrap();
    let o = e
        .exec(
            &[
                "api",
                "POST",
                "/v1/platform/joinTokens",
                "--data",
                body.to_str().unwrap(),
            ],
            "key",
            &format!("{mute},{api}"),
        )
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("may have been made"), "{}", o.stderr);
    assert_eq!(count(&got), 1);
    assert_eq!(join_tokens(&e).await, 0, "not sent to the next address");
    let o = e.exec(&["node", "list"], "key", &mute).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(!o.stderr.contains("may have been made"), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// G3: after a round of every address in which nothing was done and a controller said
/// `Retry-After` (no leader, an election), the CLI waits that long, at most 2 s, and makes one
/// more round, one only; a `503` without it to a read is passed over, with no second round.
#[tokio::test(flavor = "multi_thread")]
async fn after_a_round_without_a_leader_the_cli_waits_and_tries_once_more() {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::{Duration, Instant};
    let e = Env::new().await;
    let gone = nowhere().await;
    // No leader at the first request, then served.
    let got = counter();
    let once = {
        let got = got.clone();
        e.api_failing_after(
            Arc::new(move |_, _, _| (got.fetch_add(1, Ordering::SeqCst) == 0).then_some(503)),
            Some("1"),
        )
        .await
    };
    let t = Instant::now();
    let o = e
        .exec(&["node", "list"], "key", &format!("{gone},{once}"))
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    assert_eq!(count(&got), 2);
    assert!(t.elapsed() >= Duration::from_secs(1), "{:?}", t.elapsed());
    // Never a leader: two rounds, no more; a long Retry-After is waited 2 s at most.
    let got: Arc<AtomicUsize> = counter();
    let never = {
        let got = got.clone();
        e.api_failing_after(
            Arc::new(move |_, _, _| {
                got.fetch_add(1, Ordering::SeqCst);
                Some(503)
            }),
            Some("30"),
        )
        .await
    };
    let t = Instant::now();
    let o = e.exec(&["node", "list"], "key", &never).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("UNAVAILABLE"), "{}", o.stderr);
    assert_eq!(count(&got), 2);
    let took = t.elapsed();
    assert!(
        took >= Duration::from_secs(2) && took < Duration::from_secs(20),
        "{took:?}"
    );
    // A `503` without Retry-After to a read: passed over, but no second round.
    let got: Arc<AtomicUsize> = counter();
    let busy = {
        let got = got.clone();
        e.api_failing(Arc::new(move |_, _, _| {
            got.fetch_add(1, Ordering::SeqCst);
            Some(503)
        }))
        .await
    };
    let o = e
        .exec(&["node", "list"], "key", &format!("{busy},{never}"))
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert_eq!(count(&got), 1);
    // Nothing sent anywhere (no Retry-After heard): no second round either.
    let t = Instant::now();
    let o = e.exec(&["node", "list"], "key", &gone).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    e.store.shutdown().await.unwrap();
}

/// A `429` over a bound on the requests served at once (of this key, or of the controller) did
/// nothing: the CLI goes on to the next address, a change too; when none served it, it waits as
/// `Retry-After` says and makes one more round, one only, then fails with the reason's text.
#[tokio::test(flavor = "multi_thread")]
async fn a_429_of_each_reason_is_tried_at_the_next_address_then_once_more() {
    use std::sync::atomic::Ordering;
    use std::sync::{Arc, Mutex};
    let e = Env::new().await;
    let body = e.dir.path().join("token.json");
    std::fs::write(&body, json!({"ttl_seconds": 3600}).to_string()).unwrap();
    let post = ["api", "POST", "/v1/platform/joinTokens", "--data"];
    let post = [&post[..], &[body.to_str().unwrap()]].concat();
    for (one_key, text) in [
        (true, "RESOURCE_EXHAUSTED: too many requests of this key"),
        (false, "RESOURCE_EXHAUSTED: this controller is serving"),
    ] {
        // An API whose places are held until its request number `free_at`, and its requests.
        let busy = async |free_at: usize| {
            let state = testing::state(&e.store, e.dir.path());
            let held = if one_key {
                let key = testing::admin_key().1;
                testing::hold_places(&state.places, Listener::Network, key)
            } else {
                testing::hold_network_places(&state.places)
            };
            let (got, held) = (counter(), Arc::new(Mutex::new(held)));
            let counted = got.clone();
            let layer = axum::middleware::from_fn(
                move |req: axum::extract::Request, next: axum::middleware::Next| {
                    if counted.fetch_add(1, Ordering::SeqCst) + 1 == free_at {
                        held.lock().unwrap().clear();
                    }
                    next.run(req)
                },
            );
            let app = torngat_apiserver::testing::both_sides(state).layer(layer);
            let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
            (serve_app(app, Listener::Network, chain, key).await, got)
        };
        let made = join_tokens(&e).await;
        let (never, got) = busy(usize::MAX).await;
        let api = e.api.clone();
        let o = e.exec(&post, "key", &format!("{never},{api}")).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!((count(&got), join_tokens(&e).await), (1, made + 1));
        let o = e.exec(&post, "key", &never).await;
        assert_eq!(o.code, 1, "{}", o.stdout);
        assert!(o.stderr.contains(text), "{}", o.stderr);
        assert_eq!((count(&got), join_tokens(&e).await), (3, made + 1));
        let (once, got) = busy(2).await;
        let o = e.exec(&post, "key", &once).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        assert_eq!((count(&got), join_tokens(&e).await), (2, made + 2));
    }
    e.store.shutdown().await.unwrap();
}

/// Case 14: a controller of the earlier version that does not lead answers `503` without
/// `Retry-After`, as it did, and redirects nothing: the CLI passes it over to the next address for
/// a read (`GET`). A write answered so is the answer (its outcome cannot be told from a leader's
/// write that timed out): with that controller first in the list, writes stop until it is updated
/// (stated in the changes).
#[tokio::test(flavor = "multi_thread")]
async fn an_older_follower_is_passed_over() {
    let e = Env::new().await;
    let older = e
        .api_failing(std::sync::Arc::new(|m, p, _| {
            (m != "GET" || p != "/v1/version").then_some(503)
        }))
        .await;
    let api = e.api.clone();
    let o = e
        .exec(&["node", "get", "n1"], "key", &format!("{older},{api}"))
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["metadata"]["name"], "n1");
    // A write: stopped there, not sent to the next address.
    let body = e.dir.path().join("token.json");
    std::fs::write(&body, json!({"ttl_seconds": 3600}).to_string()).unwrap();
    let o = e
        .exec(
            &[
                "api",
                "POST",
                "/v1/platform/joinTokens",
                "--data",
                body.to_str().unwrap(),
            ],
            "key",
            &format!("{older},{api}"),
        )
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(o.stderr.contains("may have been made"), "{}", o.stderr);
    assert_eq!(join_tokens(&e).await, 0);
    e.store.shutdown().await.unwrap();
}

/// Case 9, the CLI's side: a request with a body sent to a controller that does not lead is sent
/// again, with its body, to the leader, and made there once.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_is_sent_again_to_the_leader_only() {
    let e = Env::new().await;
    let api = e.api.clone();
    let got = counter();
    let a = redirector(
        &e,
        std::sync::Arc::new(move |p| format!("{api}{p}")),
        got.clone(),
    )
    .await;
    let body = e.dir.path().join("token.json");
    std::fs::write(
        &body,
        json!({"ttl_seconds": 3600, "description": "rack 4"}).to_string(),
    )
    .unwrap();
    let o = e
        .exec(
            &[
                "api",
                "POST",
                "/v1/platform/joinTokens",
                "--data",
                body.to_str().unwrap(),
            ],
            "key",
            &a,
        )
        .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["description"], "rack 4");
    assert_eq!(count(&got), 1);
    assert_eq!(join_tokens(&e).await, 1);
    e.store.shutdown().await.unwrap();
}
/// The real CLI against three controllers ([`testing::Three`]), given only a controller that does
/// not lead: a list and a write are sent to the leader (the write made once), and so is an upload
/// part of 4 MiB, which that controller answers before reading it: the leader keeps it, once; the
/// controller that sent it on keeps nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_works_through_a_controller_that_does_not_lead() {
    let dir = tempfile::TempDir::new().unwrap();
    let three = testing::Three::form(dir.path(), Listener::Network).await;
    let ca = dir.path().join(CA);
    std::fs::write(&ca, three.ca.cert_pem()).unwrap();
    write_private(&dir.path().join("key"), testing::admin_key().0.as_bytes());
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    let apis = [three.api(follower), three.platform(follower)].map(|a| format!("https://{a}"));
    let run = |args: Vec<String>| {
        let (apis, ca) = (apis.clone(), ca.clone());
        let dir = dir.path().to_owned();
        async move {
            let args: Vec<&str> = args.iter().map(String::as_str).collect();
            exec_in(&dir, &args, "key", [&apis[0], &apis[1]], Some(&ca)).await
        }
    };
    let file = |name: &str, bytes: &[u8]| {
        let p = dir.path().join(name);
        std::fs::write(&p, bytes).unwrap();
        p.to_str().unwrap().to_owned()
    };
    let call = |method: &str, path: &str, data: Option<String>| {
        let mut args = vec!["api".to_owned(), method.to_owned(), path.to_owned()];
        if let Some(d) = data {
            args.extend(["--data".to_owned(), d]);
        }
        run(args)
    };
    // A node, as the controller records it.
    let node = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
        "spec": {"roles": ["compute"]}, "status": {}});
    three
        .store(leader)
        .put(
            Key::new("platform", ["nodes", "n1"]).unwrap(),
            serde_json::to_vec(&node).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let o = run(vec!["node".into(), "list".into()]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(o.stdout.contains("n1"), "{}", o.stdout);
    let o = run(vec!["version".into()]).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let token = file(
        "token.json",
        json!({"ttl_seconds": 3600}).to_string().as_bytes(),
    );
    let o = call("POST", "/v1/platform/joinTokens", Some(token)).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    let o = call("GET", "/v1/platform/joinTokens", None).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["items"].as_array().unwrap().len(), 1, "made once");

    // A platform image to upload, of 4 MiB.
    let disk: Vec<u8> = (0..4u32 << 20).map(|i| (i % 251) as u8).collect();
    for (path, body) in [
        (
            "/v1/platform/storagePools?storage_pool_id=n1-data",
            json!({"spec": {"node": "n1", "driver": "lvm", "source": "data"}}),
        ),
        (
            "/v1/platform/volumeTypes?volume_type_id=fast",
            json!({"spec": {"pools": ["n1-data"]}}),
        ),
        (
            "/v1/platform/images?image_id=big",
            json!({"spec": {"source": {"checksum": {"sha256": torngat_pki::hex_sha256(&disk)}},
                "volume_type": "fast"}}),
        ),
    ] {
        let data = file("body.json", body.to_string().as_bytes());
        let o = call("POST", path, Some(data)).await;
        assert_eq!(o.code, 0, "{path}: {}", o.stderr);
    }
    let part = file("part", &disk);
    let o = call("PUT", "/v1/platform/images/big/upload/parts/1", Some(part)).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["bytes"], json!(disk.len()));
    let o = call("GET", "/v1/platform/images/big/upload", None).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["parts"], json!([{"part": 1, "bytes": disk.len()}]));
    // Kept by the leader alone.
    let files = |id: u64| -> Vec<std::path::PathBuf> {
        let mut found = Vec::new();
        let mut dirs = vec![dir.path().join(format!("m{id}")).join("uploads")];
        while let Some(d) = dirs.pop() {
            for entry in std::fs::read_dir(&d).into_iter().flatten() {
                let p = entry.unwrap().path();
                if p.is_dir() {
                    dirs.push(p);
                } else {
                    found.push(p);
                }
            }
        }
        found
    };
    assert!(files(follower).is_empty(), "{:?}", files(follower));
    assert!(!files(leader).is_empty());
    let o = call("POST", "/v1/platform/images/big/upload:finish", None).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert_eq!(o.json()["status"]["download_bytes"], json!(disk.len()));
    three.shutdown().await;
}

/// Key text pasted by mistake into an argument, at every place where the parser takes it or the
/// command runs with it: no part of it is printed, by the parser or by any message after. Clear
/// key text (a block, a padded line) is refused as key text where a path goes, and nothing is made
/// from it; a bare line (or a hex or base64url value) may be a path: taken, and every message
/// names the option it was given to, never the path.
#[tokio::test(flavor = "multi_thread")]
async fn pasted_key_text_is_never_printed() {
    let e = Env::new().await;
    let (file, _) = torngat_pki::admin::new_admin_key("pasted").unwrap();
    let line = file
        .lines()
        .skip_while(|l| !l.contains("PRIVATE KEY"))
        .nth(1)
        .unwrap()
        .to_owned();
    let padded = format!(" {line} ");
    // Shapes of the last line of an RSA and of an OpenSSH key, a 64-hex value (a raw scalar) and
    // a base64url one (a JWK `d`); not real keys.
    let lines = [
        line.as_str(),
        "o8hBaJm3nWq7fXr2Kd9LpE5ZsYtU1vGcHx4iMbN6eQ==",
        "c2hBXWuHk9QzLm2vN4pR7tY1sF8gJ3dE6aZ0oKqIwAAAAEHJvb3QBAgMEBQ==",
        "9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
        "nO3fL9q-Xk2_Wb7mVd4ZtR8sYpQ1aE6hJcU0iGvKlMx",
    ];
    let ca = std::fs::read_to_string(e.dir.path().join("ca-fingerprint")).unwrap();
    // Where a path goes, by the option a message names it by: those that read first, those that
    // write last (a file named after a line is made there: the stated gap). `@` is the text; an
    // empty argument list stands for `node list` with the text in TORNGAT_KEY_FILE, and a first
    // element `TORNGAT_…=@` for the rest with the text in that variable.
    let reads: [(&[&str], &str); 9] = [
        (
            &[
                "custom-constraint",
                "update",
                "acme/x",
                "--expression-file=@",
            ],
            "--expression-file",
        ),
        (&["--key-file=@", "node", "list"], "--key-file"),
        (&[], "--key-file"),
        (&["admin-key", "fingerprint", "--key-file=@"], "--key-file"),
        (
            &["admin-key", "replace", "--name", "x", "--new-key-file=@"],
            "--new-key-file",
        ),
        (&["boot", "add-signer", "db", "--cert=@"], "--cert"),
        (
            &[
                "--project=o/p",
                "instance",
                "create",
                "v",
                "--vcpus",
                "1",
                "--memory-mib",
                "64",
                "--ssh-key-file=@",
            ],
            "--ssh-key-file",
        ),
        (&["api", "GET", "/v1/platform/nodes", "--data=@"], "--data"),
        (&["--ca-file=@", "node", "list"], "--ca-file"),
    ];
    let writes: [(&[&str], &str); 4] = [
        (&["backup", "save", "@"], "backup save"),
        (
            &["ca", "download", "--ca-fingerprint", &ca, "--out=@"],
            "--out",
        ),
        (&["node", "renewal-token", "n1", "--out=@"], "--out"),
        (&["admin-key", "new", "--key-file=@"], "--key-file"),
    ];
    // Elsewhere: refused, whatever the message (`--label` may take a bare line: it goes in the
    // certificate, never printed).
    let others: [&[&str]; 20] = [
        &["ca", "download", "--ca-fingerprint=@"],
        &["admin-key", "add", "x", "@"],
        &["admin-key", "remove", "x", "--fingerprint=@"],
        &["api", "@", "/v1/platform/nodes"],
        &["node", "set-roles", "n1", "@"],
        &["node", "set-roles", "n1", "compute", "--peer-address=@"],
        &["network", "create", "n", "--kind", "provider", "--cidr=@"],
        &["admin-key", "replace", "--name=@", "--new-key-file", "x"],
        &["admin-key", "new", "--label=@"],
        // A key in hex passes for a SHA-256: never repeated (a boot signer that is not accepted;
        // `add-signer`'s `--sha256`, an unknown argument since Q451 c; a CA fingerprint that the
        // API's chain does not have).
        &["boot", "remove-signer", "db", "--sha256=@"],
        &["boot", "add-signer", "db", "--sha256=@"],
        &["ca", "download", "--ca-fingerprint=sha256:@"],
        // The API's address and the project, as options and as their variables (#257).
        &["--api=@", "node", "list"],
        &["--api=https://@:8443", "api", "GET", "/v1/orgs/acme"],
        &["TORNGAT_API=@", "node", "list"],
        &["--project=@", "volume", "list"],
        &["TORNGAT_PROJECT=@", "volume", "list"],
        &["--platform-api=@", "node", "list"],
        &["--platform-api=https://@:8444", "node", "list"],
        &["TORNGAT_PLATFORM_API=@", "node", "list"],
    ];
    let run = async |pos: &[&str], text: &str| {
        if pos.is_empty() {
            return e.exec(&["node", "list"], text, &e.api).await;
        }
        if let Some((var, value)) = pos[0].split_once('=')
            && var.starts_with("TORNGAT_")
        {
            let args: Vec<String> = pos[1..].iter().map(|a| (*a).to_owned()).collect();
            let value = value.replace('@', text);
            return exec_with(&e, &e.api, &args, Some((var, &value)), b"").await;
        }
        let args: Vec<String> = pos.iter().map(|a| a.replace('@', text)).collect();
        let args: Vec<&str> = args.iter().map(String::as_str).collect();
        e.run(&args).await
    };
    // In any case: a message may change the case of what it repeats.
    let never_printed = |o: &Out, pos: &[&str], text: &str| {
        let (stdout, stderr) = (o.stdout.to_lowercase(), o.stderr.to_lowercase());
        let parts = text
            .lines()
            .map(str::trim)
            .filter(|l| l.len() >= 8)
            .chain(["BEGIN", "PRIVATE"])
            .map(str::to_lowercase);
        for part in parts {
            assert!(
                !stderr.contains(&part) && !stdout.contains(&part),
                "{pos:?} printed {part:?}: {}{}",
                o.stdout,
                o.stderr
            );
        }
    };
    let listing = || {
        let mut names: Vec<_> = std::fs::read_dir(e.dir.path())
            .unwrap()
            .map(|d| d.unwrap().file_name())
            .collect();
        names.sort();
        names
    };
    let before = listing();
    for text in [file.as_str(), padded.as_str()] {
        for (pos, _) in reads.iter().chain(&writes) {
            let o = run(pos, text).await;
            assert_ne!(o.code, 0, "{pos:?}: refused");
            assert!(o.stderr.contains("key text"), "{pos:?}: {}", o.stderr);
            never_printed(&o, pos, text);
        }
        for pos in others {
            let o = run(pos, text).await;
            assert_ne!(o.code, 0, "{pos:?}: refused");
            never_printed(&o, pos, text);
        }
    }
    assert_eq!(listing(), before, "nothing made from clear key text");
    for text in lines {
        for (pos, option) in reads.iter().chain(&writes) {
            let o = run(pos, text).await;
            if !writes.iter().any(|(w, _)| w == pos) {
                assert_ne!(o.code, 0, "{pos:?}: {}", o.stderr);
            }
            let said = format!("{}{}", o.stdout, o.stderr);
            assert!(
                said.contains(&format!("the file given to {option}")),
                "{pos:?}: {said}"
            );
            never_printed(&o, pos, text);
        }
        for pos in others {
            let o = run(pos, text).await;
            if pos != others[8] {
                assert_ne!(o.code, 0, "{pos:?}: refused");
            }
            never_printed(&o, pos, text);
        }
    }
    // A key in hex that the boot setting holds (put there through the API: `add-signer` takes
    // none since Q451 c): `add-signer --sha256` with it (an unknown argument), `remove-signer` of
    // a certificate not accepted and `remove-signer --sha256` of it do not repeat it (#257).
    let hex = lines[3];
    e.ok(&["boot", "set-required", "false"]).await;
    let mut setting = e.ok(&["boot", "show"]).await.json();
    setting["db"] = json!([hex]);
    let body = e.dir.path().join("boot.json");
    std::fs::write(&body, setting.to_string()).unwrap();
    e.ok(&[
        "api",
        "PUT",
        "/v1/platform/settings/boot",
        "--data",
        body.to_str().unwrap(),
    ])
    .await;
    let pos = ["boot", "add-signer", "db", "--sha256=@"];
    let o = run(&pos, hex).await;
    assert_eq!(o.code, 2, "{}{}", o.stdout, o.stderr);
    never_printed(&o, &pos, hex);
    let signer = e.dir.path().join("signer.pem");
    std::fs::write(&signer, KNOWN_SIGNER).unwrap();
    let pos = ["boot", "remove-signer", "db", "--cert=@"];
    let o = run(&pos, signer.to_str().unwrap()).await;
    assert_ne!(o.code, 0, "{}", o.stdout);
    assert!(o.stderr.contains("is not accepted"), "{}", o.stderr);
    never_printed(&o, &pos, hex);
    let o = e.ok(&["boot", "show"]).await;
    assert_eq!(o.json()["db"], json!([hex]), "nothing changed");
    let pos = ["boot", "remove-signer", "db", "--sha256=@"];
    let o = run(&pos, hex).await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    never_printed(&o, &pos, hex);
    let o = e.ok(&["boot", "show"]).await;
    assert_eq!(o.json()["db"], json!([]), "removed");
    e.store.shutdown().await.unwrap();
}

/// #257: a whole key file, its armour lines included, given to any free-text input of the CLI (an
/// option or argument the parser takes as it is, or a `TORNGAT_*` variable) is refused before
/// parsing, with a fixed message (exit 2): none of it is printed, and nothing is sent.
#[tokio::test(flavor = "multi_thread")]
async fn key_armour_is_refused_in_every_free_text_input() {
    let e = Env::new().await;
    let (file, _) = torngat_pki::admin::new_admin_key("pasted").unwrap();
    let got = counter();
    let api = counting(e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes(), got.clone()).await;
    let hex = "ab".repeat(32);
    let image = |rest: &'static [&'static str]| {
        let mut v = vec![
            "image",
            "import",
            "debian",
            "--type",
            "fast",
            "--url",
            "https://cloud.example/d.qcow2",
        ];
        v.extend_from_slice(rest);
        v
    };
    // `@` is the key file.
    let positions: Vec<Vec<&str>> = vec![
        vec!["--api=@", "node", "list"],
        vec!["--platform-api=@", "node", "list"],
        vec!["--project=@", "volume", "list"],
        vec!["ca", "download", "--ca-fingerprint=@"],
        vec!["org", "create", "acme", "--display-name=@"],
        vec!["org", "create", "acme", "--request-id=@"],
        vec!["project", "update", "acme/web", "--description=@"],
        vec!["project", "delete", "acme/web", "--uid=@"],
        vec!["org", "suspend", "acme", "--reason=@"],
        vec![
            "project", "suspend", "acme/web", "--reason", "x", "--note=@",
        ],
        vec![
            "suspension",
            "change",
            "acme",
            "--deletes",
            "allowed",
            "--reason=@",
        ],
        vec!["suspension", "resume", "acme", "--reason=@"],
        vec!["provider", "get", "--platform=@"],
        vec!["provider", "update", "acme/corp", "--client-id=@"],
        vec!["provider", "update", "acme/corp", "--groups-claim=@"],
        vec!["provider", "update", "acme/corp", "--provider-ca=@"],
        vec!["provider", "update", "acme/corp", "--scope=@"],
        vec![
            "provider",
            "create",
            "acme/corp",
            "--client-id=t",
            "--issuer=@",
        ],
        vec!["access", "list", "--org=@"],
        vec!["access", "list", "--folder=@"],
        vec!["access", "grant", "@", "user:corp/ann", "--org=acme"],
        vec!["access", "grant", "viewer", "@", "--org=acme"],
        vec!["access", "revoke", "@", "--org=acme"],
        vec!["access", "grant", "x", "user:corp/a", "--role-owner=@"],
        vec!["role", "show", "@"],
        vec!["role", "create", "acme/x", "--permission=@"],
        vec!["role", "create", "acme/x", "--permission=a.b", "--title=@"],
        vec![
            "role",
            "create",
            "acme/x",
            "--permission=a.b",
            "--description=@",
        ],
        vec!["role", "update", "acme/x", "--add=@"],
        vec!["role", "update", "acme/x", "--remove=@"],
        vec!["role", "delete", "@"],
        vec!["role", "list", "--org=acme", "--permission=@"],
        vec!["access", "list", "--org=acme", "--role=@"],
        vec!["external-org", "list", "--org=@"],
        vec!["external-org", "get", "@"],
        vec!["external-org", "set", "@", "--inbound"],
        vec!["deny-rule", "delete", "@"],
        vec!["deny-rule", "create", "acme/x", "--for=@", "--changes"],
        vec![
            "deny-rule",
            "create",
            "acme/x",
            "--for=all",
            "--permission=@",
        ],
        vec!["custom-constraint", "update", "acme/x", "--expression=@"],
        vec!["custom-constraint", "update", "acme/x", "--message=@"],
        vec![
            "custom-constraint",
            "update",
            "acme/x",
            "--expression-file=@",
        ],
        vec!["custom-constraint", "delete", "@"],
        vec!["tag", "key", "create", "acme/env", "--description=@"],
        vec!["tag", "value", "create", "acme/env", "@"],
        vec!["tag", "attach", "@", "--org=acme"],
        vec!["tag", "detach", "--key-uid=@", "--org=acme"],
        vec!["admin-key", "add", "x", "@"],
        vec!["admin-key", "remove", "x", "--fingerprint=@"],
        vec!["admin-key", "new", "--label=@"],
        vec![
            "service-account",
            "key",
            "create",
            "acme/app",
            "ci",
            "--fingerprint=@",
        ],
        vec!["service-account", "external-org", "list", "@"],
        vec!["service-account", "external-org", "allow", "acme/app", "@"],
        vec!["service-account", "external-org", "delete", "@", "partner"],
        vec![
            "service-account",
            "trust",
            "add",
            "acme/app",
            "@",
            "--external-id=00",
        ],
        vec![
            "service-account",
            "trust",
            "add",
            "acme/app",
            "partner/prog",
            "--external-id=@",
        ],
        vec!["service-account", "trust", "delete", "acme/app", "@"],
        vec!["boot", "remove-signer", "db", "--sha256=@"],
        image(&["--description=@", "--sha256", "ab"]),
        image(&["--sha256=@"]),
        image(&["--sha512=@"]),
        vec![
            "image", "import", "debian", "--type", "fast", "--sha256", &hex, "--url=@",
        ],
        vec![
            "pool",
            "create",
            "p",
            "--node",
            "n1",
            "--driver",
            "zfs",
            "--source=@",
        ],
        vec![
            "volume-type",
            "create",
            "t",
            "--pool",
            "p",
            "--description=@",
        ],
        vec![
            "network",
            "create",
            "h",
            "--kind",
            "host",
            "--node",
            "n1",
            "--role",
            "platform",
            "--uplink=@",
        ],
        vec!["api", "GET", "@"],
        vec!["api", "GET", "/v1/platform/nodes?x=@"],
        vec!["api", "@", "/v1/platform/nodes"],
        vec!["node", "set-labels", "n1", "@"],
        vec!["node", "set-host-version", "n1", "@"],
        vec!["node", "register", "n2", "--label=a=@"],
        vec!["backup", "save", "@"],
    ];
    let run = async |args: &[String], var: Option<(&str, &str)>| {
        exec_with(&e, &api, args, var, b"").await
    };
    let refused = |o: &Out, at: &str| {
        assert_eq!(o.code, 2, "{at}: {}", o.stderr);
        assert!(o.stdout.is_empty(), "{at}: {}", o.stdout);
        assert!(o.stderr.contains("PEM armour"), "{at}: {}", o.stderr);
        let parts = file.lines().map(str::trim).filter(|l| l.len() >= 8).chain([
            "BEGIN",
            "PRIVATE",
            "CERTIFICATE",
            "-----",
        ]);
        for part in parts {
            assert!(
                !o.stderr.contains(part),
                "{at} printed {part:?}: {}",
                o.stderr
            );
        }
    };
    for pos in &positions {
        let args: Vec<String> = pos.iter().map(|a| a.replace('@', &file)).collect();
        let o = run(&args, None).await;
        refused(&o, &format!("{pos:?}"));
    }
    for name in [
        "TORNGAT_API",
        "TORNGAT_PLATFORM_API",
        "TORNGAT_PROJECT",
        "TORNGAT_KEY_FILE",
        "TORNGAT_CA_FILE",
    ] {
        let o = run(&["volume".into(), "list".into()], Some((name, &file))).await;
        refused(&o, name);
    }
    assert_eq!(count(&got), 0, "sent to the API");
    e.store.shutdown().await.unwrap();
}

/// With the project of the variable alone, a delete says the whole of what it deletes, and one that
/// loses data (a volume, an instance, a project's image) is refused unsent. A script that types the project sees nothing new.
#[tokio::test(flavor = "multi_thread")]
async fn a_delete_in_the_project_of_the_variable_is_careful() {
    let e = Env::new().await;
    e.ok(&["org", "create", "acme"]).await;
    e.ok(&["project", "create", "acme/web"]).await;
    let of_variable = async |args: &str| {
        let args: Vec<_> = args.split(' ').collect();
        let ca = e.dir.path().join(CA);
        let mut cmd = command(e.dir.path(), &args, "key", [&e.api, &e.api], Some(&ca));
        cmd.env("TORNGAT_PROJECT", "acme/web");
        output(cmd).await
    };
    let uid = "00000000-0000-0000-0000-000000000009";
    for (delete, what) in [
        ("network delete lan", "networks/lan".to_owned()),
        (
            &format!("access revoke {uid}"),
            format!("roleBindings/{uid}"),
        ),
        ("tag detach env", "tagBindings/env".into()),
        (
            &format!("tag detach --key-uid {uid}"),
            format!("tagBindings?key_uid={uid}"),
        ),
    ] {
        // None is there: what would go is said all the same, before the request.
        let o = of_variable(delete).await;
        let said = format!("deleting orgs/acme/projects/web/{what} (project of TORNGAT_PROJECT)\n");
        assert!(o.stderr.starts_with(&said), "{delete}: {}", o.stderr);
        assert!(o.stderr.contains("NOT_FOUND"), "{delete}: {}", o.stderr);
        let o = of_variable(&format!("{delete} --project acme/web")).await;
        assert!(!o.stderr.contains("deleting"), "{delete}: {}", o.stderr);
    }
    // Not in the project of the variable. An organization can be called `projects`.
    for delete in [
        "image --platform delete mine",
        "image delete mine --platform",
        "node delete n9",
        "tag detach env --org acme",
        "tag detach env --org projects",
        &format!("access revoke {uid} --org acme"),
        &format!("access revoke {uid} --org projects"),
    ] {
        let o = of_variable(delete).await;
        // Sent, and answered that there is none.
        assert_eq!(o.code, 1, "{delete}: {}", o.stdout);
        assert!(o.stderr.contains("NOT_FOUND"), "{delete}: {}", o.stderr);
        assert!(!o.stderr.contains("deleting"), "{delete}: {}", o.stderr);
    }

    let project = "--project=acme/web";
    let volume = ["volume", "create", "data", "--type=fast", "--size-gib=1"];
    let pool = [
        "pool",
        "create",
        "p",
        "--node=n1",
        "--driver=lvm",
        "--source=vg",
    ];
    e.ok(&pool).await;
    e.ok(&["volume-type", "create", "fast", "--pool=p"]).await;
    e.ok(&[&volume[..], &[project]].concat()).await;
    let instance = ["instance", "create", "vm", "--vcpus=1", "--memory-mib=512"];
    e.ok(&[&instance[..], &[project]].concat()).await;
    let sha256 = format!("--sha256={}", "0".repeat(64));
    let url = "--url=https://cloud.example/mine.raw";
    let image = ["image", "import", "mine", url, &sha256, "--type=fast"];
    e.ok(&[&image[..], &[project]].concat()).await;
    for (kind, name) in [("volume", "data"), ("instance", "vm"), ("image", "mine")] {
        let before = e.ok(&[kind, "get", name, project]).await.stdout;
        let untyped = [kind, "delete", name];
        for o in [of_variable(&untyped.join(" ")).await, e.run(&untyped).await] {
            assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{}", o.stderr);
            for part in [
                kind,
                "--project ORG/PROJECT",
                "TORNGAT_PROJECT",
                "Nothing was sent",
            ] {
                assert!(o.stderr.contains(part), "{part}: {}", o.stderr);
            }
        }
        let after = e.ok(&[kind, "get", name, project]).await.stdout;
        assert_eq!(after, before);
        let o = e.ok(&[&untyped[..], &[project]].concat()).await;
        assert_eq!(o.stderr, IN_ACME);
    }
    e.store.shutdown().await.unwrap();
}

/// Runs the binary in `e`'s directory against `api`, with every `TORNGAT_*` variable set (`var`
/// replacing one) and `stdin` on its standard input.
async fn exec_with(
    e: &Env,
    api: &str,
    args: &[String],
    var: Option<(&str, &str)>,
    stdin: &[u8],
) -> Out {
    use std::io::Write;
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_torngat"));
    cmd.args(args)
        .current_dir(e.dir.path())
        .env("TORNGAT_API", api)
        .env("TORNGAT_PLATFORM_API", api)
        .env("TORNGAT_KEY_FILE", "key")
        .env("TORNGAT_CA_FILE", e.dir.path().join(CA))
        .env("TORNGAT_PROJECT", "o/p")
        .env("HOME", e.dir.path().join("home"))
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    if let Some((name, value)) = var {
        cmd.env(name, value);
    }
    let stdin = stdin.to_vec();
    let o = tokio::task::spawn_blocking(move || {
        let mut child = cmd.spawn().unwrap();
        // The CLI may exit before it reads its input: a closed pipe is not a failure here.
        let _ = child.stdin.take().unwrap().write_all(&stdin);
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
        stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
    }
}

/// Q386 a (#257): `torngat api --data` refuses a body, from a file or from standard input, that
/// holds a private key's PEM armour (PKCS#8, RSA, EC, OpenSSH, encrypted), raw or inside JSON:
/// exit 2, a fixed message that shows none of it, nothing sent. A certificate still goes.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_with_a_private_key_is_never_sent() {
    let e = Env::new().await;
    let got = counter();
    let api = counting(e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes(), got.clone()).await;
    let (file, _) = torngat_pki::admin::new_admin_key("pasted").unwrap();
    let block = |label: &str| {
        format!(
            "-----BEGIN {label}-----\nMIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8wggE7\n-----END {label}-----\n"
        )
    };
    let labels = [
        "PRIVATE KEY",
        "RSA PRIVATE KEY",
        "EC PRIVATE KEY",
        "OPENSSH PRIVATE KEY",
        "ENCRYPTED PRIVATE KEY",
    ];
    let bodies: Vec<String> = [file.to_string()]
        .into_iter()
        .chain(labels.iter().map(|l| block(l)))
        .flat_map(|raw| {
            let in_json = json!({"spec": {"user_data": raw}}).to_string();
            [raw, in_json]
        })
        .collect();
    let path = e.dir.path().join("body");
    let data = |from: &str| -> Vec<String> {
        ["api", "POST", "/v1/platform/joinTokens", "--data", from]
            .map(str::to_owned)
            .to_vec()
    };
    for body in &bodies {
        std::fs::write(&path, body).unwrap();
        for (args, stdin) in [
            (data(path.to_str().unwrap()), &b""[..]),
            (data("-"), body.as_bytes()),
        ] {
            let o = exec_with(&e, &api, &args, None, stdin).await;
            let at = format!("--data {}, body {}", args[4], &body[..20]);
            assert_eq!(o.code, 2, "{at}: {}", o.stderr);
            assert!(o.stdout.is_empty(), "{at}: {}", o.stdout);
            assert!(
                o.stderr.contains("holds a private key"),
                "{at}: {}",
                o.stderr
            );
            let parts = body
                .split(['\n', '"'])
                .flat_map(|l| l.split("\\n"))
                .map(str::trim)
                .filter(|l| l.len() >= 8)
                .chain(["BEGIN", "-----", "MIIB"]);
            for part in parts {
                assert!(
                    !o.stderr.contains(part),
                    "{at} printed {part:?}: {}",
                    o.stderr
                );
            }
        }
    }
    assert_eq!(count(&got), 0, "sent to the API");
    // A certificate is no private key: sent, from a file and from standard input.
    let cert = json!({"cert": e.ca.cert_pem()}).to_string();
    std::fs::write(&path, &cert).unwrap();
    for (args, stdin) in [
        (data(path.to_str().unwrap()), &b""[..]),
        (data("-"), cert.as_bytes()),
    ] {
        let o = exec_with(&e, &api, &args, None, stdin).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
    }
    assert_eq!(count(&got), 2);
    e.store.shutdown().await.unwrap();
}

/// #257: `torngat api` sends only GET, HEAD, POST, PATCH, PUT or DELETE (in any case). Any other
/// token is refused before anything is sent, and is not repeated: it could be key text pasted by
/// mistake.
#[tokio::test(flavor = "multi_thread")]
async fn torngat_api_sends_only_the_methods_of_the_api() {
    let e = Env::new().await;
    let got = counter();
    let api = counting(e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes(), got.clone()).await;
    let call = async |method: &str| {
        let args = ["api", method, "/v1/version"].map(str::to_owned);
        exec_with(&e, &api, &args, None, b"").await
    };
    let hex = "9f86d081884c7d659a2feaa0c55ad015";
    for method in ["OPTIONS", "TRACE", "CONNECT", "PROPFIND", "FOO", hex] {
        let o = call(method).await;
        assert_ne!(o.code, 0, "{method}: {}", o.stdout);
        assert!(
            o.stderr.contains("not an HTTP method"),
            "{method}: {}",
            o.stderr
        );
        assert!(
            !o.stderr.to_lowercase().contains(&method.to_lowercase()),
            "{method} repeated: {}",
            o.stderr
        );
    }
    assert_eq!(count(&got), 0, "sent to the API");
    for (n, method) in ["get", "HEAD", "Post", "PATCH", "PUT", "delete"]
        .into_iter()
        .enumerate()
    {
        let o = call(method).await;
        assert_eq!(o.code, 0, "{method}: {}", o.stderr);
        assert_eq!(count(&got), n + 1, "{method} not sent");
    }
    e.store.shutdown().await.unwrap();
}

/// PR 8b, case 25: `torngat instance console`, given only a controller that does not lead, follows
/// the `307` to the leader and prints the console output the leader reads from the node.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_cli_reads_console_output_through_a_follower() {
    use torngat_apiserver::{ConsoleError, Consoles};
    let dir = tempfile::TempDir::new().unwrap();
    // Each controller says who read the output; only the leader is asked.
    let consoles = |id: u64| {
        Consoles::new(
            move |_, _, _| async move { Ok(format!("console of vm-1, read by m{id}").into_bytes()) },
            |_, _, _| async { Err(ConsoleError::Unreachable) },
        )
    };
    let bounds = (
        std::time::Duration::from_secs(3),
        std::time::Duration::from_secs(10),
    );
    let three = testing::Three::form_with(dir.path(), Listener::Network, consoles, bounds).await;
    let ca = dir.path().join(CA);
    std::fs::write(&ca, three.ca.cert_pem()).unwrap();
    write_private(&dir.path().join("key"), testing::admin_key().0.as_bytes());
    let leader = three.leader_id().await;
    let follower = three.others(leader)[0];
    let vm = json!({
        "metadata": {"name": "vm-1",
            "scope": {"kind": "project", "org": "acme", "project": "web"},
            "uid": "01938f6e-0000-7000-8000-000000000001", "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64},
        "status": {"node": "n1", "node_uid": N1_UID, "phase": "running"},
    });
    // Its node's record (#181: the console goes to the node of that id).
    let n1 = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}, "uid": N1_UID},
        "spec": {"roles": ["compute"]}, "status": {"phase": "active"}});
    three
        .store(leader)
        .put(
            Key::new("platform", ["nodes", "n1"]).unwrap(),
            serde_json::to_vec(&n1).unwrap(),
            Precondition::None,
        )
        .await
        .unwrap();
    three
        .store(leader)
        .put(
            Key::new(
                "compute",
                ["orgs", "acme", "projects", "web", "instances", "vm-1"],
            )
            .unwrap(),
            serde_json::to_vec(&vm).unwrap(),
            Precondition::Absent,
        )
        .await
        .unwrap();
    let [api, platform_api] =
        [three.api(follower), three.platform(follower)].map(|a| format!("https://{a}"));
    let o = exec_in(
        dir.path(),
        &["--project", "acme/web", "instance", "console", "vm-1"],
        "key",
        [&api, &platform_api],
        Some(&ca),
    )
    .await;
    assert_eq!(o.code, 0, "{}", o.stderr);
    assert!(
        o.stdout
            .contains(&format!("console of vm-1, read by m{leader}")),
        "{}",
        o.stdout
    );
    three.shutdown().await;
}

/// A member record of node `node` of `kind`, removed (its role taken away, out of Raft), without
/// a cleared mark; the store's first member is written first if it has none.
async fn removed_member(e: &Env, node: &str, kind: torngat_api::node::MemberKind) -> u64 {
    use torngat_api::node::MemberState;
    let now = time::OffsetDateTime::now_utc();
    let new = |n: &str, kind| torngat_members::NewMember {
        node: torngat_api::Name::new(n).unwrap(),
        kind,
        address: Some("10.0.0.2:7445".parse().unwrap()),
        spki_sha256: "ab".repeat(32),
    };
    if torngat_members::read(&e.store)
        .await
        .unwrap()
        .counter()
        .is_err()
    {
        let first = new("c0", torngat_api::node::MemberKind::Controller);
        torngat_members::init_first(&e.store, first, now)
            .await
            .unwrap();
    }
    let id = torngat_members::create(&e.store, &new(node, kind), now)
        .await
        .unwrap();
    for (from, to) in [
        (MemberState::Adding, MemberState::Removing),
        (MemberState::Removing, MemberState::Removed),
    ] {
        torngat_members::set_state(&e.store, id, &[from], to, now)
            .await
            .unwrap();
    }
    id
}

/// `--drop-report-time` (#240, owner's decision Q140 c): while the node's last report is stamped
/// far ahead of the controller's clock, `torngat member remove` and `torngat node force-remove` are
/// refused, naming the flag, and nothing is written; with the flag each ends the wait and the
/// node's report time is gone.
#[tokio::test(flavor = "multi_thread")]
async fn drop_report_time_ends_a_wait_refused_for_a_report_stamped_ahead() {
    use torngat_api::node::MemberKind;
    for (command, how) in [
        (
            &["member", "remove", "n1", "--confirm", "n1"][..],
            "forgotten",
        ),
        (
            &[
                "node",
                "force-remove",
                "n1",
                "standby-controller",
                "--confirm",
                "n1",
            ][..],
            "forced",
        ),
    ] {
        let e = Env::new().await;
        let id = removed_member(&e, "n1", MemberKind::NonVoting).await;
        let key = Key::new("platform", ["nodes", "n1"]).unwrap();
        let cur = e.store.get(&key).await.unwrap().unwrap();
        let mut node: Value = serde_json::from_slice(&cur.value).unwrap();
        let ahead = (time::OffsetDateTime::now_utc() + time::Duration::days(365))
            .format(&time::format_description::well_known::Rfc3339)
            .unwrap();
        node["status"] = json!({"membership": {}, "membership_time": ahead});
        e.store
            .put(
                key.clone(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::Revision(cur.revision),
            )
            .await
            .unwrap();
        let marked = async || {
            torngat_members::read(&e.store)
                .await
                .unwrap()
                .cleared(id)
                .unwrap()
                .cloned()
        };
        let o = e.run(command).await;
        assert_eq!(o.code, 1, "{command:?}: {}", o.stdout);
        assert!(
            o.stderr.contains("ahead of this controller's clock")
                && o.stderr.contains("--drop-report-time"),
            "{command:?}: {}",
            o.stderr
        );
        assert_eq!(marked().await, None, "{command:?}: nothing written");
        let with_flag = [command, &["--drop-report-time"]].concat();
        let o = e.ok(&with_flag).await;
        assert!(
            o.stdout.contains(&format!("the wait ended ({how})")),
            "{command:?}: {}",
            o.stdout
        );
        assert!(marked().await.is_some(), "{command:?}");
        let v = e.store.get(&key).await.unwrap().unwrap();
        let node: Value = serde_json::from_slice(&v.value).unwrap();
        assert!(
            node["status"].get("membership_time").is_none(),
            "{command:?}: {node}"
        );
    }
}

/// `torngat member remove` and `torngat node force-remove` (spec row 6, owner's decisions Q81 a,
/// Q85 a): before anything is sent they show the removal, what its node reports and what ending
/// its wait leaves (fixed texts: a standby's, a controller's keys not revoked); without a terminal
/// they refuse unless `--confirm` names the node, and nothing is written; confirmed, the wait ends
/// with the administrator's key and the answer says again what may remain. `torngat node removals`
/// and `torngat member list --removed` then show it; nothing waits any more. Compute has no removal
/// to force in this release.
#[tokio::test(flavor = "multi_thread")]
async fn the_confirmation_names_what_may_remain() {
    use torngat_api::node::{MemberKind, MemberState};
    use torngat_members::cleared::How;
    let e = Env::new().await;
    let standby = removed_member(&e, "n1", MemberKind::NonVoting).await;
    let mark = |id| {
        let store = e.store.clone();
        async move {
            torngat_members::read(&store)
                .await
                .unwrap()
                .cleared(id)
                .unwrap()
                .cloned()
        }
    };
    let standby_text = format!(
        "The cluster stops waiting for n1 (member {standby}). Nothing is erased on it. It may \
         still hold a copy of the store and its member keys. Run `torngatd member reset` on that \
         machine, or wipe it."
    );
    // Not confirmed (no terminal), or confirmed with another name: shown, refused, nothing written.
    for args in [
        &["member", "remove", "n1"][..],
        &["member", "remove", "n1", "--confirm", "n2"][..],
    ] {
        let o = e.run(args).await;
        assert_eq!(o.code, 1, "{args:?}: {}", o.stdout);
        assert!(o.stderr.contains(&standby_text), "{}", o.stderr);
        assert!(
            o.stderr
                .contains(&format!("member {standby} (n1): its node")),
            "{}",
            o.stderr
        );
        assert!(o.stderr.contains("not confirmed"), "{}", o.stderr);
        assert_eq!(mark(standby).await, None, "{args:?}: nothing written");
    }
    // The running list shows it.
    let o = e.ok(&["node", "removals", "n1"]).await;
    assert!(
        o.stdout.contains("n1    standby-controller") && o.stdout.contains("in progress"),
        "{}",
        o.stdout
    );
    // Confirmed: ended with this administrator's key; the answer says what may remain.
    let o = e.ok(&["member", "remove", "n1", "--confirm", "n1"]).await;
    assert!(
        o.stdout.contains(&format!(
            "member {standby} (n1): the wait ended (forgotten). {standby_text}"
        )),
        "{}",
        o.stdout
    );
    let m = mark(standby).await.unwrap();
    assert_eq!(
        (m.how, m.by.map(|b| b.to_string())),
        (
            How::Forgotten,
            Some(testing::admin().0.unwrap().to_string())
        )
    );
    // Shown as ended, with what may remain; nothing waits any more.
    for args in [
        &["node", "removals", "--ended"][..],
        &["member", "list", "--removed"][..],
    ] {
        let o = e.ok(args).await;
        assert!(o.stdout.contains("forgotten"), "{args:?}: {}", o.stdout);
        assert!(
            o.stderr.contains(&format!(
                "member {standby} (n1), forgotten: its machine may still hold a copy of the store \
                 and its member keys"
            )),
            "{args:?}: {}",
            o.stderr
        );
    }
    let o = e.ok(&["node", "removals", "-o", "json"]).await;
    assert_eq!(o.json()["removals"], json!([]));
    let o = e.run(&["member", "remove", "n1", "--confirm", "n1"]).await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr
            .contains("no removal of a member role waits on node n1"),
        "{}",
        o.stderr
    );
    // A controller's: its keys named, not revoked; forced by its role.
    let controller = removed_member(&e, "n1", MemberKind::Controller).await;
    let o = e
        .run(&[
            "node",
            "force-remove",
            "n1",
            "standby-controller",
            "--confirm",
            "n1",
        ])
        .await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr
            .contains("no removal of standby-controller waits on node n1"),
        "{}",
        o.stderr
    );
    let o = e
        .ok(&[
            "node",
            "force-remove",
            "n1",
            "controller",
            "--confirm",
            "n1",
        ])
        .await;
    assert!(
        o.stdout.contains(&format!(
            "member {controller} (n1): the wait ended (forced). The cluster stops waiting for n1 \
             (member {controller}). Nothing is erased on it. It may still hold a copy of the \
             store, its member keys, the cluster CA's key and the platform key. They are not \
             revoked. Run `torngatd member reset` on that machine, or wipe it."
        )),
        "{}",
        o.stdout
    );
    assert_eq!(mark(controller).await.unwrap().how, How::Forced);
    let o = e
        .run(&["node", "force-remove", "n1", "compute", "--confirm", "n1"])
        .await;
    assert_eq!(o.code, 1);
    assert!(
        o.stderr.contains("no removal of compute waits on node n1"),
        "{}",
        o.stderr
    );
    // A node that holds a current membership beside a removed one (a renewal before the member
    // gate left such a pair; written as it was): refused before anything is shown or asked.
    let old = removed_member(&e, "n2", MemberKind::NonVoting).await;
    let next = raw_record(&e, "n2", MemberState::Ready).await;
    let o = e.run(&["member", "remove", "n2", "--confirm", "n2"]).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(
        o.stderr
            .contains(&format!("node n2 is member {next} of the store now")),
        "{}",
        o.stderr
    );
    assert!(
        !o.stderr.contains("The cluster stops waiting") && !o.stderr.contains("Type the node"),
        "{}",
        o.stderr
    );
    assert_eq!(mark(old).await, None);
    // A force needs the node: said before anything is shown or asked (n2 has no node record).
    let o = e
        .run(&[
            "node",
            "force-remove",
            "n2",
            "standby-controller",
            "--confirm",
            "n2",
        ])
        .await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(
        o.stderr
            .contains("node n2 does not exist: a force needs it")
            && !o.stderr.contains("The cluster stops waiting"),
        "{}",
        o.stderr
    );
    // A mark that cannot be read: named with why, never asked for, nothing written.
    let odd = removed_member(&e, "n3", MemberKind::NonVoting).await;
    e.store
        .put(
            torngat_members::cleared::mark_key(odd).unwrap(),
            b"{}".to_vec(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    let o = e.run(&["member", "remove", "n3", "--confirm", "n3"]).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(
        o.stderr
            .contains(&format!("member {odd} (n3): its mark cannot be read: "))
            && o.stderr.contains(&format!(
                "the mark of member {odd} of node n3 cannot be read: nothing is ended from it"
            ))
            && !o.stderr.contains("The cluster stops waiting"),
        "{}",
        o.stderr
    );
    let o = e.ok(&["node", "removals", "--ended"]).await;
    assert!(
        o.stderr
            .contains(&format!("member {odd} (n3): its mark cannot be read")),
        "{}",
        o.stderr
    );
    // A removal still `requested` beside one that waits: named, left as it is (and a `removing`
    // record is current, so the call is refused before anything is asked).
    let waits = removed_member(&e, "n5", MemberKind::NonVoting).await;
    let requested = raw_record(&e, "n5", MemberState::Removing).await;
    let o = e.run(&["member", "remove", "n5", "--confirm", "n5"]).await;
    assert_eq!(o.code, 1, "{}", o.stdout);
    assert!(
        o.stderr.contains(&format!(
            "member {requested} of node n5 is still being removed by the controller (requested)"
        )) && o.stderr.contains("(left as it is)")
            && o.stderr
                .contains(&format!("node n5 is member {requested} of the store now")),
        "{}",
        o.stderr
    );
    assert_eq!(mark(waits).await, None);
}

/// Writes a member record of node `node` of `state` as it is (as a release before the member gate
/// could leave one beside a removed record of the same node), at the next id, the counter raised.
async fn raw_record(e: &Env, node: &str, state: torngat_api::node::MemberState) -> u64 {
    let (next, rev) = torngat_members::read(&e.store)
        .await
        .unwrap()
        .counter()
        .unwrap();
    let r = torngat_members::Record {
        node: torngat_api::Name::new(node).unwrap(),
        kind: torngat_api::node::MemberKind::NonVoting,
        state,
        address: Some("10.0.0.2:7445".parse().unwrap()),
        spki_sha256: "cd".repeat(32),
        since: time::OffsetDateTime::now_utc(),
        keys_sent: None,
    };
    e.store
        .put(
            torngat_members::record_key(next).unwrap(),
            torngat_members::encode(&r).unwrap(),
            torngat_store::Precondition::Absent,
        )
        .await
        .unwrap();
    e.store
        .put(
            torngat_members::next_id_key().unwrap(),
            torngat_members::encode_next_id(next + 1).unwrap(),
            torngat_store::Precondition::Revision(rev),
        )
        .await
        .unwrap();
    next
}

/// `--confirm` takes only a node's name: a key's fingerprint or key text given there by mistake is
/// refused by the parser (exit 2), nothing is sent, and none of it is printed.
#[tokio::test(flavor = "multi_thread")]
async fn key_text_is_never_a_confirmation() {
    let e = Env::new().await;
    let (file, _) = torngat_pki::admin::new_admin_key("pasted").unwrap();
    let line = file
        .lines()
        .skip_while(|l| !l.contains("PRIVATE KEY"))
        .nth(1)
        .unwrap()
        .to_owned();
    let fingerprint = format!("torngatk1-sha256:{}", "ab".repeat(32));
    let padded = format!(" {line} ");
    for text in [
        fingerprint.as_str(),
        file.as_str(),
        padded.as_str(),
        line.as_str(),
    ] {
        for args in [
            &["member", "remove", "n1", "--confirm", text][..],
            &[
                "node",
                "force-remove",
                "n1",
                "controller",
                "--confirm",
                text,
            ][..],
        ] {
            let o = e.run(args).await;
            assert_eq!(o.code, 2, "{args:?}: {}", o.stderr);
            for out in [&o.stdout, &o.stderr] {
                for part in [text.trim(), "PRIVATE", "BEGIN", "abababab"] {
                    assert!(!out.contains(part), "{args:?} printed {part}: {out}");
                }
            }
        }
    }
}

/// The unique id of test node `n1`: its record holds it, and what is placed on it copies it
/// (#181).
const N1_UID: &str = "0193a5b0-7e00-7000-8000-0000000000a1";

/// A server of the API's certificate that answers every request with what `make` returns. Its URL.
async fn answering(
    e: &Env,
    make: impl Fn() -> axum::response::Response + Clone + Send + Sync + 'static,
) -> String {
    let app = axum::Router::new().fallback(move || {
        let make = make.clone();
        async move { make() }
    });
    serve_app(
        app,
        Listener::Loopback,
        e.api_tls.0.as_bytes(),
        e.api_tls.1.as_bytes(),
    )
    .await
}

/// #619: `torngat api` refuses an answer that is not text, by its content type and by its bytes:
/// nothing on standard output, a non-zero exit, and the command for a backup named. Shown as text
/// it would be damaged without a word. Text is still shown, made safe for a terminal.
#[tokio::test(flavor = "multi_thread")]
async fn torngat_api_refuses_an_answer_that_is_not_text() {
    use axum::http::header::CONTENT_TYPE;
    use axum::response::IntoResponse;
    let e = Env::new().await;
    let call = async |kind: Option<&'static str>, body: &'static [u8]| {
        let api = answering(&e, move || {
            let mut r = body.into_response();
            r.headers_mut().remove(CONTENT_TYPE);
            if let Some(kind) = kind {
                r.headers_mut().insert(CONTENT_TYPE, kind.parse().unwrap());
            }
            r
        })
        .await;
        e.exec(&["api", "GET", "/v1/platform/backup"], "key", &api)
            .await
    };
    let octets = Some("application/octet-stream");
    for (kind, body) in [
        (octets, &b"TORNGAT-BACKUP-1\n\x04\xff\xfe\x00\x1b"[..]),
        // By the type alone, and by the bytes alone (not UTF-8; a NUL).
        (octets, b"looks like text"),
        (octets, b"{}"),
        (Some("image/png"), b"looks like text"),
        (Some("application/json"), b"\xff\xfe"),
        (Some("text/plain; charset=utf-8"), b"a\0b"),
        (None, b"\x80"),
    ] {
        let o = call(kind, body).await;
        let at = format!("{kind:?} {body:?}");
        assert_eq!(o.code, 1, "{at}: {}", o.stdout);
        assert_eq!(o.stdout, "", "{at}");
        assert!(o.stderr.contains("not text"), "{at}: {}", o.stderr);
        assert!(
            o.stderr.contains("torngat backup save"),
            "{at}: {}",
            o.stderr
        );
        assert!(!o.stderr.contains("looks like"), "{at}: {}", o.stderr);
    }
    for (kind, body, shown) in [
        (
            Some("application/json"),
            &b"{\"a\":1}"[..],
            "{\n  \"a\": 1\n}\n",
        ),
        (Some("text/plain; charset=utf-8"), b"a\x1b[2J", "a^[[2J\n"),
        (Some("Text/Plain"), b"a\n", "a\n"),
        (None, b"a", "a\n"),
        // Nothing to show is nothing damaged.
        (octets, b"", ""),
    ] {
        let o = call(kind, body).await;
        assert_eq!(o.code, 0, "{kind:?} {body:?}: {}", o.stderr);
        assert_eq!(o.stdout, shown, "{kind:?} {body:?}");
    }
    e.store.shutdown().await.unwrap();
}

/// `Repr-Digest` of `bytes`, as the API sends it.
fn repr_digest(bytes: &[u8]) -> String {
    use base64::Engine as _;
    let hash = torngat_pki::unhex::<32>(&torngat_pki::hex_sha256(bytes)).unwrap();
    let hash = base64::engine::general_purpose::STANDARD.encode(hash);
    format!("sha-256=:{hash}:")
}

/// The folder `backups` in the test's, made empty, and what it holds.
fn backups(e: &Env) -> std::path::PathBuf {
    let dir = e.dir.path().join("backups");
    std::fs::create_dir(&dir).unwrap();
    dir
}

fn files_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<_> = std::fs::read_dir(dir)
        .unwrap()
        .map(|f| f.unwrap().file_name().into_string().unwrap())
        .collect();
    names.sort();
    names
}

/// #619: `torngat backup save` saves the backup the API makes byte for byte, also through a
/// controller that sends it to the leader: it opens with its recovery code. The file is its
/// owner's alone, its SHA-256 is printed, and an existing file is not replaced, nor a backup made
/// for it.
#[tokio::test(flavor = "multi_thread")]
async fn a_saved_backup_opens_with_its_recovery_code() {
    use std::os::unix::fs::PermissionsExt;
    let e = Env::new().await;
    let platform = torngat_keys::PlatformKey::generate().unwrap();
    let code = torngat_keys::RecoveryCode::generate().unwrap();
    let recovery = std::sync::Arc::new(code.register(&platform).unwrap());
    let platform = std::sync::Arc::new(platform);
    // Many parts on the wire.
    let plain: Vec<u8> = (0..5_000_000u32).map(|i| (i % 251) as u8).collect();
    let made = counter();
    let state = torngat_apiserver::AppState {
        backup: torngat_apiserver::Backup::new({
            let (plain, made) = (plain.clone(), made.clone());
            move || {
                made.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                let sealed = recovery.seal(&platform, &plain).unwrap();
                async move { Ok(Some(sealed)) }
            }
        }),
        ..testing::state(&e.store, e.dir.path())
    };
    let (chain, key) = (e.api_tls.0.as_bytes(), e.api_tls.1.as_bytes());
    let leader = serve_api(state, Listener::Loopback, chain, key).await;
    let to: To = {
        let leader = leader.clone();
        std::sync::Arc::new(move |path: &str| format!("{leader}{path}"))
    };
    let follower = redirector(&e, to, counter()).await;
    let dir = backups(&e);
    // A path with a folder, and a bare name in the current one.
    for (api, arg, file) in [
        (&leader, "backups/b1", dir.join("b1")),
        (&follower, "b2", e.dir.path().join("b2")),
    ] {
        let o = e.exec(&["backup", "save", arg], "key", api).await;
        assert_eq!(o.code, 0, "{}", o.stderr);
        let saved = std::fs::read(&file).unwrap();
        assert_eq!(o.stdout, format!("{}\n", torngat_pki::hex_sha256(&saved)));
        assert!(o.stderr.contains("recovery code"), "{}", o.stderr);
        let mode = std::fs::metadata(&file).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        assert!(*code.open(saved).unwrap() == plain, "another backup");
    }
    assert_eq!(files_in(&dir), ["b1"], "no temporary file is left");
    assert_eq!(count(&made), 2);

    let before = std::fs::read(dir.join("b1")).unwrap();
    std::os::unix::fs::symlink("nowhere", dir.join("link")).unwrap();
    for arg in ["backups/b1", "backups/link", "backups"] {
        let o = e.exec(&["backup", "save", arg], "key", &leader).await;
        assert_eq!(o.code, 1, "{arg}");
        assert_eq!(o.stdout, "", "{arg}");
        assert!(o.stderr.contains("exists"), "{arg}: {}", o.stderr);
    }
    // Not standard output, nor a file of that name.
    let o = e.exec(&["backup", "save", "-"], "key", &leader).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    assert!(o.stderr.contains("standard output"), "{}", o.stderr);
    assert!(!e.dir.path().join("-").exists());
    let o = e
        .exec(&["backup", "save", "no-folder/b"], "key", &leader)
        .await;
    assert_eq!(o.code, 1);
    assert!(!o.stderr.contains("no-folder"), "{}", o.stderr);
    assert!(std::fs::read(dir.join("b1")).unwrap() == before);
    assert_eq!(files_in(&dir), ["b1", "link"]);
    assert_eq!(count(&made), 2, "no backup was made for a file refused");

    // `torngat api` does not show the real one.
    let o = e
        .exec(&["api", "GET", "/v1/platform/backup"], "key", &leader)
        .await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    assert!(o.stderr.contains("torngat backup save"), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// #619: a changed byte, an answer cut short (with its length said, or not), a missing or
/// unreadable hash, and an answer that is no backup are refused with the reason: no file is left,
/// and nothing of the content is shown. A file that takes the name meanwhile is not replaced.
#[tokio::test(flavor = "multi_thread")]
async fn a_backup_that_is_not_what_the_cluster_sent_is_not_saved() {
    use axum::body::{Body, Bytes};
    use axum::http::StatusCode;
    use axum::response::{IntoResponse, Response};
    use tokio_stream::StreamExt as _;
    const SENT: &[u8] = b"CONTENT of a backup";
    let e = Env::new().await;
    let dir = backups(&e);
    let digest = repr_digest(SENT);
    let ok = |digest: &str, body: Body| {
        Response::builder()
            .header("repr-digest", digest)
            .body(body)
            .unwrap()
    };
    // Half of it, then the connection ends: after a wait, in which the server sends the half.
    let cut = || {
        let parts = tokio_stream::iter([
            Ok(Bytes::from_static(&SENT[..9])),
            Err(std::io::Error::other("cut")),
        ]);
        Body::from_stream(parts.then(|part| async move {
            if part.is_err() {
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            part
        }))
    };
    let error = |code: u16, status: &str, message: &str| {
        let body = json!({"error": {"code": code, "status": status, "message": message}});
        (StatusCode::from_u16(code).unwrap(), axum::Json(body)).into_response()
    };
    type Make = Box<dyn Fn() -> Response + Send + Sync>;
    let d = || digest.clone();
    let cases: Vec<(&str, Make, &str)> = vec![
        (
            "changed byte",
            Box::new({
                let d = d();
                move || ok(&d, Body::from("CONTENT of a backuq"))
            }),
            "not the backup the cluster sent",
        ),
        (
            "short, its length as if whole",
            Box::new({
                let d = d();
                move || ok(&d, Body::from(&SENT[..9]))
            }),
            "not the backup the cluster sent",
        ),
        (
            "cut in its parts",
            Box::new({
                let d = d();
                move || ok(&d, cut())
            }),
            "did not arrive whole",
        ),
        (
            "cut before its length",
            Box::new({
                let d = d();
                move || {
                    let mut r = ok(&d, cut());
                    r.headers_mut().insert("content-length", SENT.len().into());
                    r
                }
            }),
            "did not arrive whole",
        ),
        (
            "no hash",
            Box::new(|| SENT.into_response()),
            "sent no SHA-256",
        ),
        (
            "a hash that cannot be read",
            Box::new(move || ok("sha-256=:AAAA:", Body::from(SENT))),
            "sent no SHA-256",
        ),
        (
            "another being made",
            Box::new(move || error(409, "ABORTED", "a backup is being made; retry")),
            "another backup is being made now",
        ),
        (
            "no leader",
            Box::new(move || error(503, "UNAVAILABLE", "no controller leads")),
            "try again in a moment",
        ),
        (
            "no recovery code",
            Box::new(move || {
                error(
                    400,
                    "FAILED_PRECONDITION",
                    "there is no recovery code: run it",
                )
            }),
            "there is no recovery code",
        ),
    ];
    for (name, make, why) in cases {
        let make = std::sync::Arc::new(make);
        let api = answering(&e, move || make()).await;
        let o = e.exec(&["backup", "save", "backups/b"], "key", &api).await;
        assert_eq!(o.code, 1, "{name}: {}", o.stderr);
        assert_eq!(o.stdout, "", "{name}");
        assert!(o.stderr.contains(why), "{name}: {}", o.stderr);
        assert!(
            o.stderr.contains("Nothing was saved") && !o.stderr.contains("CONTENT"),
            "{name}: {}",
            o.stderr
        );
        assert!(files_in(&dir).is_empty(), "{name}: {:?}", files_in(&dir));
    }
    // Made by another while the backup is on its way: kept as it is.
    let theirs = dir.join("b");
    let api = answering(&e, {
        let (theirs, d) = (theirs.clone(), d());
        move || {
            std::fs::write(&theirs, "theirs").unwrap();
            ok(&d, Body::from(SENT))
        }
    })
    .await;
    let o = e.exec(&["backup", "save", "backups/b"], "key", &api).await;
    assert_eq!(o.code, 1, "{}", o.stderr);
    assert!(o.stderr.contains("exists"), "{}", o.stderr);
    assert_eq!(std::fs::read(&theirs).unwrap(), b"theirs");
    assert_eq!(files_in(&dir), ["b"]);
    e.store.shutdown().await.unwrap();
}

/// #619: Ctrl-C while the backup arrives removes the temporary file, which only its owner can
/// read meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_backup_leaves_no_file() {
    use axum::body::{Body, Bytes};
    use std::os::unix::fs::PermissionsExt;
    use tokio_stream::StreamExt as _;
    let e = Env::new().await;
    let dir = backups(&e);
    let api = answering(&e, || {
        let first = tokio_stream::iter([Ok::<_, std::io::Error>(Bytes::from_static(b"half"))]);
        axum::response::Response::builder()
            .header("repr-digest", repr_digest(b"half and half"))
            .body(Body::from_stream(first.chain(tokio_stream::pending())))
            .unwrap()
    })
    .await;
    let child = Command::new(env!("CARGO_BIN_EXE_torngat"))
        .args(["backup", "save", "backups/b"])
        .current_dir(e.dir.path())
        .env("TORNGAT_API", &api)
        .env("TORNGAT_PLATFORM_API", &api)
        .env("TORNGAT_KEY_FILE", "key")
        .env("TORNGAT_CA_FILE", CA)
        .env("HOME", e.dir.path().join("home"))
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let end = std::time::Instant::now() + std::time::Duration::from_secs(60);
    // The first part is in the temporary file: the command waits for the rest.
    let tmp = loop {
        if let [name] = files_in(&dir).as_slice() {
            let tmp = std::fs::metadata(dir.join(name)).unwrap();
            if tmp.len() == 4 {
                break (name.clone(), tmp);
            }
        }
        assert!(std::time::Instant::now() < end, "nothing arrived");
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    };
    assert_ne!(tmp.0, "b", "not under its name before it is whole");
    assert_eq!(tmp.1.permissions().mode() & 0o777, 0o600);
    let sent = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(sent.success());
    let o = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap())
        .await
        .unwrap();
    let stderr = String::from_utf8_lossy(&o.stderr);
    assert_eq!(o.status.code(), Some(1), "{stderr}");
    assert!(stderr.contains("interrupted"), "{stderr}");
    assert!(files_in(&dir).is_empty(), "{:?}", files_in(&dir));
    e.store.shutdown().await.unwrap();
}

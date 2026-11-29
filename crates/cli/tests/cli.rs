//! Runs the real `torngat` binary against the real API server and a real single-node store.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::process::Command;

use serde_json::{Value, json};
use torngat_apiserver::{router, testing};
use torngat_store::{Key, Precondition};

const TOKEN: &str = testing::TOKEN;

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
    dir: tempfile::TempDir,
}

impl Env {
    async fn new() -> Env {
        let dir = tempfile::TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        let app = router(testing::state(&store, dir.path()));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await });
        std::fs::write(dir.path().join("token"), format!("{TOKEN}\n")).unwrap();
        // As the controller does.
        let node = json!({"metadata": {"name": "n1", "scope": {"kind": "platform"}},
            "spec": {"roles": ["compute"]}, "status": {}});
        store
            .put(
                Key::new("platform", ["nodes", "n1"]).unwrap(),
                serde_json::to_vec(&node).unwrap(),
                Precondition::Absent,
            )
            .await
            .unwrap();
        Env { api, dir }
    }

    async fn run(&self, args: &[&str]) -> Out {
        self.exec(args, "token", &self.api).await
    }

    /// Runs the binary, set up through the environment.
    async fn exec(&self, args: &[&str], token_file: &str, api: &str) -> Out {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_torngat"));
        cmd.args(args)
            .env("TORNGAT_API", api)
            .env("TORNGAT_TOKEN_FILE", self.dir.path().join(token_file))
            .env_remove("TORNGAT_PROJECT");
        let o = tokio::task::spawn_blocking(move || cmd.output().unwrap())
            .await
            .unwrap();
        Out {
            code: o.status.code().unwrap_or(-1),
            stdout: String::from_utf8_lossy(&o.stdout).into_owned(),
            stderr: String::from_utf8_lossy(&o.stderr).into_owned(),
        }
    }

    async fn ok(&self, args: &[&str]) -> Out {
        let o = self.run(args).await;
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        o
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
    e.ok(&run(&["instance", "start", "vm"])).await;
    assert_eq!(
        spec(e.ok(&run(&["instance", "get", "vm"])).await),
        "running"
    );
    e.ok(&run(&["instance", "stop", "vm"])).await;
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
    e.ok(&run(&["instance", "delete", "vm"])).await;

    // Raw calls.
    let o = e.ok(&["api", "GET", "/v1/platform/nodes"]).await;
    assert_eq!(o.json()["items"][0]["metadata"]["name"], "n1");

    // A wrong token, a missing project, a refused API address.
    std::fs::write(e.dir.path().join("bad"), "wrong\n").unwrap();
    let o = e.exec(&["node", "list"], "bad", &e.api).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("UNAUTHENTICATED"), "{}", o.stderr);
    let o = e.run(&["volume", "list"]).await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("--project"), "{}", o.stderr);
    let o = e
        .exec(&["node", "list"], "token", "http://10.1.2.3:8080")
        .await;
    assert_eq!(o.code, 1);
    assert!(o.stderr.contains("loopback"), "{}", o.stderr);
}

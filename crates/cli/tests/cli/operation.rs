//! `torngat operation`: the real binary against the real API.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use torngat_store::Prefix;

use super::*;

const PROJECT: [&str; 2] = ["--project", "acme/web"];
const WAITING: &str = "waiting for the instance's node to stop it";

/// The API with the project `web` of `acme`.
async fn env() -> Env {
    let e = Env::new().await;
    testing::write_project(&e.store, "acme", "web").await;
    e
}

/// Changes the record of the operation `id`.
async fn edit(e: &Env, id: &str, change: impl FnOnce(&mut Value)) {
    let segs = ["operations", "orgs", "acme", "projects", "web", id];
    let key = Key::new("ops", segs).unwrap();
    let stored = e.store.get(&key).await.unwrap().unwrap();
    let mut op = serde_json::from_slice(&stored.value).unwrap();
    change(&mut op);
    let put = e.store.put(key, op.to_string().into(), Precondition::None);
    put.await.unwrap();
}

/// An operation that is not done.
async fn running(e: &Env) -> String {
    let id = testing::write_operation(&e.store, "acme").await.to_string();
    let change = |op: &mut Value| {
        op["done"] = json!(false);
        op["message"] = json!(WAITING);
    };
    edit(e, &id, change).await;
    id
}

fn wait<'a>(id: &'a str, more: &[&'a str]) -> Vec<&'a str> {
    [&["operation", "wait", id], &PROJECT[..], more].concat()
}

/// That the operation goes on is said, with the command that waits for it again.
fn goes_on(o: &Out, id: &str) {
    assert!(o.stderr.contains("goes on without this"), "{}", o.stderr);
    let again = format!("torngat operation wait {id} --project acme/web");
    assert!(o.stderr.contains(&again), "{}", o.stderr);
}

/// `get` and `list` show what the API answers and no more, `list` every page of it.
#[tokio::test(flavor = "multi_thread")]
async fn operations_are_shown_as_the_api_has_them() {
    let e = env().await;
    let api = "/v1/orgs/acme/projects/web/operations";
    let first = running(&e).await;
    for _ in 0..100 {
        testing::write_operation(&e.store, "acme").await;
    }
    for command in ["get", "show"] {
        let shown = e
            .ok(&[&["operation", command, &first], &PROJECT[..]].concat())
            .await;
        let answer = e.ok(&["api", "GET", &format!("{api}/{first}")]).await;
        assert_eq!(shown.json(), answer.json());
        assert_eq!(shown.json()["message"], WAITING);
    }
    let list = [&["operation", "list"], &PROJECT[..]].concat();
    let all = e.ok(&[&list[..], &["-o", "json"]].concat()).await.json();
    let page = e.ok(&["api", "GET", api]).await.json();
    let (all, page) = (all.as_array().unwrap(), page["items"].as_array().unwrap());
    assert_eq!((all.len(), &all[..page.len()]), (101, &page[..]));
    let table = e.ok(&list).await.stdout;
    let mut lines = table.lines();
    let head: Vec<_> = lines.next().unwrap().split_whitespace().collect();
    let want = [
        "ID", "CREATED", "VERB", "TARGET", "DONE", "ERROR", "MESSAGE",
    ];
    assert_eq!(head, want);
    let row = lines.next().unwrap();
    assert!(row.starts_with(&first) && row.ends_with(WAITING), "{row}");
    assert_eq!(lines.count(), 100);
    e.store.shutdown().await.unwrap();
}

/// A wait goes on over answers that say nothing of the operation, and ends with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_ends_when_the_operation_is_done() {
    let e = env().await;
    let id = running(&e).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let api = e
        .api_failing(Arc::new(move |_, _, _| {
            (count.fetch_add(1, Ordering::SeqCst) == 0).then_some(503)
        }))
        .await;
    let ends = async {
        while asked.load(Ordering::SeqCst) < 2 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        edit(&e, &id, |op| op["done"] = json!(true)).await;
    };
    let args = wait(&id, &[]);
    let (o, ()) = tokio::join!(e.exec(&args, "key", &api), ends);
    assert_eq!(o.code, 0, "{}", o.stderr);
    let said = format!("operation {id} is done: orgs/acme/projects/web/instances/vm\n");
    assert_eq!(o.stdout, said);
    let told = o.stderr.matches("asking again: UNAVAILABLE: ").count();
    assert_eq!(told, 1, "{}", o.stderr);
    let o = e.ok(&wait(&id, &["-o", "json"])).await;
    let get = [&["operation", "get", &id], &PROJECT[..]].concat();
    assert_eq!(o.json(), e.ok(&get).await.json());
    assert_eq!(o.stderr, "");
    e.store.shutdown().await.unwrap();
}

/// An operation that failed, or was cancelled, fails the command.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_fails_with_the_operation() {
    let e = env().await;
    let id = testing::write_operation(&e.store, "acme").await.to_string();
    let error = json!({"code": "CANCELLED", "message": "the instance\u{1b}[2J was deleted"});
    edit(&e, &id, |op| op["error"] = error.clone()).await;
    let o = e.run(&wait(&id, &[])).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    let said = format!("error: operation {id} failed: CANCELLED: the instance^[[2J was deleted\n");
    assert_eq!(o.stderr, said);
    let o = e.run(&wait(&id, &["-o", "json"])).await;
    assert_eq!((o.code, &o.json()["error"]), (1, &error));
    e.store.shutdown().await.unwrap();
}

/// At its limit a wait ends with an exit status of its own, whether the operation was seen or not, and
/// not long after it.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_ends_at_its_limit() {
    let e = env().await;
    let id = running(&e).await;
    let o = e.run(&wait(&id, &["--timeout", "0"])).await;
    assert_eq!((o.code, o.stdout.as_str()), (3, ""), "{}", o.stderr);
    assert!(o.stderr.contains(WAITING), "{}", o.stderr);
    goes_on(&o, &id);
    let o = e.run(&wait(&id, &["--timeout", "0", "-o", "json"])).await;
    assert_eq!((o.code, &o.json()["done"]), (3, &json!(false)));
    // A wrong command line has another one.
    assert_eq!(e.run(&wait("vm", &[])).await.code, 2);

    let began = Instant::now();
    let args = wait(&id, &["--timeout", "2s", "-o", "json"]);
    let o = e.exec(&args, "key", &nowhere().await).await;
    assert_eq!((o.code, o.stdout.as_str()), (3, ""), "{}", o.stderr);
    assert!(began.elapsed() >= Duration::from_secs(2));
    // Asked at 0, 1 and 2 seconds, and told once.
    let told = o.stderr.matches("asking again: cannot connect").count();
    assert_eq!(told, 1, "{}", o.stderr);
    goes_on(&o, &id);
    e.store.shutdown().await.unwrap();
}

/// What waiting does not change ends the wait at once: an id that is not found, whose error says what
/// that can mean, and a caller that is refused.
#[tokio::test(flavor = "multi_thread")]
async fn a_wait_ends_when_the_operation_cannot_be_read() {
    let e = env().await;
    let id = uuid::Uuid::now_v7().to_string();
    for command in ["get", "wait"] {
        let args = [&["operation", command, &id], &PROJECT[..]].concat();
        let o = e.run(&args).await;
        assert_eq!((o.code, o.stdout.as_str()), (1, ""), "{}", o.stderr);
        for said in ["error: NOT_FOUND: ", "another project's", "was removed"] {
            assert!(o.stderr.contains(said), "{}", o.stderr);
        }
        let old = "ended more than 30 days ago";
        assert!(o.stderr.contains(old), "{}", o.stderr);
        let o = e.exec(&args, "other-key", &e.api).await;
        assert_eq!(o.code, 1, "{}", o.stderr);
        assert!(
            o.stderr.contains("error: UNAUTHENTICATED: "),
            "{}",
            o.stderr
        );
    }
    e.store.shutdown().await.unwrap();
}

const CREATE: [&str; 7] = [
    "instance",
    "create",
    "vm",
    "--vcpus",
    "1",
    "--memory-mib",
    "512",
];
const IMPORT: [&str; 8] = [
    "image",
    "import",
    "debian",
    "--url",
    "https://cloud.example/d.raw",
    "--type",
    "fast",
    "--sha256",
];

/// Makes the volume type `fast`.
async fn make_type(e: &Env) {
    let pool = ["--node", "n1", "--driver", "lvm", "--source", "data"];
    e.ok(&[&["pool", "create", "p1"], &pool[..]].concat()).await;
    let made = ["volume-type", "create", "fast", "--pool", "p1"];
    e.ok(&made).await;
}

/// The one operation of the project that is not done.
async fn open(e: &Env) -> Value {
    let all = Prefix::new("ops", ["operations"]).unwrap();
    let end = Instant::now() + Duration::from_secs(30);
    loop {
        assert!(Instant::now() < end, "the command began no operation");
        let stored = e.store.list(&all, None, 100).await.unwrap();
        let ops = stored.iter().map(|(_, v)| serde_json::from_slice(&v.value));
        let mut open = ops
            .map(Result::unwrap)
            .filter(|op: &Value| op["done"] == false);
        if let Some(op) = open.next() {
            return op;
        }
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Puts the object at `key` on a node, so that its delete waits.
async fn on_node(e: &Env, keyspace: &str, segs: &[&str], status: Value) {
    let key = Key::new(keyspace, segs.iter().copied()).unwrap();
    let stored = e.store.get(&key).await.unwrap().unwrap();
    let mut object: Value = serde_json::from_slice(&stored.value).unwrap();
    for (field, value) in status.as_object().unwrap() {
        object["status"][field] = value.clone();
    }
    let put = e
        .store
        .put(key, object.to_string().into(), Precondition::None);
    put.await.unwrap();
}

/// Every command that begins an operation ends with it under `--wait`, as `operation wait` does, and
/// names it first.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_waits_for_its_operation() {
    let e = env().await;
    make_type(&e).await;
    let volume = ["volume", "create", "data", "--type", "fast"];
    e.ok(&[&volume[..], &["--size-gib", "1"], &PROJECT[..]].concat())
        .await;
    let hex = "ab".repeat(32);
    let import = [&IMPORT[..], &[&hex]].concat();
    let of = |kind: &'static str, name: &'static str| {
        ["orgs", "acme", "projects", "web", kind, name].to_vec()
    };
    let n1 = json!({"node": "n1", "node_uid": N1_UID});
    let pool = json!({"pool": {"name": "p1", "uid": uuid::Uuid::now_v7()}});
    let steps: [(&[&str], _, _, _); 5] = [
        (&CREATE, "compute", of("instances", "vm"), &n1),
        (
            &["instance", "delete", "vm"],
            "storage",
            of("volumes", "data"),
            &pool,
        ),
        (
            &["volume", "delete", "data"],
            "",
            of("volumes", "data"),
            &pool,
        ),
        (&import, "images", of("images", "debian"), &n1),
        (
            &["image", "delete", "debian"],
            "",
            of("images", "debian"),
            &n1,
        ),
    ];
    for (command, keyspace, segs, status) in steps {
        let args = [command, &PROJECT[..], &["--wait"]].concat();
        let ends = async {
            let op = open(&e).await;
            let id = op["id"].as_str().unwrap().to_owned();
            edit(&e, &id, |op| op["done"] = json!(true)).await;
            op
        };
        let (o, op) = tokio::join!(e.run(&args), ends);
        assert_eq!(o.code, 0, "{args:?}: {}", o.stderr);
        let (id, target) = (op["id"].as_str().unwrap(), op["target"].as_str().unwrap());
        let said = format!("operation {id} is done: {target}\n");
        assert_eq!(o.stdout, said, "{args:?}");
        let again = format!("torngat operation wait {id} --project acme/web");
        let first = format!("{IN_ACME}note: operation {id} began; to wait for it again: {again}\n");
        assert!(o.stderr.starts_with(&first), "{}", o.stderr);
        // What the next command deletes is on a node.
        if !keyspace.is_empty() {
            on_node(&e, keyspace, &segs, status.clone()).await;
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A wait that ends without the operation done: failed, not in time, or not to be read any more. With
/// `-o json` standard output is the operation as it was read last, each time.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_waits_ends_as_a_wait_does() {
    let e = env().await;
    make_type(&e).await;
    let json = ["-o", "json"];
    let hex = "ab".repeat(32);
    let import = [&IMPORT[..], &[&hex, "--wait"], &PROJECT[..], &json].concat();
    let error = json!({"code": "INTERNAL", "message": "the checksum does not match"});
    let fails = async {
        let op = open(&e).await;
        let change = |op: &mut Value| {
            op["done"] = json!(true);
            op["error"] = error.clone();
        };
        edit(&e, op["id"].as_str().unwrap(), change).await;
    };
    let (o, ()) = tokio::join!(e.run(&import), fails);
    assert_eq!((o.code, &o.json()["error"]), (1, &error), "{}", o.stderr);
    assert!(o.stderr.contains("failed: INTERNAL: "), "{}", o.stderr);

    // Of the platform: no command but `api` reads its operation.
    let mut of_platform = [&import[..9], &["--platform", "--wait"], &json].concat();
    of_platform.extend(["--timeout", "0"]);
    let o = e.run(&of_platform).await;
    assert_eq!((o.code, &o.json()["done"]), (3, &json!(false)));
    assert!(o.stderr.contains(" began; to read it again: torngat api "));
    let read = o.stderr.trim_end().rsplit_once("to read it: torngat ");
    let read = read.unwrap().1;
    let read: Vec<_> = read.split(' ').collect();
    assert_eq!(read[..2], ["api", "GET"]);
    assert_eq!(e.ok(&read).await.json(), o.json());

    // The operation is refused to the caller, who saw it begin.
    let refused = e
        .api_failing(Arc::new(|_, path, _| {
            path.contains("/operations/").then_some(401)
        }))
        .await;
    let create = [&CREATE[..], &["--wait"], &PROJECT[..], &json].concat();
    let o = e.exec(&create, "key", &refused).await;
    assert_eq!((o.code, &o.json()["done"]), (1, &json!(false)));
    assert!(o.stderr.contains("UNAUTHENTICATED"), "{}", o.stderr);
    let id = o.json()["id"].as_str().unwrap().to_owned();
    let began = format!("{IN_ACME}note: operation {id} began; ");
    assert!(o.stderr.starts_with(&began), "{}", o.stderr);
    e.store.shutdown().await.unwrap();
}

/// What is over when it is answered is not waited for, and what is refused began nothing.
#[tokio::test(flavor = "multi_thread")]
async fn a_change_that_is_over_or_refused_does_not_wait() {
    let e = env().await;
    e.ok(&[&CREATE[..], &PROJECT[..]].concat()).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let api = e
        .api_failing(Arc::new(move |_, _, _| {
            count.fetch_add(1, Ordering::SeqCst);
            None
        }))
        .await;
    let delete = [&["instance", "delete", "vm", "--wait"], &PROJECT[..]].concat();
    let o = e.exec(&delete, "key", &api).await;
    assert_eq!((o.code, o.stderr.as_str()), (0, IN_ACME));
    let done = " is done: orgs/acme/projects/web/instances/vm\n";
    assert!(o.stdout.ends_with(done), "{}", o.stdout);
    assert_eq!(asked.load(Ordering::SeqCst), 1);
    let o = e.exec(&delete, "key", &api).await;
    assert_eq!((o.code, o.stdout.as_str()), (1, ""));
    let said = format!("{IN_ACME}error: NOT_FOUND");
    assert!(o.stderr.starts_with(&said), "{}", o.stderr);
    assert_eq!(asked.load(Ordering::SeqCst), 2);

    // Nothing is sent: a limit without a wait, and a delete that begins no operation.
    for wrong in [
        [&delete[..3], &["--timeout", "1m"], &PROJECT[..]].concat(),
        vec!["pool", "delete", "p1", "--wait"],
        delete[..4].to_vec(),
    ] {
        let o = e.exec(&wrong, "key", &api).await;
        assert_eq!((o.code, o.stdout.as_str()), (2, ""), "{wrong:?}");
    }
    assert_eq!(asked.load(Ordering::SeqCst), 2);
    e.store.shutdown().await.unwrap();
}

/// Ctrl-C ends the wait and says that the operation goes on.
#[tokio::test(flavor = "multi_thread")]
async fn an_interrupted_wait_says_that_the_operation_goes_on() {
    let e = env().await;
    let id = running(&e).await;
    let asked = Arc::new(AtomicUsize::new(0));
    let count = asked.clone();
    let api = e
        .api_failing(Arc::new(move |_, _, _| {
            count.fetch_add(1, Ordering::SeqCst);
            None
        }))
        .await;
    let ca = e.dir.path().join(CA);
    let mut cmd = command(
        e.dir.path(),
        &wait(&id, &[]),
        "key",
        [&api, &api],
        Some(&ca),
    );
    cmd.stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped());
    let child = cmd.spawn().unwrap();
    while asked.load(Ordering::SeqCst) == 0 {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let kill = Command::new("kill")
        .args(["-INT", &child.id().to_string()])
        .status();
    assert!(kill.unwrap().success());
    let o = tokio::task::spawn_blocking(move || child.wait_with_output().unwrap());
    let o = o.await.unwrap();
    let o = Out {
        code: o.status.code().unwrap_or(-1),
        stdout: String::from_utf8(o.stdout).unwrap(),
        stderr: String::from_utf8(o.stderr).unwrap(),
    };
    assert_eq!((o.code, o.stdout.as_str()), (130, ""), "{}", o.stderr);
    assert!(o.stderr.contains("interrupted"), "{}", o.stderr);
    goes_on(&o, &id);
    e.store.shutdown().await.unwrap();
}

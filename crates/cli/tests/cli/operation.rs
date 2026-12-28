//! `torngat operation`: the real binary against the real API.

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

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

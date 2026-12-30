//! The operator's suspensions (#552 R3-12 g1b) through the API, against a real single-node store: how
//! one is made, read and resumed, what refuses it, and what the customer reads of it.

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::Name;
use torngat_api::tenancy::{State, StateKey};
use torngat_apiserver::testing;
use torngat_seam::holds::{self, Hold, MAX_SUSPENSIONS};
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt;
use uuid::Uuid;

const SUSPENSIONS: &str = "/v1/platform/suspensions";
const LIFT: &str = "/v1/platform/suspensions:resume";
const OF_ACME: &str = "/v1/orgs/acme/suspensions";
const WEB: &str = "/v1/orgs/acme/projects/web";
const ORG: &str = "/v1/platform/organizations/acme";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

fn n(s: &str) -> Name {
    Name::new(s).unwrap()
}

fn key(keyspace: &str, path: &str) -> Key {
    Key::new(keyspace, path.split('/')).unwrap()
}

fn web_suspension() -> Key {
    holds::project_key(&n("acme"), &n("web")).unwrap()
}

fn web_state() -> Key {
    key("tenancy", "state/orgs/acme/projects/web")
}

/// A suspension of the organization `acme`, or of its project `web`.
fn asked(project: bool) -> Value {
    let mut v = json!({"organization": "acme", "level": "stopped", "reason": "unpaid"});
    if project {
        v["project"] = json!("web");
    }
    v
}

impl Env {
    /// With the project `acme/web`.
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        testing::write_project(&store, "acme", "web").await;
        Self {
            app: testing::both_sides(testing::state(&store, dir.path())),
            store,
            _dir: dir,
        }
    }

    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
        let body = body.map_or_else(Body::empty, |b| Body::from(b.to_string()));
        self.send(method, uri, body).await
    }

    async fn send(&self, method: &str, uri: &str, body: Body) -> (u16, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(testing::admin())
            .header("content-type", "application/json")
            .body(body)
            .unwrap();
        let resp = self.app.clone().oneshot(req).await.unwrap();
        let status = resp.status().as_u16();
        let bytes = resp.into_body().collect().await.unwrap().to_bytes();
        (status, serde_json::from_slice(&bytes).unwrap())
    }

    async fn ok(&self, method: &str, uri: &str, body: Option<Value>) -> Value {
        let (s, v) = self.call(method, uri, body).await;
        assert_eq!(s, 200, "{method} {uri}: {v}");
        v
    }

    /// The status and the message of a refusal, which wrote nothing.
    async fn refused(&self, uri: &str, body: Value) -> (u16, String) {
        let before = self.store.export().await.unwrap();
        let (s, v) = self.call("POST", uri, Some(body)).await;
        assert_eq!(self.store.export().await.unwrap(), before, "{uri}: {v}");
        (s, v["error"]["message"].as_str().unwrap_or("-").to_owned())
    }

    async fn items(&self, uri: &str) -> Vec<Value> {
        self.ok("GET", uri, None).await["items"]
            .as_array()
            .unwrap()
            .clone()
    }

    async fn put(&self, key: Key, value: impl Into<Vec<u8>>) {
        let put = self.store.put(key, value.into(), Precondition::None);
        put.await.unwrap();
    }

    async fn keys(&self, keyspace: &str, under: &[&str]) -> Vec<String> {
        let prefix = Prefix::new(keyspace, under.iter().copied()).unwrap();
        let rows = self.store.list(&prefix, None, 1000).await.unwrap();
        rows.into_iter().map(|(k, _)| k.to_string()).collect()
    }
}

/// A suspension is one record that names the object it was made for, read by its id and in the list; asked
/// for again it is the same one, and another on the same object is refused. The customer reads the
/// reason, and neither who suspended it nor the note. Resumed, it is out of force and in the history.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_is_made_read_and_lifted() {
    for project in [false, true] {
        let e = Env::new().await;
        let (on, suspension) = if project {
            (WEB, web_suspension())
        } else {
            (ORG, holds::org_key(&n("acme")).unwrap())
        };
        let object = e.ok("GET", on, None).await;
        let mut body = asked(project);
        body["note"] = json!("ticket 4711");
        let made = e.ok("POST", SUSPENSIONS, Some(body.clone())).await;
        let uid = made["uid"].as_str().unwrap().to_owned();
        assert_eq!(made["object_uid"], object["metadata"]["uid"]);
        assert_eq!(
            (&made["by"], &made["note"]),
            (&json!("admin:test"), &json!("ticket 4711"))
        );
        assert_eq!(made["not_enforced_yet"], json!([]));
        assert_eq!(made["instances"]["total"], 0);
        let stored = e.store.get(&suspension).await.unwrap().unwrap();
        let hold = Hold::decode(&stored.value).unwrap();
        assert_eq!((hold.uid.to_string(), hold.lifted), (uid.clone(), None));

        let one = format!("{SUSPENSIONS}/{uid}");
        assert_eq!(e.ok("GET", &one, None).await, made);
        assert_eq!(e.ok("POST", SUSPENSIONS, Some(body.clone())).await, made);
        assert_eq!(e.store.get(&suspension).await.unwrap(), Some(stored));
        let mut other = body.clone();
        other["reason"] = json!("spam");
        let mut unnoted = body.clone();
        unnoted["note"].take();
        for other in [other, unnoted] {
            let (s, why) = e.refused(SUSPENSIONS, other).await;
            assert!(s == 409 && why.contains(&uid), "{s} {why}");
        }

        let mut listed = made.clone();
        listed.as_object_mut().unwrap().remove("instances");
        for list in [SUSPENSIONS.to_owned(), format!("{SUSPENSIONS}?org=acme")] {
            assert_eq!(e.items(&list).await, [listed.clone()], "{list}");
        }
        let of_web = e
            .items(&format!("{SUSPENSIONS}?org=acme&project=web"))
            .await;
        assert_eq!(of_web.len(), usize::from(project));
        assert!(
            e.items(&format!("{SUSPENSIONS}?org=acme-2"))
                .await
                .is_empty()
        );
        let theirs = e.items(OF_ACME).await;
        assert_eq!((theirs.len(), &theirs[0]["reason"]), (1, &json!("unpaid")));
        // Words that no id and no time can hold by chance, as `4711` could (#139).
        for hidden in ["ticket", "admin"] {
            assert!(!theirs[0].to_string().contains(hidden), "{theirs:?}");
        }

        let why = json!({"reason": "paid"});
        let resumed = e
            .ok("POST", &format!("{one}:resume"), Some(why.clone()))
            .await;
        assert_eq!(resumed["resumed"]["reason"], "paid");
        assert_eq!(e.store.get(&suspension).await.unwrap(), None);
        assert!(e.items(SUSPENSIONS).await.is_empty() && e.items(OF_ACME).await.is_empty());
        let ended = e
            .items(&format!("{SUSPENSIONS}?state=resumed&org=acme"))
            .await;
        assert_eq!(ended, [resumed]);
        let of_web = format!("{SUSPENSIONS}?state=resumed&org=acme&project=web");
        assert_eq!(e.items(&of_web).await.len(), usize::from(project));
        let nowhere = format!("{SUSPENSIONS}?project=web");
        assert_eq!(e.call("GET", &nowhere, None).await.0, 400);
        assert_eq!(e.refused(&format!("{one}:resume"), why).await.0, 404);
        assert_eq!(e.call("GET", &one, None).await.0, 404);
        assert_eq!(e.ok("GET", on, None).await["status"]["phase"], "active");

        // Another one, on the same object.
        let again = e.ok("POST", SUSPENSIONS, Some(body)).await;
        assert_ne!(again["uid"], json!(uid));
        e.store.shutdown().await.unwrap();
    }
}

/// Only what is there and active is suspended: not what does not exist, is being deleted or is gone,
/// nor what cannot be read. Nor is anything that a suspension does not do yet asked for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_gone_or_missing_node_is_not_suspended() {
    let e = Env::new().await;
    let mut db = asked(true);
    db["project"] = json!("db");
    assert_eq!(e.refused(SUSPENSIONS, db).await.0, 404);
    for (field, bad) in [
        ("level", json!("network")),
        ("deletes", json!("all")),
        ("reason", json!("a\u{202e}b")),
        ("reason", json!("")),
        ("note", json!("x".repeat(501))),
        ("folder", json!("x")),
    ] {
        let mut body = asked(true);
        body[field] = bad;
        assert_eq!(e.refused(SUSPENSIONS, body).await.0, 400, "{field}");
    }
    assert_eq!(e.refused(LIFT, asked(true)).await.0, 400);
    let why = json!({"reason": "x"});
    let id = Uuid::now_v7();
    for uri in [format!("{id}"), format!("{id}:thaw"), "x:resume".into()] {
        let uri = format!("{SUSPENSIONS}/{uri}");
        assert_eq!(e.refused(&uri, why.clone()).await.0, 404, "{uri}");
    }
    // What only the platform sets is refused by its name in a resume too, as in every create.
    let of = json!({"organization": "acme", "reason": "x"});
    for (uri, good) in [
        (format!("{SUSPENSIONS}/{id}:resume"), why),
        (LIFT.into(), of),
    ] {
        for (field, name_it) in [
            ("metadata", true),
            ("status", true),
            ("etag", true),
            ("uid", true),
            ("folder", false),
        ] {
            let mut body = good.clone();
            body[field] = json!("x");
            let (s, said) = e.refused(&uri, body).await;
            let named = said.contains(&format!("{field} is set by the platform"));
            assert_eq!((s, named), (400, name_it), "{uri} {field}: {said}");
        }
        let twice = good.to_string().replacen('{', r#"{"reason":"y","#, 1);
        let (s, v) = e.send("POST", &uri, Body::from(twice)).await;
        assert_eq!(s, 400, "{uri}: {v}");
    }

    let web = e.ok("GET", WEB, None).await;
    let uid: Uuid = web["metadata"]["uid"].as_str().unwrap().parse().unwrap();
    let state = State::Deleting(time::OffsetDateTime::now_utc());
    e.put(web_state(), StateKey { uid, state }.encode().unwrap())
        .await;
    let (s, why) = e.refused(SUSPENSIONS, asked(true)).await;
    assert!(s == 400 && why.ends_with("is being deleted"), "{s} {why}");
    e.put(web_state(), "no state").await;
    assert_eq!(e.refused(SUSPENSIONS, asked(true)).await.0, 503);
    let state = State::Active;
    e.put(web_state(), StateKey { uid, state }.encode().unwrap())
        .await;
    e.ok("DELETE", &format!("{WEB}?uid={uid}"), None).await;
    assert_eq!(e.refused(SUSPENSIONS, asked(true)).await.0, 404);
    e.ok("DELETE", ORG, None).await;
    assert_eq!(e.refused(SUSPENSIONS, asked(false)).await.0, 404);
    e.store.shutdown().await.unwrap();
}

/// A record that cannot be read is in both lists, without an id; no suspension is made over it, and it is
/// resumed by the names. One left on a project that is not there, or whose state cannot be read, or
/// that is of another object, is resumed by its id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_that_cannot_be_read_is_lifted_by_the_names() {
    let e = Env::new().await;
    e.put(web_suspension(), "no record").await;
    for list in [SUSPENSIONS, OF_ACME] {
        let items = e.items(list).await;
        assert_eq!(items.len(), 1, "{list}");
        assert_eq!(
            (&items[0]["project"], &items[0]["uid"]),
            (&json!("web"), &Value::Null)
        );
    }
    let (s, why) = e.refused(SUSPENSIONS, asked(true)).await;
    assert!(s == 409 && why.contains("cannot be read"), "{s} {why}");
    let by_name = json!({"organization": "acme", "project": "web", "reason": "damaged"});
    let resumed = e.ok("POST", LIFT, Some(by_name.clone())).await;
    assert_eq!(resumed["resumed"]["reason"], "damaged");
    assert!(e.items(SUSPENSIONS).await.is_empty());
    assert!(
        e.items(&format!("{SUSPENSIONS}?state=resumed"))
            .await
            .is_empty()
    );

    // Of an object that is not the one there now, and on a state that cannot be read.
    let made = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
    for left in ["another object", "no state", "no project"] {
        let mut hold: Value =
            serde_json::from_slice(&e.store.get(&web_suspension()).await.unwrap().unwrap().value)
                .unwrap();
        match left {
            "another object" => hold["node_uid"] = json!(Uuid::now_v7()),
            "no state" => e.put(web_state(), "no state").await,
            _ => {
                let gone = e.store.delete(web_state(), Precondition::None);
                gone.await.unwrap();
            }
        }
        e.put(web_suspension(), hold.to_string()).await;
        if left == "another object" {
            assert_eq!(e.refused(SUSPENSIONS, asked(true)).await.0, 409);
        }
        let resume = format!("{SUSPENSIONS}/{}:resume", made["uid"].as_str().unwrap());
        let resumed = e.ok("POST", &resume, Some(json!({"reason": "x"}))).await;
        assert_eq!(resumed["uid"], made["uid"], "{left}");
        assert_eq!(
            e.store.get(&web_suspension()).await.unwrap(),
            None,
            "{left}"
        );
        e.put(web_suspension(), hold.to_string()).await;
    }
    e.store.shutdown().await.unwrap();
}

/// A resume by the names ends only a suspension whose record cannot be read, whatever comes in between:
/// one that can be read may be a later one than the caller means. It says which one is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_by_the_names_ends_no_suspension_that_can_be_read() {
    let e = Env::new().await;
    let by_name = json!({"organization": "acme", "project": "web", "reason": "x"});
    let made = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
    let id = made["uid"].as_str().unwrap();
    let (s, why) = e.refused(LIFT, by_name.clone()).await;
    assert!(s == 400 && why.contains(id), "{s} {why}");

    // One that cannot be read, resumed and followed by another before the write of this resume.
    e.put(web_suspension(), "no record").await;
    let (reached, release) = e.store.pause_next_get(web_state());
    let meanwhile = async {
        reached.await.unwrap();
        e.ok("POST", LIFT, Some(by_name.clone())).await;
        let later = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
        release.send(()).unwrap();
        later["uid"].as_str().unwrap().to_owned()
    };
    let resume = e.call("POST", LIFT, Some(by_name.clone()));
    let ((s, v), later) = tokio::join!(resume, meanwhile);
    let why = v["error"]["message"].as_str().unwrap_or("-");
    assert!(s == 400 && why.contains(&later), "{s} {v}");
    assert_eq!(e.items(SUSPENSIONS).await[0]["uid"], json!(later));
    e.store.shutdown().await.unwrap();
}

/// Of two suspensions of one object at the same time, one is made. The other answers it when it asked for
/// the same, and is refused with its id when not, also when it had seen none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_suspensions_at_once_make_one() {
    for same in [true, false] {
        let e = Env::new().await;
        let mut other = asked(true);
        if !same {
            other["reason"] = json!("spam");
        }
        let (reached, release) = e.store.pause_after_next_get(web_suspension());
        let first = async {
            reached.await.unwrap();
            let made = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
            release.send(()).unwrap();
            made
        };
        let ((s, v), made) = tokio::join!(e.call("POST", SUSPENSIONS, Some(other)), first);
        if same {
            assert_eq!((s, &v), (200, &made));
        } else {
            let why = v["error"]["message"].as_str().unwrap();
            let id = made["uid"].as_str().unwrap();
            assert!(s == 409 && why.contains(id), "{s} {why}");
        }
        assert_eq!(e.items(SUSPENSIONS).await[0]["uid"], made["uid"]);
        e.store.shutdown().await.unwrap();
    }
}

/// Each suspension of a page has its own note: the notes are read together, in an order that is not the
/// page's; one without a note, or with one that cannot be read, has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_gives_each_suspension_its_note() {
    let e = Env::new().await;
    let mut damaged = String::new();
    for project in ["web", "none", "db", "bad", "a"] {
        if project != "web" {
            testing::write_project(&e.store, "acme", project).await;
        }
        let mut body = asked(true);
        body["project"] = json!(project);
        if project != "none" {
            body["note"] = json!(format!("note of {project}"));
        }
        let made = e.ok("POST", SUSPENSIONS, Some(body)).await;
        if project == "bad" {
            damaged = made["uid"].as_str().unwrap().to_owned();
        }
    }
    e.put(holds::note_key(&damaged).unwrap(), "no note").await;
    let items = e.items(SUSPENSIONS).await;
    let found: Vec<_> = items
        .iter()
        .map(|f| (f["project"].as_str().unwrap(), f["note"].as_str()))
        .collect();
    let want = [
        ("a", Some("note of a")),
        ("bad", None),
        ("db", Some("note of db")),
        ("none", None),
        ("web", Some("note of web")),
    ];
    assert_eq!(found, want);
    e.store.shutdown().await.unwrap();
}

/// A suspension made after a delete looked for one, and before its mark, refuses the mark: the project
/// never says that it is being deleted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_refuses_the_delete_s_mark() {
    let e = Env::new().await;
    let web = e.ok("GET", WEB, None).await;
    let uri = format!("{WEB}?uid={}", web["metadata"]["uid"].as_str().unwrap());
    let (reached, release) = e.store.pause_after_next_get(web_suspension());
    let suspension = async {
        reached.await.unwrap();
        e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
        let state = e.store.get(&web_state()).await.unwrap();
        release.send(()).unwrap();
        state
    };
    let ((s, v), state) = tokio::join!(e.call("DELETE", &uri, None), suspension);
    let why = v["error"]["message"].as_str().unwrap();
    assert!(s == 403 && why.contains("is suspended"), "{s} {why}");
    assert_eq!(e.store.get(&web_state()).await.unwrap(), state);
    e.store.shutdown().await.unwrap();
}

/// A resume ends the suspension that it read, not one made in between by its name; and a change of the
/// project meanwhile does not stop it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resume_ends_the_suspension_it_names() {
    let e = Env::new().await;
    let made = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
    let uri = format!("{SUSPENSIONS}/{}:resume", made["uid"].as_str().unwrap());
    let why = json!({"reason": "paid"});
    let state = e.store.get(&web_state()).await.unwrap().unwrap().value;
    // The state key moved between the resume's read of it and its write: the resume is tried again.
    let (reached, release) = e.store.pause_after_next_get(web_state());
    let meanwhile = async {
        reached.await.unwrap();
        e.put(web_state(), state).await;
        release.send(()).unwrap();
    };
    let ((s, v), ()) = tokio::join!(e.call("POST", &uri, Some(why.clone())), meanwhile);
    assert_eq!(s, 200, "{v}");

    // Resumed and made again after the suspension ends read it, and before its write: the later one stays.
    let made = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
    let uri = format!("{SUSPENSIONS}/{}:resume", made["uid"].as_str().unwrap());
    let (reached, release) = e.store.pause_next_get(web_state());
    let meanwhile = async {
        reached.await.unwrap();
        e.ok("POST", &uri, Some(why.clone())).await;
        let later = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
        release.send(()).unwrap();
        later
    };
    let ((s, v), later) = tokio::join!(e.call("POST", &uri, Some(why.clone())), meanwhile);
    assert_eq!(s, 404, "{v}");
    let there = e.items(SUSPENSIONS).await;
    assert_eq!((there.len(), &there[0]["uid"]), (1, &later["uid"]));
    e.store.shutdown().await.unwrap();
}

/// A suspension says which of its instances their nodes have not reported stopped, and on which nodes;
/// one on no node says itself, to its owner, why it does not start, until the suspension ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_says_what_may_still_run() {
    let e = Env::new().await;
    testing::write_project(&e.store, "acme", "db").await;
    let instance = |project: &str, name: &str, power: &str, status: Value| {
        let of = key(
            "compute",
            &format!("orgs/acme/projects/{project}/instances/{name}"),
        );
        let scope = json!({"kind": "project", "org": "acme", "project": project});
        let value = json!({
            "metadata": {"name": name, "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
            "spec": {"vcpus": 1, "memory_mib": 64, "power_state": power}, "status": status,
        });
        e.put(of, value.to_string())
    };
    let on =
        |node: &str, phase: &str| json!({"node": node, "node_uid": Uuid::now_v7(), "phase": phase});
    instance("web", "waits", "running", json!({})).await;
    instance("web", "unwanted", "stopped", json!({})).await;
    instance("web", "runs", "running", on("n2", "running")).await;
    instance("web", "fails", "running", on("n1", "failed")).await;
    instance("web", "stopped", "running", on("n3", "stopped")).await;
    instance("db", "other", "running", on("n4", "running")).await;
    let damaged = key("compute", "orgs/acme/projects/db/instances/damaged");
    e.put(damaged, "no record").await;

    let message = async |name: &str| {
        let one = format!("{WEB}/instances/{name}");
        let one = e.ok("GET", &one, None).await["status"]["message"].clone();
        let all = e.items(&format!("{WEB}/instances")).await;
        let listed = all.iter().find(|i| i["metadata"]["name"] == name).unwrap();
        assert_eq!(listed["status"]["message"], one, "{name}");
        one
    };
    assert_eq!(message("waits").await, Value::Null);
    let why = "not started: the project or organization is suspended by the platform's operator";
    for (project, want) in [
        (
            true,
            json!({"total": 5, "not_placed": 2, "reported_stopped": 1,
            "not_reported_stopped": 2, "nodes": ["n1", "n2"]}),
        ),
        (
            false,
            json!({"total": 7, "not_placed": 2, "reported_stopped": 1,
            "not_reported_stopped": 4, "nodes": ["n1", "n2", "n4"]}),
        ),
    ] {
        let made = e.ok("POST", SUSPENSIONS, Some(asked(project))).await;
        assert_eq!(made["instances"], want);
        assert_eq!(message("waits").await, why);
        // A change of it is refused, also one that changes nothing.
        let uri = format!("{WEB}/instances/waits");
        let read = e.ok("GET", &uri, None).await;
        assert_eq!(read["status"]["message"], why);
        let labels = json!({"labels": {"project": project.to_string()}});
        for change in [&read, &labels] {
            let (s, v) = e.call("PATCH", &uri, Some(change.clone())).await;
            let reason = &v["error"]["details"][0]["reason"];
            assert_eq!((s, reason), (403, &json!("SUSPENDED")), "{v}");
        }
        assert_eq!(message("unwanted").await, Value::Null);
        assert_eq!(message("runs").await, Value::Null);
        // One of changes alone keeps nothing from starting.
        let one = format!("{SUSPENSIONS}/{}", made["uid"].as_str().unwrap());
        for (level, says) in [("changes", Value::Null), ("stopped", json!(why))] {
            let to = json!({"level": level, "reason": "x"});
            let changed = e.ok("PATCH", &one, Some(to)).await;
            assert_eq!(changed["instances"], want, "the counts are there");
            assert_eq!(message("waits").await, says, "{level}");
        }
        let resume = format!("{SUSPENSIONS}/{}:resume", made["uid"].as_str().unwrap());
        e.ok("POST", &resume, Some(json!({"reason": "x"}))).await;
        assert_eq!(message("waits").await, Value::Null);
        let (s, v) = e.call("PATCH", &uri, Some(read)).await;
        let said = v["error"]["message"].as_str().unwrap();
        assert!(
            s == 400 && said.starts_with("status is not what the object has now"),
            "{s} {said}"
        );
        // Sent back as it is read now, it is taken, and so is what a change answers.
        let now = e.ok("GET", &uri, None).await;
        e.ok("PATCH", &uri, Some(now)).await;
        let answered = e.ok("PATCH", &uri, Some(labels)).await;
        e.ok("PATCH", &uri, Some(answered)).await;
    }
    e.store.shutdown().await.unwrap();
}

/// A change of an instance that waits is made before the suspension is read for its answer: when that
/// cannot be read, it is answered as made, and without the older message that is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_is_answered_when_the_suspension_cannot_be_read_after_it() {
    let e = Env::new().await;
    let scope = json!({"kind": "project", "org": "acme", "project": "web"});
    let stored = json!({
        "metadata": {"name": "vm", "scope": scope, "uid": Uuid::now_v7(), "generation": 1},
        "spec": {"vcpus": 1, "memory_mib": 64}, "status": {"message": "older"},
    });
    let vm = key("compute", "orgs/acme/projects/web/instances/vm");
    e.put(vm.clone(), stored.to_string()).await;
    let uri = format!("{WEB}/instances/vm");
    let read = e.ok("GET", &uri, None).await;
    assert_eq!(read["status"]["message"], "older");
    let (reached, release) = e.store.pause_next_get(holds::org_key(&n("acme")).unwrap());
    let meanwhile = async {
        reached.await.unwrap();
        let made = e.store.get(&vm).await.unwrap().unwrap().value;
        let made: Value = serde_json::from_slice(&made).unwrap();
        assert_eq!(made["metadata"]["labels"], json!({"a": "1"}));
        e.store.shutdown().await.unwrap();
        release.send(()).unwrap();
    };
    let labels = json!({"labels": {"a": "1"}});
    let ((s, v), ()) = tokio::join!(e.call("PATCH", &uri, Some(labels)), meanwhile);
    assert_eq!(
        (s, &v["metadata"]["labels"]["a"]),
        (200, &json!("1")),
        "{v}"
    );
    assert_eq!(v["status"]["message"], Value::Null);
}

/// There are at most 6,000 suspensions: what a node is told of them has room for no more. The refusal
/// says to suspend the organization; one that is there is still answered, and a resume makes room.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_suspension_more_than_the_most_is_refused() {
    let e = Env::new().await;
    let first = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
    let left: Vec<_> = (1..MAX_SUSPENSIONS)
        .map(|i| holds::org_key(&n(&format!("o{i}"))).unwrap())
        .collect();
    for some in left.chunks(64) {
        let mut puts = tokio::task::JoinSet::new();
        for key in some.iter().cloned() {
            let store = e.store.clone();
            puts.spawn(async move { store.put(key, b"{}".to_vec(), Precondition::None).await });
        }
        while let Some(put) = puts.join_next().await {
            put.unwrap().unwrap();
        }
    }
    let (s, why) = e.refused(SUSPENSIONS, asked(false)).await;
    assert!(
        s == 400 && why.contains("suspend an organization"),
        "{s} {why}"
    );
    assert_eq!(e.ok("POST", SUSPENSIONS, Some(asked(true))).await, first);
    let (mut seen, mut token) = (0, String::new());
    loop {
        let page = format!("{SUSPENSIONS}?page_size=1000{token}");
        let page = e.ok("GET", &page, None).await;
        seen += page["items"].as_array().unwrap().len();
        let Some(next) = page["next_page_token"].as_str() else {
            break;
        };
        token = format!("&page_token={next}");
    }
    assert_eq!(seen, MAX_SUSPENSIONS);
    // `{}` is no suspension's record: it is resumed by the name.
    let resume = json!({"organization": "o1", "reason": "x"});
    e.ok("POST", LIFT, Some(resume)).await;
    e.ok("POST", SUSPENSIONS, Some(asked(false))).await;
    e.store.shutdown().await.unwrap();
}

/// What was suspended and resumed, and the notes on it, go with the organization, its projects' too, and
/// stay until then; another organization's stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lifted_suspensions_go_with_the_organization() {
    let e = Env::new().await;
    testing::write_project(&e.store, "other", "web").await;
    // More than one page of the clear.
    for (org, project) in [("other", true), ("acme", false)]
        .into_iter()
        .chain([("acme", true); 10])
    {
        let mut body = asked(project);
        body["organization"] = json!(org);
        body["note"] = json!("ticket");
        let made = e.ok("POST", SUSPENSIONS, Some(body)).await;
        let resume = format!("{SUSPENSIONS}/{}:resume", made["uid"].as_str().unwrap());
        e.ok("POST", &resume, Some(json!({"reason": "x"}))).await;
    }
    let web = e.ok("GET", WEB, None).await;
    let uri = format!("{WEB}?uid={}", web["metadata"]["uid"].as_str().unwrap());
    e.ok("DELETE", &uri, None).await;
    assert_eq!(e.keys("holds", &["ended", "orgs", "acme"]).await.len(), 11);
    e.ok("DELETE", ORG, None).await;
    let left = e.keys("holds", &[]).await;
    assert!(left.len() == 1 && left[0].starts_with("holds/ended/orgs/other/"));
    assert_eq!(e.keys("platform", &["holdnotes"]).await.len(), 1);
    e.store.shutdown().await.unwrap();
}

/// A change of a suspension says who made it, when, why and what it changed, to the operator alone; the
/// customer reads what the suspension says now, and the reason it was made for. One that changes nothing
/// writes nothing. Its history goes with it when it is resumed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_is_changed() {
    let e = Env::new().await;
    let mut body = asked(true);
    body["note"] = json!("ticket 4711");
    let made = e.ok("POST", SUSPENSIONS, Some(body)).await;
    assert_eq!(made["deletes"], "refused");
    let one = format!("{SUSPENSIONS}/{}", made["uid"].as_str().unwrap());
    let to = |deletes: &str, etag: Option<&Value>| {
        let mut body = json!({"deletes": deletes, "reason": "ticket 4712"});
        if let Some(etag) = etag {
            body["etag"] = etag.clone();
        }
        Some(body)
    };
    let changed = e
        .ok("PATCH", &one, to("allowed", Some(&made["etag"])))
        .await;
    let mut want = made.clone();
    let mut change = json!({"by": "admin:test", "reason": "ticket 4712",
        "from": {"level": "stopped", "deletes": "refused"},
        "to": {"level": "stopped", "deletes": "allowed"}});
    change["time"] = changed["changes"][0]["time"].clone();
    want["deletes"] = json!("allowed");
    want["changes"] = json!([change]);
    want["etag"] = changed["etag"].clone();
    want["enforced"] = json!(torngat_api::suspension::ENFORCED_BUT_DELETES);
    assert_eq!(changed, want);
    assert_ne!(changed["etag"], made["etag"]);
    assert_eq!(e.ok("GET", &one, None).await, changed);
    let theirs = e.items(OF_ACME).await;
    assert_eq!(
        (&theirs[0]["deletes"], &theirs[0]["reason"]),
        (&json!("allowed"), &json!("unpaid"))
    );
    // `ticket`: of the note and of the change's reason.
    for hidden in ["ticket", "admin", "etag"] {
        assert!(!theirs[0].to_string().contains(hidden), "{theirs:?}");
    }

    // Nothing to change, an old etag, no such suspension, no reason.
    let before = e.store.export().await.unwrap();
    assert_eq!(e.ok("PATCH", &one, to("allowed", None)).await, changed);
    let unknown = format!("{SUSPENSIONS}/{}", Uuid::now_v7());
    for (uri, body, want) in [
        (&one, to("refused", Some(&made["etag"])), 409),
        (&one, to("refused", Some(&json!("x"))), 400),
        (&one, Some(json!({"deletes": "refused"})), 400),
        (&one, Some(json!({"reason": "x"})), 400),
        (&one, Some(json!({"level": "network", "reason": "x"})), 400),
        (&unknown, to("refused", None), 404),
    ] {
        let (s, v) = e.call("PATCH", uri, body).await;
        assert_eq!(s, want, "{v}");
    }
    assert_eq!(e.store.export().await.unwrap(), before);

    let back = e.ok("PATCH", &one, to("refused", None)).await;
    assert_eq!(back["changes"].as_array().unwrap().len(), 2);
    assert_eq!(back["changes"][0], change);
    let resume = format!("{one}:resume");
    let resumed = e.ok("POST", &resume, Some(json!({"reason": "x"}))).await;
    assert_eq!(
        (&resumed["changes"], &resumed["etag"]),
        (&back["changes"], &Value::Null)
    );
    assert_eq!(
        e.items(&format!("{SUSPENSIONS}?state=resumed")).await,
        [resumed]
    );
    assert_eq!(e.call("PATCH", &one, to("allowed", None)).await.0, 404);

    // One can be made so.
    let mut body = asked(true);
    body["deletes"] = json!("allowed");
    let made = e.ok("POST", SUSPENSIONS, Some(body.clone())).await;
    assert_eq!(made["deletes"], "allowed");
    assert_eq!(e.ok("POST", SUSPENSIONS, Some(body)).await, made);
    e.store.shutdown().await.unwrap();
}

/// A suspension whose record has no room for another change, by their number or by the length of their
/// reasons, is not loosened, and can always be made to refuse deletes again: they are refused from
/// then on, and it can be resumed. Only its history lacks that change.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_can_always_be_made_stricter() {
    let network = format!("{WEB}/networks/none");
    // Of the long ones 14 fit, an even number: the suspension allows deletes when it is full.
    for (reason, most) in [("x".to_owned(), true), ("r".repeat(460), false)] {
        let e = Env::new().await;
        let mut body = asked(true);
        body["deletes"] = json!("allowed");
        let made = e.ok("POST", SUSPENSIONS, Some(body)).await;
        let one = format!("{SUSPENSIONS}/{}", made["uid"].as_str().unwrap());
        let to = |deletes| Some(json!({"deletes": deletes, "reason": reason}));
        let mut entries = 0;
        let full = loop {
            assert_eq!(e.call("DELETE", &network, None).await.0, 404);
            let strict = e.ok("PATCH", &one, to("refused")).await;
            assert_eq!(strict["deletes"], "refused");
            assert_eq!(e.call("DELETE", &network, None).await.0, 403);
            if strict["changes"].as_array().unwrap().len() == entries {
                break strict;
            }
            e.ok("PATCH", &one, to("allowed")).await;
            entries += 2;
        };
        assert!(entries > 2 && (entries == holds::MAX_CHANGES) == most);
        assert_eq!(e.call("PATCH", &one, to("allowed")).await.0, 400);
        let resume = format!("{one}:resume");
        let resumed = e.ok("POST", &resume, Some(json!({"reason": reason}))).await;
        assert_eq!(resumed["changes"], full["changes"]);
        assert_eq!(
            e.items(&format!("{SUSPENSIONS}?state=resumed")).await,
            [resumed]
        );
        e.store.shutdown().await.unwrap();
    }
}

/// A suspension is loosened only as often as its resume still has room for its history, and only while what
/// it is on is the object it was made for. It can always be resumed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_that_cannot_be_changed_is_lifted() {
    let e = Env::new().await;
    let made = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
    let one = format!("{SUSPENSIONS}/{}", made["uid"].as_str().unwrap());
    let to = |i: usize| {
        let deletes = ["allowed", "refused"][i % 2];
        Some(json!({"deletes": deletes, "reason": "x"}))
    };
    for i in 0..holds::MAX_CHANGES {
        e.ok("PATCH", &one, to(i)).await;
    }
    let before = e.store.export().await.unwrap();
    let (s, v) = e.call("PATCH", &one, to(0)).await;
    let why = v["error"]["message"].as_str().unwrap();
    assert!(
        s == 400 && why.contains("its instances start in between"),
        "{s} {why}"
    );
    assert_eq!(e.store.export().await.unwrap(), before);
    let resume = format!("{one}:resume");
    let resumed = e.ok("POST", &resume, Some(json!({"reason": "x"}))).await;
    assert_eq!(
        resumed["changes"].as_array().unwrap().len(),
        holds::MAX_CHANGES
    );
    assert_eq!(
        e.items(&format!("{SUSPENSIONS}?state=resumed")).await,
        [resumed]
    );

    let made = e.ok("POST", SUSPENSIONS, Some(asked(true))).await;
    let one = format!("{SUSPENSIONS}/{}", made["uid"].as_str().unwrap());
    let state = State::Active;
    let uid = Uuid::now_v7();
    e.put(web_state(), StateKey { uid, state }.encode().unwrap())
        .await;
    let (s, v) = e.call("PATCH", &one, to(0)).await;
    let why = v["error"]["message"].as_str().unwrap();
    assert!(s == 400 && why.contains("another object"), "{s} {why}");
    let resume = format!("{one}:resume");
    e.ok("POST", &resume, Some(json!({"reason": "x"}))).await;
    e.store.shutdown().await.unwrap();
}

/// The level is changed alone, the deletes alone, or both, and what is left out stays. A suspension that
/// has no room for another change is made to stop all the same, and not to loosen, also when it is
/// stricter in the rest. One made at a level is not made again at another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_suspension_s_level_is_changed() {
    let e = Env::new().await;
    let mut body = asked(true);
    body["level"] = json!("changes");
    let made = e.ok("POST", SUSPENSIONS, Some(body.clone())).await;
    let says = |v: &Value| (v["level"].clone(), v["deletes"].clone());
    let terms = |level: &str, deletes: &str| (json!(level), json!(deletes));
    assert_eq!(says(&made), terms("changes", "refused"));
    let runs = torngat_api::suspension::INSTANCES_RUN;
    assert_eq!(made["enforced"][0], runs);
    assert_eq!(e.items(OF_ACME).await[0]["enforced"][0], runs);
    assert_eq!(e.ok("POST", SUSPENSIONS, Some(body)).await, made);
    assert_eq!(e.call("POST", SUSPENSIONS, Some(asked(true))).await.0, 409);

    let one = format!("{SUSPENSIONS}/{}", made["uid"].as_str().unwrap());
    let to = |mut what: Value| {
        what["reason"] = json!("x");
        Some(what)
    };
    let mut now = made;
    for (what, want) in [
        (json!({"deletes": "allowed"}), terms("changes", "allowed")),
        (
            json!({"level": "stopped", "deletes": "refused"}),
            terms("stopped", "refused"),
        ),
        (json!({"deletes": "allowed"}), terms("stopped", "allowed")),
        (
            json!({"level": "changes", "deletes": "refused"}),
            terms("changes", "refused"),
        ),
    ] {
        let changed = e.ok("PATCH", &one, to(what)).await;
        assert_eq!(says(&changed), want);
        let last = changed["changes"].as_array().unwrap().last().unwrap();
        assert_eq!((says(&last["from"]), says(&last["to"])), (says(&now), want));
        now = changed;
    }

    // Then the level alone, until it is full: at `changes`, as 12 changes were left.
    let entries = |v: &Value| v["changes"].as_array().unwrap().len();
    while entries(&now) < holds::MAX_CHANGES {
        let level = ["stopped", "changes"][usize::from(now["level"] == "stopped")];
        now = e.ok("PATCH", &one, to(json!({"level": level}))).await;
    }
    assert_eq!(says(&now), terms("changes", "refused"));
    for loosens in [
        json!({"deletes": "allowed"}),
        json!({"level": "stopped", "deletes": "allowed"}),
    ] {
        let (s, v) = e.call("PATCH", &one, to(loosens)).await;
        assert_eq!(s, 400, "{v}");
    }
    let stopped = e.ok("PATCH", &one, to(json!({"level": "stopped"}))).await;
    assert_eq!(says(&stopped), terms("stopped", "refused"));
    assert_eq!(stopped["changes"], now["changes"]);
    let back = to(json!({"level": "changes"}));
    assert_eq!(e.call("PATCH", &one, back).await.0, 400);
    e.store.shutdown().await.unwrap();
}

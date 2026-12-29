//! Organizations and projects through the API, against a real single-node store (#555).

#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use axum::Router;
use axum::body::Body;
use axum::http::Request;
use http_body_util::BodyExt;
use serde_json::{Value, json};
use tempfile::TempDir;
use torngat_api::tenancy::{State, StateKey};
use torngat_apiserver::testing;
use torngat_store::{Key, Precondition, Prefix, Store};
use tower::ServiceExt;

const ORGS: &str = "/v1/platform/organizations";
const ACME: &str = "/v1/orgs/acme";
const PROJECTS: &str = "/v1/orgs/acme/projects";
const WEB: &str = "/v1/orgs/acme/projects/web";

struct Env {
    app: Router,
    store: Store,
    _dir: TempDir,
}

impl Env {
    async fn new() -> Self {
        let dir = TempDir::new().unwrap();
        let store = testing::open_store(dir.path()).await;
        let app = testing::both_sides(testing::state(&store, dir.path()));
        Self {
            app,
            store,
            _dir: dir,
        }
    }

    /// The status code and the body of the answer.
    async fn call(&self, method: &str, uri: &str, body: Option<Value>) -> (u16, Value) {
        let req = Request::builder()
            .method(method)
            .uri(uri)
            .extension(testing::admin())
            .header("content-type", "application/json")
            .body(body.map_or_else(Body::empty, |b| Body::from(b.to_string())))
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

    async fn get(&self, uri: &str) -> Value {
        self.ok("GET", uri, None).await
    }

    async fn post(&self, uri: &str) -> Value {
        self.ok("POST", uri, Some(json!({"spec": {}}))).await
    }

    /// The code, status and message of a refusal.
    async fn refused(&self, method: &str, uri: &str, body: Value) -> (u16, String, String) {
        let (s, v) = self.call(method, uri, Some(body)).await;
        assert_ne!(s, 200, "{method} {uri}: {v}");
        let text = |k: &str| v["error"][k].as_str().unwrap().to_owned();
        (s, text("status"), text("message"))
    }

    async fn put(&self, segs: &[&str], value: impl Into<Vec<u8>>) {
        let key = Key::new("tenancy", segs.iter().copied()).unwrap();
        let put = self.store.put(key, value.into(), Precondition::None);
        put.await.unwrap();
    }

    /// Every key of the keyspace with its revision and value.
    async fn stored(&self) -> Vec<(String, u64, String)> {
        let all = Prefix::new("tenancy", []).unwrap();
        let rows = self.store.list(&all, None, 1000).await.unwrap();
        rows.into_iter()
            .map(|(k, v)| {
                let value = String::from_utf8(v.value).unwrap();
                (k.as_str().to_owned(), v.revision, value)
            })
            .collect()
    }
}

fn state(uid: &Value, state: State) -> Vec<u8> {
    let uid = uid.as_str().unwrap().parse().unwrap();
    StateKey { uid, state }.encode().unwrap()
}

fn now() -> time::OffsetDateTime {
    time::OffsetDateTime::now_utc()
}

/// An organization and a project are made, read, listed and changed. The uid, the status and the
/// times are the server's, whatever the request says of them, and every answer has the phase; an
/// organization answers the same under both of its paths, but for its cell, which is the operator's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_and_a_project_are_made_read_listed_and_changed() {
    let e = Env::new().await;
    let sent = "00000000-0000-7000-8000-000000000001";
    let body = json!({
        "labels": {"tier": "gold"},
        "spec": {"display_name": "Acme Inc.", "description": "since 1949"},
    });
    let metadata = json!({"uid": sent, "name": "other", "generation": 9,
                          "create_time": "2020-01-01T00:00:00Z"});
    let status = json!({"phase": "deleting", "ancestors": ["x"]});
    for (create, paths, list) in [
        (
            format!("{ORGS}?organization_id=acme"),
            vec![ACME.to_owned(), format!("{ORGS}/acme")],
            ORGS,
        ),
        (
            format!("{PROJECTS}?project_id=web"),
            vec![WEB.to_owned()],
            PROJECTS,
        ),
    ] {
        for (field, value) in [("metadata", &metadata), ("status", &status)] {
            let mut forged = body.clone();
            forged[field] = value.clone();
            let (s, status, _) = e.refused("POST", &create, forged).await;
            assert_eq!((s, status.as_str()), (400, "INVALID_ARGUMENT"));
        }
        let made = e.ok("POST", &create, Some(body.clone())).await;
        let meta = &made["metadata"];
        assert_ne!(meta["uid"], sent);
        assert_ne!(meta["name"], "other");
        assert_eq!(meta["generation"], 1);
        assert_eq!(meta["labels"], json!({"tier": "gold"}));
        assert!(meta["create_time"].as_str().unwrap() > "2026", "{made}");
        assert_eq!(made["spec"]["display_name"], "Acme Inc.");
        assert_eq!(made["status"], json!({"phase": "active"}), "{create}");

        // A get says that no folder is above a project; an organization has no such field.
        let project = list == PROJECTS;
        let shown = |v: &Value| {
            let mut want = v.clone();
            if project {
                want["status"]["ancestors"] = json!([]);
            }
            want
        };
        for path in &paths {
            let mut want = shown(&made);
            if path == ACME {
                let cell = want["metadata"].as_object_mut().unwrap().remove("cell");
                assert_eq!(cell, Some(json!("c0")));
            }
            assert_eq!(e.get(path).await, want, "{path}");
        }
        assert_eq!(e.get(list).await, json!({"items": [made]}));

        let change = json!({
            "etag": meta["etag"],
            "spec": {"display_name": "Acme", "description": ""},
        });
        for (field, value) in [
            ("metadata", json!({"uid": sent})),
            ("status", json!({"phase": "deleting"})),
        ] {
            let mut forged = change.clone();
            forged[field] = value;
            let (s, status, _) = e.refused("PATCH", &paths[0], forged).await;
            assert_eq!((s, status.as_str()), (400, "INVALID_ARGUMENT"));
        }
        let changed = e.ok("PATCH", &paths[0], Some(change.clone())).await;
        assert_eq!(changed["metadata"]["uid"], meta["uid"]);
        assert_eq!(changed["metadata"]["generation"], 2);
        assert_eq!(changed["spec"]["display_name"], "Acme");
        assert_eq!(changed["status"], json!({"phase": "active"}));
        assert_eq!(e.get(&paths[0]).await, shown(&changed));
        // The same change again: its etag is of the object before it.
        let (s, status, _) = e.refused("PATCH", &paths[0], change).await;
        assert_eq!((s, status.as_str()), (409, "ABORTED"));
        // A change that changes nothing is answered as any.
        let same = json!({"spec": changed["spec"]});
        assert_eq!(e.ok("PATCH", &paths[0], Some(same)).await, changed);
    }
    e.store.shutdown().await.unwrap();
}

/// A create writes the record, without a status, and the state key, in one write; a change of an
/// organization leaves the state key at its revision, and one of a project, whose record is read for
/// each decision about it, writes it again as it is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_writes_the_record_and_the_state_key_in_one_write() {
    let e = Env::new().await;
    let id = uuid::Uuid::now_v7();
    let asked = json!({"labels": {"a": "b"}, "spec": {"display_name": "Acme"}});
    let new_org = format!("{ORGS}?organization_id=acme&request_id={id}");
    let org = e.ok("POST", &new_org, Some(asked)).await;
    let web = e.post(&format!("{PROJECTS}?project_id=web")).await;
    let rows = e.stored().await;
    let find = |key: &str| {
        let row = rows.iter().find(|(k, ..)| k == key);
        row.unwrap_or_else(|| panic!("no {key} in {rows:?}"))
            .clone()
    };
    let uid = |o: &Value| o["metadata"]["uid"].as_str().unwrap().to_owned();
    let active = |o: &Value| format!(r#"{{"v":1,"uid":"{}"}}"#, uid(o));
    let org_state = find("tenancy/state/organizations/acme");
    let web_state = find("tenancy/state/orgs/acme/projects/web");
    let request = find(&format!("tenancy/requests/organizations/{id}"));
    assert_eq!(org_state.2, active(&org));
    assert_eq!(web_state.2, active(&web));
    let want = format!(
        r#"{{"v":1,"org":"acme","uid":"{}","spec":{{"display_name":"Acme","description":""}},"labels":{{"a":"b"}}}}"#,
        uid(&org)
    );
    assert_eq!(request.2, want);
    let org_record = find("tenancy/organizations/acme");
    let web_record = find("tenancy/orgs/acme/projects/web");
    assert_eq!(rows.len(), 5, "{rows:?}");
    // One write each.
    assert_eq!((org_state.1, request.1), (org_record.1, org_record.1));
    assert_eq!(web_state.1, web_record.1);
    for record in [org_record, web_record] {
        let v: Value = serde_json::from_str(&record.2).unwrap();
        assert_eq!(v["status"], json!({}), "{v}");
    }
    for path in [ACME, WEB] {
        let change = json!({"labels": {"a": "b"}, "spec": {"display_name": "x"}});
        e.ok("PATCH", path, Some(change)).await;
    }
    let after = e.stored().await;
    assert!(after.contains(&org_state), "{after:?}");
    let web_after = after.iter().find(|(k, ..)| *k == web_state.0).unwrap();
    assert_eq!((&web_after.0, &web_after.2), (&web_state.0, &web_state.2));
    assert!(web_after.1 > web_state.1, "{after:?}");
    e.store.shutdown().await.unwrap();
}

/// A create sent again with its request id makes nothing twice and answers the organization the
/// first one made, as it is now; the id takes no other name. Without an id, or with another one,
/// the name is taken; a create that was refused has not used its id.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_organization_s_create_is_repeated_safely() {
    let e = Env::new().await;
    let url = |org: &str, id: uuid::Uuid| format!("{ORGS}?organization_id={org}&request_id={id}");
    let id = uuid::Uuid::now_v7();
    // At once, as a program that did not wait for its first answer. A field left out is the same
    // request as its default.
    let empty = || json!({"spec": {}});
    let whole = || json!({"labels": {}, "spec": {"display_name": "", "description": ""}});
    let create = async |body| e.ok("POST", &url("acme", id), Some(body)).await;
    let many = (0..8).map(|i| {
        let body = if i % 2 == 0 { empty() } else { whole() };
        async { create(body).await["metadata"]["uid"].clone() }
    });
    let uids = futures_util::future::join_all(many).await;
    assert!(uids.iter().all(|u| *u == uids[0]), "{uids:?}");
    let changed = json!({"spec": {"display_name": "Acme"}});
    let changed = e.ok("PATCH", ACME, Some(changed)).await;
    // Compared with what was asked, not with the organization as it is now.
    let mut shown = e.get(&format!("{ORGS}/acme")).await;
    assert_eq!(create(empty()).await, shown);
    // The answer to the organization's own is the operator's without the cell.
    let cell = shown["metadata"].as_object_mut().unwrap().remove("cell");
    assert_eq!(cell, Some(json!("c0")));
    assert_eq!(shown, changed);
    let before = e.stored().await;
    let mut taken = Vec::new();
    for (org, body) in [
        ("other", empty()),
        ("acme", json!({"spec": {"display_name": "Acme"}})),
        ("acme", json!({"spec": {"description": "x"}})),
        ("acme", json!({"labels": {"a": "b"}, "spec": {}})),
    ] {
        let (s, v) = e.call("POST", &url(org, id), Some(body.clone())).await;
        let refusal = json!({"code": 400, "status": "INVALID_ARGUMENT",
            "message": "request_id was already used for a different request"});
        if s != 400 || v["error"] != refusal {
            taken.push(format!("{org} {body}: {s} {v}"));
        }
    }
    assert_eq!(taken, Vec::<String>::new());
    assert_eq!(e.stored().await, before);
    let second = uuid::Uuid::now_v7();
    for url in [format!("{ORGS}?organization_id=acme"), url("acme", second)] {
        let (s, status, message) = e.refused("POST", &url, empty()).await;
        assert_eq!((s, status.as_str()), (409, "ALREADY_EXISTS"));
        assert_eq!(message, "orgs/acme already exists");
    }
    e.post(&url("other", second)).await;

    // The organization is gone: the repeat does not make it again, nor answer another one.
    let gone = state(&uids[0], State::Gone(now()));
    e.put(&["state", "organizations", "acme"], gone).await;
    let key = Key::new("tenancy", ["organizations", "acme"]).unwrap();
    e.store.delete(key, Precondition::None).await.unwrap();
    let (s, status, _) = e.refused("POST", &url("acme", id), empty()).await;
    assert_eq!((s, status.as_str()), (404, "NOT_FOUND"));
    let mut another = changed;
    another["metadata"]["uid"] = json!(uuid::Uuid::now_v7());
    let active = state(&another["metadata"]["uid"], State::Active);
    e.put(&["state", "organizations", "acme"], active).await;
    e.put(&["organizations", "acme"], another.to_string()).await;
    let (s, status, _) = e.refused("POST", &url("acme", id), empty()).await;
    assert_eq!((s, status.as_str()), (404, "NOT_FOUND"));
    e.store.shutdown().await.unwrap();
}

/// Each object of a list has its uid and its phase, through every page, also with the state keys
/// of organizations that are gone between them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_list_shows_each_uid() {
    let e = Env::new().await;
    let mut want = Vec::new();
    for n in ["a", "b", "c", "d", "e"] {
        let org = e.post(&format!("{ORGS}?organization_id={n}")).await;
        want.push((org["metadata"]["uid"].clone(), json!("active")));
    }
    // One read of state keys holds 100: these fill more than one before `b`.
    for i in 0..210 {
        let gone = state(&json!(uuid::Uuid::now_v7()), State::Gone(now()));
        e.put(&["state", "organizations", &format!("a{i}")], gone)
            .await;
    }
    let deleting = state(&want[3].0, State::Deleting(now()));
    e.put(&["state", "organizations", "d"], deleting).await;
    want[3].1 = json!("deleting");
    let web = e.post("/v1/orgs/b/projects?project_id=web").await;
    let api = e.post("/v1/orgs/b/projects?project_id=api").await;

    for size in [1, 2, 5, 1000] {
        let (mut got, mut token) = (Vec::new(), String::new());
        loop {
            let page = e.get(&format!("{ORGS}?page_size={size}{token}")).await;
            for o in page["items"].as_array().unwrap() {
                got.push((o["metadata"]["uid"].clone(), o["status"]["phase"].clone()));
                let deleted = o["metadata"]["delete_time"].is_string();
                assert_eq!(deleted, o["status"]["phase"] == "deleting", "{o}");
            }
            match page["next_page_token"].as_str() {
                Some(t) => token = format!("&page_token={t}"),
                None => break,
            }
        }
        assert_eq!(got, want, "{size} a page");
    }
    // Of one organization only, in the names' order; `ancestors` is not computed in a list.
    let list = e.get("/v1/orgs/b/projects").await;
    assert_eq!(list, json!({"items": [api, web]}));
    assert_eq!(
        e.get("/v1/orgs/a/projects").await,
        json!({"items": []}),
        "an organization with none"
    );
    e.store.shutdown().await.unwrap();
}

/// What a create and a change refuse: a name that is none or is reserved, a text over its bound,
/// a field they do not know, a missing spec, and a `parent` in the body alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_an_organization_and_a_project_refuse() {
    let e = Env::new().await;
    e.post(&format!("{ORGS}?organization_id=acme")).await;
    e.post(&format!("{PROJECTS}?project_id=web")).await;
    let before = e.stored().await;
    let refused = async |method: &str, uri: &str, body: Value, why: &str| {
        let (s, status, message) = e.refused(method, uri, body).await;
        let what = format!("{method} {uri}: {message}");
        assert_eq!((s, status.as_str()), (400, "INVALID_ARGUMENT"), "{what}");
        assert!(message.contains(why), "{what}");
    };
    let empty = || json!({"spec": {}});
    for name in ["platform", "system", "torngat", "default"] {
        let uri = format!("{ORGS}?organization_id={name}");
        refused("POST", &uri, empty(), "reserved").await;
    }
    for name in ["Acme", "a..b", "a%2Fb", "-a"] {
        let uri = format!("{ORGS}?organization_id={name}");
        refused("POST", &uri, empty(), "invalid organization name").await;
        let uri = format!("{PROJECTS}?project_id={name}");
        refused("POST", &uri, empty(), "invalid project name").await;
    }
    refused("POST", ORGS, empty(), "organization_id").await;
    let uri = format!("{ORGS}?organization_id=new&request_id=1");
    refused("POST", &uri, empty(), "request_id").await;

    let new_org = format!("{ORGS}?organization_id=new");
    let new_project = format!("{PROJECTS}?project_id=new");
    for (method, uri) in [
        ("POST", new_org.as_str()),
        ("POST", new_project.as_str()),
        ("PATCH", ACME),
        ("PATCH", WEB),
    ] {
        let long = json!({"spec": {"display_name": "a".repeat(129)}});
        refused(method, uri, long, "display_name").await;
        let long = json!({"spec": {"description": "a".repeat(257)}});
        refused(method, uri, long, "description").await;
        let unknown = json!({"spec": {"displayname": "x"}});
        refused(method, uri, unknown, "invalid request body").await;
    }
    refused("POST", &new_org, json!({}), "invalid request body").await;
    // An organization has no parent at all.
    let parent = || json!({"spec": {"parent": "eng"}});
    refused("PATCH", ACME, parent(), "invalid request body").await;
    refused(
        "POST",
        &new_project,
        parent(),
        "the folder that the new project is created in is named in the query, with ?parent=",
    )
    .await;
    refused("PATCH", WEB, parent(), ":move").await;
    assert_eq!(e.stored().await, before);
    // `null`, as an answer gives it, is no parent.
    let null = json!({"spec": {"parent": null}});
    e.ok("PATCH", WEB, Some(null.clone())).await;
    e.ok("POST", &new_project, Some(null)).await;
    e.store.shutdown().await.unwrap();
}

/// What is not there is `404`, also the projects of an organization that is not. One that is being
/// deleted can be read, takes no change and no project, and keeps its name; a gone one is `404`
/// and its name is never given again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_a_deleting_and_a_gone_object_are_told_apart() {
    let e = Env::new().await;
    let empty = || json!({"spec": {}});
    let new_org = format!("{ORGS}?organization_id=acme");
    let new_web = format!("{PROJECTS}?project_id=web");
    let answer = async |method: &str, uri: &str| {
        let (_, status, message) = e.refused(method, uri, empty()).await;
        format!("{status}: {message}")
    };
    let missing = "NOT_FOUND: orgs/acme not found";
    for (method, uri) in [
        ("GET", ACME),
        ("GET", PROJECTS),
        ("PATCH", ACME),
        ("POST", new_web.as_str()),
    ] {
        assert_eq!(answer(method, uri).await, missing, "{method} {uri}");
    }
    let org = e.post(&new_org).await["metadata"]["uid"].clone();
    let missing = "NOT_FOUND: orgs/acme/projects/web not found";
    for method in ["GET", "PATCH"] {
        assert_eq!(answer(method, WEB).await, missing);
    }
    let web = e.post(&new_web).await["metadata"]["uid"].clone();
    assert_eq!(
        answer("POST", &new_web).await,
        "ALREADY_EXISTS: orgs/acme/projects/web already exists"
    );

    let web_state = ["state", "orgs", "acme", "projects", "web"];
    e.put(&web_state, state(&web, State::Deleting(now()))).await;
    let read = e.get(WEB).await;
    assert_eq!(read["status"]["phase"], "deleting");
    assert!(read["metadata"]["delete_time"].is_string(), "{read}");
    assert_eq!(
        answer("PATCH", WEB).await,
        "FAILED_PRECONDITION: orgs/acme/projects/web is being deleted"
    );
    assert_eq!(
        answer("POST", &new_web).await,
        "ALREADY_EXISTS: orgs/acme/projects/web is being deleted: finish its delete first"
    );

    let org_state = ["state", "organizations", "acme"];
    e.put(&org_state, state(&org, State::Deleting(now()))).await;
    assert_eq!(e.get(ACME).await["status"]["phase"], "deleting");
    assert_eq!(e.get(PROJECTS).await["items"].as_array().unwrap().len(), 1);
    let deleting = "FAILED_PRECONDITION: orgs/acme is being deleted";
    let another = format!("{PROJECTS}?project_id=other");
    assert_eq!(answer("PATCH", ACME).await, deleting);
    assert_eq!(answer("POST", &another).await, deleting);
    assert_eq!(
        answer("POST", &new_org).await,
        "ALREADY_EXISTS: orgs/acme already exists"
    );

    // As the last step of its delete leaves it.
    e.put(&org_state, state(&org, State::Gone(now()))).await;
    let record = Key::new("tenancy", ["organizations", "acme"]).unwrap();
    e.store.delete(record, Precondition::None).await.unwrap();
    for (method, uri) in [("GET", ACME), ("PATCH", ACME), ("POST", another.as_str())] {
        let want = "NOT_FOUND: orgs/acme not found";
        assert_eq!(answer(method, uri).await, want, "{method} {uri}");
    }
    assert_eq!(
        answer("POST", &new_org).await,
        "ALREADY_EXISTS: orgs/acme belonged to a deleted organization and cannot be used again"
    );
    e.store.shutdown().await.unwrap();
}

/// A state key, or a request id's record, that this version cannot read answers `503` to every
/// call that needs it, and nothing is written: the name is neither free nor in use. The same for a
/// record without its state key, or whose state key is another object's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_state_is_never_a_free_name() {
    let e = Env::new().await;
    let id = uuid::Uuid::now_v7();
    let new_org = format!("{ORGS}?organization_id=acme&request_id={id}");
    let new_web = format!("{PROJECTS}?project_id=web");
    // What `unavailable` sends, so that its create is this one sent again.
    let asked = json!({"spec": {"display_name": "x"}});
    let org = e.ok("POST", &new_org, Some(asked)).await;
    e.post(&new_web).await;
    let unavailable = async |calls: &[(&str, &str)]| {
        let before = e.stored().await;
        for (method, uri) in calls {
            let body = json!({"spec": {"display_name": "x"}});
            let (s, status, _) = e.refused(method, uri, body).await;
            assert_eq!((s, status.as_str()), (503, "UNAVAILABLE"), "{method} {uri}");
        }
        assert_eq!(e.stored().await, before);
    };
    let other = uuid::Uuid::now_v7();
    let web = ["state", "orgs", "acme", "projects", "web"];
    let of_web = [("GET", WEB), ("GET", PROJECTS)];
    let changes_web = [("PATCH", WEB), ("POST", new_web.as_str())];
    e.put(&web, format!(r#"{{"v":1,"uid":"{other}"}}"#)).await;
    unavailable(&[of_web, [("PATCH", WEB); 2]].concat()).await;
    // Whatever the change is, also one that writes nothing.
    let before = e.stored().await;
    let mut taken = Vec::new();
    for body in [
        json!({"labels": {"a": "b"}}),
        json!({"spec": {}}),
        json!({}),
        json!({"etag": org["metadata"]["etag"], "spec": {}}),
    ] {
        let (s, v) = e.call("PATCH", WEB, Some(body.clone())).await;
        if s != 503 {
            taken.push(format!("{body}: {s} {v}"));
        }
    }
    assert_eq!(taken, Vec::<String>::new());
    assert_eq!(e.stored().await, before);
    let key = Key::new("tenancy", web).unwrap();
    e.store.delete(key, Precondition::None).await.unwrap();
    // A change resolves the state key first: none is `404`, which writes nothing either.
    unavailable(&[&of_web[..], &changes_web[1..]].concat()).await;
    e.put(&web, format!(r#"{{"v":2,"uid":"{other}"}}"#)).await;
    unavailable(&[of_web, changes_web].concat()).await;

    // A state key without its record.
    let half = ["state", "orgs", "acme", "projects", "half"];
    e.put(&half, format!(r#"{{"v":1,"uid":"{other}"}}"#)).await;
    let half = "/v1/orgs/acme/projects/half";
    unavailable(&[("GET", half), ("PATCH", half)]).await;
    // Nor is one that cannot be read, which a newer version may have left without a record.
    e.put(&["state", "organizations", "left"], "{}").await;
    let left = format!("{ORGS}?organization_id=left");
    unavailable(&[("GET", "/v1/orgs/left"), ("POST", &left)]).await;
    let key = Key::new("tenancy", ["state", "organizations", "left"]).unwrap();
    e.store.delete(key, Precondition::None).await.unwrap();

    let org = ["state", "organizations", "acme"];
    e.put(&org, format!(r#"{{"v":2,"uid":"{other}"}}"#)).await;
    let another = format!("{PROJECTS}?project_id=other");
    unavailable(&[
        ("GET", ACME),
        ("GET", &format!("{ORGS}/acme")),
        ("GET", ORGS),
        ("GET", PROJECTS),
        ("PATCH", ACME),
        ("POST", &another),
        ("POST", &format!("{ORGS}?organization_id=acme")),
        ("POST", &new_org),
    ])
    .await;
    let record = ["requests", "organizations", &id.to_string()];
    let unused = format!("{ORGS}?organization_id=unused&request_id={id}");
    // Of another version, and one without what was asked.
    let short = format!(r#"{{"v":1,"org":"unused","uid":"{other}"}}"#);
    for damaged in [r#"{"v":2}"#.to_owned(), short] {
        e.put(&record, damaged).await;
        unavailable(&[("POST", &unused)]).await;
    }
    e.store.shutdown().await.unwrap();
}

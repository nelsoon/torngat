//! The custom constraints of an organization ([`crate::custom_constraints`], #561): what is stored, when, and
//! what the formula program is asked for it. The program here is a stand-in
//! ([`testing::FormulaProgram`]): what it says of a formula is what the test says.

use axum::Extension;
use axum::extract::{Path, State};
use torngat_api::custom_constraint::{CustomConstraintsRecord, MAX_DEPTH, MAX_NODES, MAX_PER_KIND};
use torngat_store::Versioned;

use super::*;
use crate::ApiError;
use crate::auth::proof::let_in;
use crate::tenancy::race_tests::{Meanwhile, change_state};
use crate::testing::FormulaProgram;

const CUSTOM: &str = "/v1/orgs/acme/constraints/custom";
const RECORD: &str = "iam/orgs/acme/customlimits";

/// What the formula program answers to a request, as [`FormulaProgram::start`] takes it.
type Says = fn(&Value) -> Option<Value>;

/// [`Env`] with a formula program.
struct WithProgram {
    env: Env,
    program: FormulaProgram,
}

impl std::ops::Deref for WithProgram {
    type Target = Env;

    fn deref(&self) -> &Env {
        &self.env
    }
}

async fn env(says: Says) -> WithProgram {
    let mut env = Env::new().await;
    let program = FormulaProgram::start(env._dir.path().join("formulas"), says);
    env.st.formulas = program.formulas();
    WithProgram { env, program }
}

/// Takes each formula, and says that it reads its first word, if that is a field.
fn measured(request: &Value) -> Option<Value> {
    let formulas = request["formulas"].as_array().unwrap();
    let of = |f: &Value| {
        let first = f.as_str().unwrap().split(' ').take(1);
        let names: Vec<_> = first.filter(|w| w.starts_with("resource")).collect();
        json!({"names": names, "depth": 2, "nodes": 3})
    };
    Some(formulas.iter().map(of).collect())
}

fn limit(kind: &str, expression: &str) -> Value {
    json!({"kind": kind, "on": ["create"], "expression": expression, "message": "Too large."})
}

fn one(name: &str) -> String {
    format!("{CUSTOM}/{name}")
}

fn new(name: &str) -> String {
    format!("{CUSTOM}?custom_constraint_id={name}")
}

impl Env {
    /// The request of the administrator's key, decided by the roles: its status and its body.
    async fn sends(&self, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, _, body) = self.call(Roles::default(), method, uri, body).await;
        (status.as_u16(), serde_json::from_str(&body).unwrap())
    }

    async fn stored_custom(&self) -> Option<Versioned> {
        self.store.get(&at(RECORD)).await.unwrap()
    }

    async fn custom_constraints(&self) -> CustomConstraintsRecord {
        CustomConstraintsRecord::decode(&self.stored_custom().await.unwrap().value).unwrap()
    }
}

/// What the program said of the formula is kept with it, and not shown; so is who made it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_constraint_is_checked_and_kept_and_read_by_all() {
    let e = env(measured).await;
    e.grant(&org(), "admin", "ann").await;
    e.grant(&org(), "viewer", "vera").await;
    let (status, none) = e.sends("GET", CUSTOM, json!(null)).await;
    assert_eq!((status, &none["items"]), (200, &json!([])), "{none}");

    let size = limit("instance", "resource.spec.vcpus <= 8");
    let (status, _, made) = e.call(e.user("ann"), "POST", &new("size"), size).await;
    assert_eq!(status, 200, "{made}");
    for said in ["\"test\"", "stand-in", "names", "depth"] {
        assert!(!made.contains(said), "{said}: {made}");
    }
    let made: Value = serde_json::from_str(&made).unwrap();
    let asked = e.program.asked();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert_eq!(asked[0]["formulas"], json!(["resource.spec.vcpus <= 8"]));
    assert_eq!(asked[0]["env"], "limit/instance/1");

    let record = e.custom_constraints().await;
    let kept = record.get("size").unwrap();
    assert_eq!(kept.names, ["resource.spec.vcpus"]);
    assert_eq!((kept.depth, kept.nodes), (2, 3));
    assert_eq!(kept.checked_with, "stand-in 1");
    // The key that every request of these tests comes with.
    assert_eq!(kept.created_by, "test");
    assert_eq!(kept.updated_by, kept.created_by);

    // Every member reads it, and the administrator alone writes.
    for (who, reads, writes) in [("vera", 200, 403), ("nobody", 403, 403)] {
        for uri in [CUSTOM.to_owned(), one("size")] {
            assert_eq!(e.status(e.user(who), "GET", &uri).await, reads, "{who}");
        }
        for (method, uri) in [
            ("POST", new("more")),
            ("PATCH", one("size")),
            ("DELETE", one("size")),
            ("DELETE", CUSTOM.to_owned()),
        ] {
            let status = e.status(e.user(who), method, &uri).await;
            assert_eq!(status, writes, "{who}: {method} {uri}");
        }
    }
    let (_, read) = e.sends("GET", &one("size"), json!(null)).await;
    assert_eq!(read, made);
    let (_, all) = e.sends("GET", CUSTOM, json!(null)).await;
    assert_eq!(all["items"], json!([made]));
    // None of it is the record that cannot be read.
    let (status, said) = e.sends("DELETE", CUSTOM, json!(null)).await;
    assert_eq!(status, 400);
    let why = "orgs/acme has custom constraints that can be read: delete each by its name";
    assert_eq!(said["error"]["message"], why);
    let gone = e.sends("DELETE", &one("size"), json!(null)).await;
    assert_eq!(gone, (200, json!({})));
    assert_eq!(e.sends("GET", &one("size"), json!(null)).await.0, 404);
    assert_eq!(e.sends("DELETE", &one("size"), json!(null)).await.0, 404);
    assert_eq!(e.program.asked().len(), 1, "a delete asks nothing");
    e.store.shutdown().await.unwrap();
}

/// The names and the counts are refused before the program is asked; a page is by name.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_the_stored_custom_constraints_refuse_asks_no_program() {
    let e = env(measured).await;
    for i in 0..MAX_PER_KIND {
        let (status, made) = e
            .sends("POST", &new(&format!("v-{i}")), limit("volume", "true"))
            .await;
        assert_eq!(status, 200, "{made}");
    }
    let asked = e.program.asked().len();
    let (status, twice) = e.sends("POST", &new("v-0"), limit("image", "true")).await;
    assert_eq!(status, 409, "{twice}");
    let (status, more) = e.sends("POST", &new("v-9"), limit("volume", "true")).await;
    assert_eq!(
        (status, &more["error"]["status"]),
        (400, &json!("FAILED_PRECONDITION")),
        "{more}"
    );
    let bad = json!({"kind": "volume", "on": ["create"], "expression": "(", "message": "No."});
    assert_eq!(e.sends("POST", &new("v-9"), bad).await.0, 400);
    // A field that is not one, or one of the answer.
    for field in ["language", "etag", "name"] {
        let mut more = limit("image", "true");
        more[field] = json!("s3cret");
        let (status, said) = e.sends("POST", &new("v-9"), more).await;
        assert_eq!(status, 400, "{said}");
        assert!(!said.to_string().contains("s3cret"), "{said}");
    }
    assert_eq!(e.program.asked().len(), asked);
    // Of another kind there is room.
    assert_eq!(
        e.sends("POST", &new("a"), limit("image", "true")).await.0,
        200
    );

    let mut names = Vec::new();
    let mut page = format!("{CUSTOM}?page_size=4");
    loop {
        let (status, read) = e.sends("GET", &page, json!(null)).await;
        assert_eq!(status, 200, "{read}");
        let items = read["items"].as_array().unwrap();
        names.extend(items.iter().map(|l| l["name"].as_str().unwrap().to_owned()));
        let Some(token) = read["next_page_token"].as_str() else {
            break;
        };
        page = format!("{CUSTOM}?page_size=4&page_token={token}");
    }
    let known: Vec<_> = (0..MAX_PER_KIND).map(|i| format!("v-{i}")).collect();
    assert_eq!(names, [&["a".to_owned()][..], &known].concat());
    e.store.shutdown().await.unwrap();
}

/// #561, Q801 b: a limit is replaced in one write, once its new formula is checked. What leaves the
/// formula as it is asks nothing, and what changes nothing writes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_custom_constraint_is_replaced_in_one_write() {
    let says: Says = |request| {
        if request["formulas"] == json!(["bad"]) {
            return Some(json!([{"failed": "unknown_name", "at": 0}]));
        }
        measured(request)
    };
    let e = env(says).await;
    let made = e
        .sends("POST", &new("size"), limit("volume", "resource.name"))
        .await
        .1;
    let first = e.custom_constraints().await.get("size").unwrap().clone();
    let patch = async |body: Value| e.sends("PATCH", &one("size"), body).await;

    // Nothing, or what it is already.
    let same = json!({"on": ["create"], "expression": "resource.name", "message": "Too large."});
    for nothing in [json!({}), same, made.clone()] {
        assert_eq!(patch(nothing).await, (200, made.clone()));
    }
    // A kind other than its own, and a name.
    for (field, other) in [("kind", "image"), ("name", "other")] {
        let (status, said) = patch(json!({ field: other })).await;
        assert_eq!(status, 400, "{field}: {said}");
    }
    let revision = e.stored_custom().await.unwrap().revision;
    // A formula that is refused, or that nobody checks: the limit is as it was.
    let (status, said) = patch(json!({"expression": "bad", "message": "New."})).await;
    assert_eq!(status, 400, "{said}");
    assert_eq!(e.stored_custom().await.unwrap().revision, revision);
    assert_eq!(e.sends("GET", &one("size"), json!(null)).await.1, made);

    let asked = e.program.asked().len();
    let (status, told) = patch(json!({"message": "Smaller.", "on": ["update"]})).await;
    assert_eq!(status, 200, "{told}");
    assert_eq!(
        (&told["message"], &told["on"]),
        (&json!("Smaller."), &json!(["update"]))
    );
    assert_eq!(e.program.asked().len(), asked, "the formula is as it was");
    let kept = e.custom_constraints().await.get("size").unwrap().clone();
    assert_eq!(kept.names, first.names);

    // Of the revision it was read at.
    let (status, said) = patch(json!({"message": "x", "etag": made["etag"]})).await;
    assert_eq!(status, 409, "{said}");
    let next = json!({"expression": "resource.labels", "etag": told["etag"]});
    let (status, next) = patch(next).await;
    assert_eq!(status, 200, "{next}");
    let record = e.custom_constraints().await;
    let kept = record.get("size").unwrap();
    assert_eq!(kept.limit.expression, "resource.labels");
    assert_eq!(kept.names, ["resource.labels"]);
    assert_eq!(kept.create_time, first.create_time);
    // The etag is of all of them: another limit makes it old.
    assert_eq!(
        e.sends("POST", &new("more"), limit("image", "true"))
            .await
            .0,
        200
    );
    let stale = json!({"message": "x", "etag": next["etag"]});
    assert_eq!(patch(stale).await.0, 409);
    let old = next["etag"].as_str().unwrap().trim_matches('"').to_owned();
    let stale = format!("{}?etag=%22{old}%22", one("size"));
    assert_eq!(e.sends("DELETE", &stale, json!(null)).await.0, 409);
    e.store.shutdown().await.unwrap();
}

/// A formula that the program refuses is refused in the API's words, with where it is: never in the
/// program's, nor with the formula. Nothing is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_bad_formula_is_refused_in_the_api_s_words() {
    let says: Says = |request| {
        let (reason, at) = match request["formulas"][0].as_str().unwrap() {
            "'syntax'" => ("syntax", Some(4)),
            "'name'" => ("unknown_name", Some(0)),
            "'type'" => ("type", None),
            "'allowed'" => ("not_allowed", Some(9)),
            "'complex'" => ("too_complex", None),
            "'other'" => ("other", None),
            "'deep'" => return Some(json!([{"names": [], "depth": MAX_DEPTH + 1, "nodes": 1}])),
            "'large'" => return Some(json!([{"names": [], "depth": 1, "nodes": MAX_NODES + 1}])),
            _ => return Some(json!([{"names": [], "depth": MAX_DEPTH, "nodes": MAX_NODES}])),
        };
        let mut failed = json!({ "failed": reason });
        if let Some(at) = at {
            failed["at"] = json!(at);
        }
        Some(json!([failed]))
    };
    let e = env(says).await;
    for (formula, why) in [
        (
            "'syntax'",
            "expression is not a formula in CEL, at character 5",
        ),
        (
            "'name'",
            "expression names what a limit on networks cannot read, at character 1",
        ),
        (
            "'type'",
            "expression is not true or false, or uses a value where another type is needed",
        ),
        (
            "'allowed'",
            "expression uses a part of CEL that is not allowed in a limit, at character 10",
        ),
        (
            "'complex'",
            "expression is too long or too deep: make two limits of it",
        ),
        (
            "'deep'",
            "expression is too long or too deep: make two limits of it",
        ),
        (
            "'large'",
            "expression is too long or too deep: make two limits of it",
        ),
        ("'other'", "expression cannot be used"),
    ] {
        let (status, said) = e.sends("POST", &new("a"), limit("network", formula)).await;
        assert_eq!(status, 400, "{formula}: {said}");
        let error = &said["error"];
        assert_eq!(error["status"], "INVALID_ARGUMENT", "{formula}");
        assert_eq!(error["message"], why, "{formula}");
    }
    assert!(e.stored_custom().await.is_none());
    assert_eq!(
        e.sends("POST", &new("a"), limit("network", "'most'"))
            .await
            .0,
        200
    );
    e.store.shutdown().await.unwrap();
}

/// #561: nothing is stored without the program's answer, and it is said to come again. What is
/// stored is read and deleted all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_formula_program_nothing_is_made_and_all_can_be_deleted() {
    let late: Says = |_| Some(json!([{"failed": "too_slow"}]));
    let lost: Says = |_| None;
    for (what, says) in [
        ("not there", None),
        ("too late", Some(late)),
        ("lost", Some(lost)),
    ] {
        let mut e = env(measured).await;
        assert_eq!(
            e.sends("POST", &new("size"), limit("volume", "true"))
                .await
                .0,
            200
        );
        let before = e.stored_custom().await;
        // Kept: its socket is open until the end.
        let _program = match says {
            None => {
                let none = e._dir.path().join("none");
                e.env.st.formulas = crate::Formulas::at(none.clone(), none);
                None
            }
            Some(says) => {
                let program = FormulaProgram::start(e._dir.path().join("other"), says);
                e.env.st.formulas = program.formulas();
                Some(program)
            }
        };
        for (method, uri, body) in [
            ("POST", new("more"), limit("image", "true")),
            ("PATCH", one("size"), json!({"expression": "false"})),
        ] {
            let (status, headers, said) = e.call(Roles::default(), method, &uri, body).await;
            assert_eq!(status, 503, "{what}, {method}: {said}");
            assert!(headers.contains_key(header::RETRY_AFTER), "{what}");
            assert!(said.contains("cannot be checked now"), "{what}: {said}");
            assert_eq!(e.stored_custom().await, before, "{what}, {method}");
        }
        let (status, said) = e
            .sends("PATCH", &one("size"), json!({"message": "New."}))
            .await;
        assert_eq!(status, 200, "{what}: {said}");
        assert_eq!(e.sends("GET", CUSTOM, json!(null)).await.0, 200, "{what}");
        assert_eq!(
            e.sends("DELETE", &one("size"), json!(null)).await.0,
            200,
            "{what}"
        );
        assert_eq!(
            e.custom_constraints().await,
            CustomConstraintsRecord::default()
        );
        e.store.shutdown().await.unwrap();
    }
}

/// A record that cannot be read is never read as no limit, and no limit takes its place: it is
/// deleted whole, which is all that can be done with it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_constraints_that_cannot_be_read_are_deleted_whole() {
    let e = env(measured).await;
    assert_eq!(
        e.sends("DELETE", CUSTOM, json!(null)).await.0,
        400,
        "there are none"
    );
    let none = "orgs/acme has no custom constraints that cannot be read";
    let said = e.sends("DELETE", CUSTOM, json!(null)).await.1;
    assert_eq!(said["error"]["message"], none);
    e.put_raw(RECORD, b"{\"v\":2,\"limits\":[]}".to_vec()).await;
    let before = e.stored_custom().await;
    for (method, uri, body) in [
        ("GET", CUSTOM.to_owned(), json!(null)),
        ("GET", one("a"), json!(null)),
        ("POST", new("a"), limit("image", "true")),
        ("PATCH", one("a"), json!({"message": "x"})),
        ("DELETE", one("a"), json!(null)),
    ] {
        let (status, said) = e.sends(method, &uri, body).await;
        let reason = &said["error"]["details"][0]["reason"];
        assert_eq!(
            (status, reason),
            (503, &json!("CUSTOM_CONSTRAINTS_UNREADABLE")),
            "{method} {uri}"
        );
    }
    assert_eq!(e.stored_custom().await, before);
    assert!(e.program.asked().is_empty());
    let gone = e.sends("DELETE", CUSTOM, json!(null)).await;
    assert_eq!(gone, (200, json!({})));
    assert!(e.stored_custom().await.is_none());
    assert_eq!(
        e.sends("POST", &new("a"), limit("image", "true")).await.0,
        200
    );
    e.store.shutdown().await.unwrap();
}

/// Changes at one moment: each is made on what the others left, or refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn custom_constraints_made_at_once_are_all_kept_within_the_bound() {
    let e = env(measured).await;
    let made = (0..MAX_PER_KIND + 2).map(|i| {
        let (e, uri) = (&e, new(&format!("v-{i}")));
        async move { e.sends("POST", &uri, limit("volume", "true")).await }
    });
    let answers = futures_util::future::join_all(made).await;
    let kept = e.custom_constraints().await.limits().len();
    let ok = answers.iter().filter(|(status, _)| *status == 200).count();
    assert_eq!(ok, kept, "{answers:?}");
    assert!((1..=MAX_PER_KIND).contains(&kept), "{answers:?}");
    for (status, said) in answers.iter().filter(|(status, _)| *status != 200) {
        // Over the bound, no turn with the program in time, or changed too often meanwhile.
        assert!([400, 409, 503].contains(status), "{said}");
    }
    e.store.shutdown().await.unwrap();
}

/// Of two creates of one name one is made. One whose name was taken after it looked is refused, and
/// the formula that is there stays.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_name_is_not_made_twice_at_once() {
    let e = env(measured).await;
    let create = async |formula| {
        let limit = limit("volume", formula);
        e.sends("POST", &new("size"), limit).await
    };
    let (a, b) = tokio::join!(create("1 < 2"), create("2 < 3"));
    let (made, refused) = if a.0 == 200 { (a, b) } else { (b, a) };
    assert_eq!((made.0, refused.0), (200, 409), "{} {}", made.1, refused.1);
    let kept = e.custom_constraints().await;
    assert_eq!(kept.limits().len(), 1);
    let formula = &kept.get("size").unwrap().limit.expression;
    assert_eq!(made.1["expression"], json!(formula));

    let first = e.stored_custom().await.unwrap().value;
    assert_eq!(e.sends("DELETE", &one("size"), json!(null)).await.0, 200);
    let by = let_in(&e.st, &org()).await.unwrap();
    let (store, then) = (e.store.clone(), first.clone());
    let by = by.meanwhile(async move {
        let put = store.put(at(RECORD), then, Precondition::None);
        put.await.unwrap();
    });
    // The write fails first for the state key alone, so that the request is decided again.
    change_state(&e.st, &org(), e.acme, Meanwhile::PutBack).await;
    let asked = e.program.asked().len();
    let q = serde_json::from_value(json!({"custom_constraint_id": "size"}));
    let body = serde_json::from_value(limit("volume", "3 < 4"));
    let made = crate::custom_constraints::create_custom_constraint(
        State(e.st.clone()),
        Extension(testing::principal()),
        Extension(by),
        Path("acme".to_owned()),
        Ok(axum::extract::Query(q.unwrap())),
        Ok(axum::Json(body.unwrap())),
    );
    let refused = made.await.err();
    assert!(
        matches!(refused, Some(ApiError::AlreadyExists(_))),
        "{refused:?}"
    );
    assert_eq!(e.program.asked().len(), asked + 1, "the name was free then");
    assert_eq!(e.stored_custom().await.unwrap().value, first);
    e.store.shutdown().await.unwrap();
}

/// The formula was checked for one kind: when the limit was made again on another one before the
/// write, the change is refused and not put on it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_formula_is_not_put_on_a_kind_it_was_not_checked_for() {
    let e = env(measured).await;
    assert_eq!(
        e.sends("POST", &new("size"), limit("image", "true"))
            .await
            .0,
        200
    );
    let other = e.stored_custom().await.unwrap().value;
    assert_eq!(e.sends("DELETE", &one("size"), json!(null)).await.0, 200);
    assert_eq!(
        e.sends("POST", &new("size"), limit("volume", "true"))
            .await
            .0,
        200
    );

    let by = let_in(&e.st, &org()).await.unwrap();
    let store = e.store.clone();
    let then = other.clone();
    let by = by.meanwhile(async move {
        let put = store.put(at(RECORD), then, Precondition::None);
        put.await.unwrap();
    });
    // The write fails first for the state key alone, so that the request is decided again.
    change_state(&e.st, &org(), e.acme, Meanwhile::PutBack).await;
    let body = serde_json::from_value(json!({"expression": "resource.spec.size_gib < 9"}));
    let changed = crate::custom_constraints::update_custom_constraint(
        State(e.st.clone()),
        Extension(testing::principal()),
        Extension(by),
        Path(("acme".to_owned(), "size".to_owned())),
        Ok(axum::Json(body.unwrap())),
    );
    let refused = changed.await.err();
    assert!(matches!(refused, Some(ApiError::Aborted(_))), "{refused:?}");
    assert_eq!(e.stored_custom().await.unwrap().value, other);
    e.store.shutdown().await.unwrap();
}

/// A suspended organization's custom constraints are read, and not changed; they go with the organization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn custom_constraints_are_suspended_and_deleted_with_the_organization() {
    let e = env(measured).await;
    e.grant(&org(), "admin", "ann").await;
    assert_eq!(
        e.sends("POST", &new("size"), limit("volume", "true"))
            .await
            .0,
        200
    );
    let before = e.stored_custom().await;
    let suspension = e.suspension_to(&org(), "stopped").await;
    for (method, uri, body) in [
        ("POST", new("more"), limit("image", "true")),
        ("PATCH", one("size"), json!({"message": "x"})),
        ("DELETE", one("size"), json!(null)),
        ("DELETE", CUSTOM.to_owned(), json!(null)),
    ] {
        let (status, _, said) = e.call(e.user("ann"), method, &uri, body).await;
        assert_eq!(status, 403, "{method} {uri}: {said}");
        assert!(said.contains("SUSPENDED"), "{said}");
    }
    assert_eq!(e.status(e.user("ann"), "GET", &one("size")).await, 200);
    assert_eq!(e.stored_custom().await, before);
    e.resume(&suspension).await;

    let project = format!(
        "/v1/orgs/acme/projects/web?uid={}",
        uid(&e.store, &web()).await
    );
    for uri in [&project[..], "/v1/platform/organizations/acme"] {
        let (status, said) = e.sends("DELETE", uri, json!(null)).await;
        assert_eq!(status, 200, "{uri}: {said}");
    }
    assert!(e.stored_custom().await.is_none());
    e.store.shutdown().await.unwrap();
}

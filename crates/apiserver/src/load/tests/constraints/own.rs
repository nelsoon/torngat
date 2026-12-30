//! What an organization's own limits ([`crate::custom_constraints`]) refuse, beside the fixed ones. The
//! formula program is a stand-in that really runs the few forms of formula used here ([`run`]).

use std::sync::atomic::{AtomicBool, Ordering};

use torngat_api::custom_constraint::{
    CustomConstraint, CustomConstraintsRecord, LANGUAGE, StoredCustomConstraint, views::VIEW,
};

use super::*;
use crate::testing::FormulaProgram;

mod trial;

const OWN: &str = "iam/orgs/acme/customlimits";
const CREATE: &[&str] = &["create"];
const UPDATE: &[&str] = &["update"];
const BOTH: &[&str] = &["create", "update"];
const TAGS: &str = "/v1/orgs/acme/projects/web/tagBindings";
const WEB_TAGS: &str = "iam/orgs/acme/projects/web/tags";

/// A formula that the program has no time for.
const NO_TIME: &str = "'late' == 'late'";

/// What a formula reads, as a program says it that leaves out which field of the object it is.
fn names(formula: &str) -> Vec<String> {
    let (code, _) = formula.split_once(" // ").unwrap_or((formula, ""));
    let roots = code.split(' ').filter_map(|word| {
        let root = word.split('.').next();
        root.filter(|root| ["resource", "old", "project"].contains(root))
    });
    roots.map(|root| format!("{root}.name")).collect()
}

/// A formula of which `<field> <= <number>`, `<field> == '<text>'`, and `true` and `false`, joined by
/// `&&` or by one `||`, is what it is, before a comment; a field that is not there has no answer, nor
/// has anything else.
fn run(formula: &str, input: &Value) -> Option<bool> {
    let (formula, _) = formula.split_once(" // ").unwrap_or((formula, ""));
    if let Some((one, other)) = formula.split_once(" || ") {
        return Some(run(one, input)? || run(other, input)?);
    }
    let of = |part: &str| {
        let words: Vec<_> = part.split(' ').collect();
        let [field, op, value] = words[..] else {
            return part.parse().ok();
        };
        let read = field.split('.').try_fold(input, |v, name| v.get(name))?;
        match op {
            "<=" => Some(read.as_u64()? <= value.parse().ok()?),
            "==" => Some(read.as_str()? == value.trim_matches('\'')),
            _ => None,
        }
    };
    formula
        .split(" && ")
        .try_fold(true, |all, part| Some(all && of(part)?))
}

/// The program: what it says that a formula reads is nothing.
fn runs(request: &Value) -> Option<Value> {
    if request["op"] == "check" {
        return FormulaProgram::takes_all(request);
    }
    let formulas = request["formulas"].as_array().unwrap().iter();
    let said = formulas.map(|f| match run(f.as_str().unwrap(), &request["input"]) {
        _ if f == NO_TIME => json!({"failed": "too_slow"}),
        Some(value) => json!({ "value": value }),
        None => json!({"failed": "missing_key"}),
    });
    Some(said.collect())
}

/// The record of the limits, each a name, a kind, what it is on and a formula, as the check of
/// `stand-in 1` left them ([`names`]).
fn own(limits: &[(&str, &str, &[&str], &str)]) -> Vec<u8> {
    let at = time::OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
    let mut record = CustomConstraintsRecord::default();
    for (name, kind, on, expression) in limits {
        let message = format!("Not by {name}.");
        let limit: CustomConstraint = from(json!({
            "name": name, "kind": kind, "on": on, "expression": expression, "message": message,
        }));
        record.insert(StoredCustomConstraint {
            limit,
            language: LANGUAGE.to_owned(),
            view: VIEW,
            names: names(expression),
            depth: 1,
            nodes: 1,
            checked_with: "stand-in 1".into(),
            create_time: at,
            created_by: "test".into(),
            update_time: at,
            updated_by: "test".into(),
        });
    }
    record.encode().unwrap()
}

/// [`env`] with the formula program.
async fn with_program() -> (Env, FormulaProgram) {
    let mut e = env().await;
    let program = FormulaProgram::start(e._dir.path().join("formulas"), runs);
    e.st.formulas = program.formulas();
    (e, program)
}

/// Each kind, what of it is made here, and a field of it with a value that it does not have.
fn kinds() -> [(&'static str, Value, &'static str); 4] {
    [
        ("instances", instance(1, 64, 1), "resource.spec.vcpus <= 0"),
        ("volumes", volume(1), "resource.spec.size_gib <= 0"),
        ("images", image(None), "resource.spec.volume_type == 'slow'"),
        ("networks", on("inside"), "resource.spec.kind == 'private'"),
    ]
}

fn kind_of(plural: &str) -> &str {
    plural.strip_suffix('s').unwrap()
}

/// The names of the custom constraints of `list` in `answer`, a `400` of the status `status`.
fn said<'a>(answer: &'a (u16, Value), status: &str, list: &str) -> Vec<&'a str> {
    let error = &answer.1["error"];
    assert_eq!(
        (answer.0, &error["status"]),
        (400, &json!(status)),
        "{error}"
    );
    let all = error["details"][0][list].as_array().unwrap().iter();
    all.map(|v| v["constraint"].as_str().unwrap()).collect()
}

fn violated(answer: &(u16, Value)) -> Vec<&str> {
    said(answer, "CONSTRAINT_VIOLATED", "violations")
}

fn failed(answer: &(u16, Value)) -> Vec<&str> {
    said(answer, "CONSTRAINT_FAILED", "failures")
}

impl Env {
    async fn own(&self, limits: &[(&str, &str, &[&str], &str)]) {
        self.put_raw(OWN, own(limits)).await;
    }

    async fn patch(&self, kind: &str, name: &str, body: Value) -> (u16, Value) {
        self.ask("PATCH", &format!("{PROJECT}/{kind}/{name}"), body)
            .await
    }

    /// Everything stored that is in a project.
    async fn made(&self) -> Vec<Vec<u8>> {
        let mut made = Vec::new();
        for keyspace in ["compute", "storage", "images", "network", "ops"] {
            let all = Prefix::new(keyspace, []).unwrap();
            let all = self.store.list(&all, None, 100).await.unwrap();
            made.extend(all.into_iter().map(|(_, v)| v.value));
        }
        made
    }
}

/// #561: of each kind, what a formula is false for or has no answer for is not made and not changed;
/// what all are true for is. A limit on one of the two is not on the other.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_what_every_own_limit_is_true_for_is_made_or_changed() {
    let (e, program) = with_program().await;
    for (kind, spec, no) in kinds() {
        let of = kind_of(kind);
        let labels = |of: &str| json!({"labels": {"of": of}});
        let by_label = "resource.labels.of == 'a'";
        let no_answer = "resource.labels.none == 'a'";
        let before = e.made().await;

        e.own(&[("size", of, CREATE, no)]).await;
        let refused = e.create(kind, "one", &spec).await;
        assert_eq!(violated(&refused), ["custom/size"]);
        let error = &refused.1["error"];
        assert_eq!(error["message"], "Not by size. (custom/size)");
        assert_eq!(
            error["details"][0]["violations"][0],
            json!({"constraint": "custom/size", "message": "Not by size.", "set_on": "orgs/acme"})
        );
        e.own(&[("size", of, CREATE, no_answer)]).await;
        let refused = e.create(kind, "one", &spec).await;
        assert_eq!(failed(&refused), ["custom/size"]);
        // One that is false is said, whatever another has no answer for.
        e.own(&[
            ("a", of, CREATE, no_answer),
            ("b", of, CREATE, no),
            ("c", of, CREATE, "true"),
            ("d", of, BOTH, "false"),
        ])
        .await;
        let refused = e.create(kind, "one", &spec).await;
        assert_eq!(violated(&refused), ["custom/b", "custom/d"]);
        assert_eq!(e.made().await, before, "{kind}");

        e.own(&[("a", of, CREATE, "true"), ("b", of, UPDATE, by_label)])
            .await;
        let (status, made) = e.create(kind, "one", &spec).await;
        assert_eq!(status, 200, "{kind}: {made}");
        let before = e.made().await;
        assert_eq!(
            violated(&e.patch(kind, "one", labels("b")).await),
            ["custom/b"]
        );
        assert_eq!(e.made().await, before, "{kind}");
        let (status, changed) = e.patch(kind, "one", labels("a")).await;
        assert_eq!(status, 200, "{kind}: {changed}");
        e.own(&[("b", of, UPDATE, no_answer)]).await;
        let before = e.made().await;
        assert_eq!(
            failed(&e.patch(kind, "one", labels("c")).await),
            ["custom/b"]
        );
        assert_eq!(e.made().await, before, "{kind}");
    }
    let asked = program.asked();
    assert!(asked.iter().all(|r| r["op"] == "evaluate"), "{asked:?}");
    e.store.shutdown().await.unwrap();
}

/// The fixed limits and the organization's own that a request goes over are told together.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_request_over_limits_of_both_sorts_is_told_all() {
    let (e, _program) = with_program().await;
    e.limit(&tight()).await;
    e.own(&[
        ("few", "instance", BOTH, "resource.spec.vcpus <= 1"),
        ("odd", "instance", BOTH, "resource.labels.none == 'a'"),
    ])
    .await;
    let over = e.create("instances", "one", &instance(3, 64, 1)).await;
    assert_eq!(violated(&over), ["compute.max_instance", "custom/few"]);
    let one = e.create("instances", "one", &instance(1, 64, 1)).await;
    assert_eq!(failed(&one), ["custom/odd"]);
    e.store.shutdown().await.unwrap();
}

/// #561: without the program's answer nothing of a kind that a limit is on is made or changed, and it
/// is said to come again. Another kind, a delete, a stop, a read and a change that no formula reads
/// go on, and a request over a fixed limit is refused for that. So it is on a side of the API that
/// has no program.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_program_only_what_its_limits_are_on_waits() {
    for gone in [Some("none"), None] {
        let (mut e, program) = with_program().await;
        for name in ["one", "two"] {
            for (kind, spec, _) in kinds() {
                let made = e.create(kind, name, &spec).await;
                assert_eq!(made.0, 200, "{kind}: {}", made.1);
            }
        }
        assert!(program.asked().is_empty(), "there is no limit");
        e.st.formulas = match gone {
            Some(gone) => crate::Formulas::at(e._dir.path().join(gone), "none".into()),
            None => crate::Formulas::default(),
        };
        e.own(&[
            ("cpu", "instance", BOTH, "resource.spec.vcpus <= 64"),
            ("big", "volume", BOTH, "resource.spec.size_gib <= 100"),
        ])
        .await;
        e.limit(&tight()).await;
        let before = e.made().await;
        let patch = |kind: &str, body: Value| ("PATCH", format!("{PROJECT}/{kind}/one"), body);
        let create = |kind: &str, spec: Value| {
            let uri = format!("{PROJECT}/{kind}?{}_id=new", kind_of(kind));
            ("POST", uri, json!({"spec": spec}))
        };
        for (method, uri, body) in [
            create("instances", instance(1, 64, 1)),
            create("volumes", volume(1)),
            patch("instances", json!({"spec": {"vcpus": 2}})),
            patch("volumes", json!({"spec": {"size_gib": 2}})),
        ] {
            let (status, headers, said) = e.call(key(), method, &uri, body).await;
            assert_eq!(status, 503, "{method} {uri}: {said}");
            assert!(headers.contains_key(header::RETRY_AFTER), "{uri}");
            assert!(said.contains("cannot be checked now"), "{said}");
        }
        let over = e.create("volumes", "new", &volume(11)).await;
        assert_eq!(violated(&over), ["storage.max_volume_gib"]);
        assert_eq!(e.made().await, before);

        for (method, uri, body) in [
            create("images", image(None)),
            create("networks", on("inside")),
            patch("instances", json!({"labels": {"a": "b"}})),
            patch("volumes", json!({"labels": {"a": "b"}})),
            ("GET", format!("{PROJECT}/instances/one"), json!(null)),
            ("DELETE", format!("{PROJECT}/instances/two"), json!(null)),
            ("DELETE", format!("{PROJECT}/volumes/two"), json!(null)),
        ] {
            let (status, _, said) = e.call(key(), method, &uri, body).await;
            assert_eq!(status, 200, "{method} {uri}: {said}");
        }
        // Neither limit reads whether it runs.
        for method in ["stop", "start"] {
            let (status, said) = e.power("one", method).await;
            assert_eq!(status, 200, "{method}: {said}");
        }
        e.store.shutdown().await.unwrap();
    }
}

/// #145: between a start that is asked and its grant, the instance changes as one that runs: a limit on
/// what runs, which the start was held to, is not passed by a change made then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_start_that_is_asked_holds_the_changes_after_it() {
    let (e, _program) = with_program().await;
    let made = e.create("instances", "one", &instance(1, 64, 1)).await;
    assert_eq!(made.0, 200, "{}", made.1);
    let small = "resource.spec.power_state == 'stopped' || \
        resource.spec.vcpus <= 1 && resource.spec.boot_disk.size_gib <= 1";
    e.own(&[("small", "instance", UPDATE, small)]).await;
    let of = |vcpus: u32| json!({"spec": {"vcpus": vcpus}});
    assert_eq!(e.power("one", "stop").await.0, 200);
    // Stopped, it may be larger; and then it may not start.
    assert_eq!(e.patch("instances", "one", of(2)).await.0, 200);
    assert_eq!(violated(&e.power("one", "start").await), ["custom/small"]);
    assert_eq!(e.patch("instances", "one", of(1)).await.0, 200);
    let (status, said) = e.power("one", "start").await;
    assert_eq!(status, 200, "{said}");
    let before = e.made().await;
    // Its boot disk may grow at any time; its own size changes only while no start is asked.
    let grown = json!({"spec": {"boot_disk": {"size_gib": 2}}});
    let larger = e.patch("instances", "one", grown).await;
    assert_eq!(violated(&larger), ["custom/small"]);
    assert_eq!(e.made().await, before);
    let (status, said) = e
        .patch("instances", "one", json!({"labels": {"a": "b"}}))
        .await;
    assert_eq!(status, 200, "{said}");
    // It is judged as one that runs, and not written so: the wish is still the platform's to change.
    let stored = |all: Vec<Vec<u8>>| -> Value { serde_json::from_slice(&all[0]).unwrap() };
    let (was, now) = (stored(before), stored(e.made().await));
    assert_eq!(now["metadata"]["labels"], json!({"a": "b"}));
    assert_eq!(now["spec"], was["spec"]);
    assert_eq!(now["spec"]["power_state"], "stopped");
    assert_eq!(now["status"]["start_asked"], true);
    assert_eq!(now["metadata"]["generation"], was["metadata"]["generation"]);
    e.store.shutdown().await.unwrap();
}

/// #561: a limit that the program had no time for is no answer for good: to come again is what
/// helps. One that is false, or that has no answer whatever the time, is said all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_without_the_time_for_it_waits() {
    let (e, _program) = with_program().await;
    let ok = ("ok", "volume", BOTH, "true");
    let late = ("late", "volume", BOTH, NO_TIME);
    e.own(&[ok]).await;
    let made = e.create("volumes", "one", &volume(1)).await;
    assert_eq!(made.0, 200, "{}", made.1);
    let before = e.made().await;
    e.own(&[late, ok]).await;
    let more = json!({"spec": {"size_gib": 2}});
    let new = format!("{PROJECT}/volumes?volume_id=two");
    for (method, uri, body) in [
        ("POST", new, json!({"spec": volume(1)})),
        ("PATCH", format!("{PROJECT}/volumes/one"), more),
    ] {
        let (status, headers, said) = e.call(key(), method, &uri, body).await;
        assert_eq!(status, 503, "{method}: {said}");
        assert!(headers.contains_key(header::RETRY_AFTER), "{method}");
        assert!(said.contains("cannot be checked now"), "{said}");
    }
    let no = ("no", "volume", BOTH, "false");
    let odd = ("odd", "volume", BOTH, "resource.labels.none == 'a'");
    e.own(&[late, no]).await;
    let refused = e.create("volumes", "two", &volume(1)).await;
    assert_eq!(violated(&refused), ["custom/no"]);
    e.own(&[late, odd]).await;
    let refused = e.create("volumes", "two", &volume(1)).await;
    assert_eq!(failed(&refused), ["custom/odd"]);
    assert_eq!(e.made().await, before);
    e.store.shutdown().await.unwrap();
}

/// A change is asked about by the limits that read something of what it changes, by the text of the
/// formula too, as the check of these left out which field they read. One that reads nothing of the
/// object is asked at each, whatever a comment or a text of it says.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_is_held_to_the_limits_that_read_what_it_changes() {
    let (e, program) = with_program().await;
    let made = e.create("instances", "one", &instance(4, 64, 1)).await;
    assert_eq!(made.0, 200, "{}", made.1);
    let labels = json!({"labels": {"a": "b"}});
    let more_labels = json!({"labels": {"a": "c"}});
    let memory = json!({"spec": {"memory_mib": 128}});
    let more_memory = json!({"spec": {"memory_mib": 256}});
    let cpus = json!({"spec": {"vcpus": 3}});
    let disk = json!({"spec": {"boot_disk": {"size_gib": 2}}});
    for (formula, body, asked) in [
        // What exists stays when a limit is made, and can be changed otherwise.
        ("resource.spec.vcpus <= 2", labels, false),
        ("resource.spec.vcpus <= 2", memory, false),
        ("resource.spec.vcpus <= 2", cpus.clone(), true),
        ("old.spec.vcpus <= 2", cpus.clone(), true),
        ("resource.spec.boot_disk.size_gib <= 1", disk.clone(), true),
        ("resource.spec.boot_disk == 'x'", disk.clone(), true),
        ("resource.spec == 'x'", disk.clone(), true),
        ("resource == 'x'", disk, true),
        ("resource.labels.a == 'b'", more_labels, true),
        // Nothing of the object: no change is told apart.
        ("false", more_memory.clone(), true),
        ("project.name == 'other'", more_memory.clone(), true),
        ("false // no change of any resource.", cpus.clone(), true),
        ("project.name == 'old.'", more_memory, true),
    ] {
        e.own(&[("x", "instance", UPDATE, formula)]).await;
        let before = program.asked().len();
        let (status, said) = e.patch("instances", "one", body.clone()).await;
        let want = if asked { (400, 1) } else { (200, 0) };
        let calls = program.asked().len() - before;
        assert_eq!((status, calls), want, "{formula}, {body}: {said}");
    }
    // A stop is always let through. A start is held to what it would be once it runs, before anything
    // is written.
    for (formula, method, asked, status) in [
        ("resource.spec.power_state == 'running'", "stop", 0, 200),
        ("false", "stop", 0, 200),
        ("resource.spec.power_state == 'stopped'", "start", 1, 400),
        ("false", "start", 1, 400),
        ("resource.spec.power_state == 'running'", "start", 1, 200),
    ] {
        e.own(&[("x", "instance", UPDATE, formula)]).await;
        let before = program.asked().len();
        let answer = e.power("one", method).await;
        let calls = program.asked().len() - before;
        assert_eq!((calls, answer.0), (asked, status), "{formula}: {answer:?}");
        if status == 400 {
            assert_eq!(violated(&answer), ["custom/x"], "{formula}");
        }
        let made = e.made().await;
        let runs = String::from_utf8(made[0].clone()).unwrap();
        assert_eq!(
            runs.contains("start_asked"),
            method == "start" && status == 200
        );
    }
    let asked = program.asked();
    let of = asked
        .iter()
        .find(|r| r["formulas"][0] == "old.spec.vcpus <= 2");
    let input = &of.unwrap()["input"];
    let cpus = |of: &str| input[of]["spec"]["vcpus"].clone();
    assert_eq!((cpus("old"), cpus("resource")), (json!(4), json!(3)));
    assert_eq!(input["request"]["method"], "update");
    assert_eq!(input["project"]["name"], "web");
    e.store.shutdown().await.unwrap();
}

/// #561: a limit made between the read of the limits and the write of a create refuses it, for each
/// kind, also when it is the first of the organization; one that is true lets it be made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_racing_an_own_limit_is_refused() {
    for (kind, spec) in [
        ("instance", instance(3, 64, 1)),
        ("volume", volume(11)),
        ("volume by id", volume(11)),
        ("image", image(None)),
        ("network", on("inside")),
    ] {
        let of = kind.split(' ').next().unwrap();
        for before in [None, Some("true")] {
            for (then, refused) in [("false", true), ("true", false)] {
                let (e, _program) = with_program().await;
                if let Some(before) = before {
                    e.own(&[("x", of, BOTH, before)]).await;
                }
                let then = (OWN, own(&[("x", of, BOTH, then)]));
                let made = create_meanwhile(&e, kind, spec.clone(), then).await;
                let what = format!("{kind}, {before:?}: {made:?}");
                if refused {
                    let over = matches!(made, Err(ApiError::ConstraintViolated(_)));
                    assert!(over, "{what}");
                } else {
                    assert!(made.is_ok(), "{what}");
                }
                assert_eq!(e.made().await.is_empty(), refused, "{what}");
                e.store.shutdown().await.unwrap();
            }
        }
    }
}

/// The same for a change; and for a tag of the project that a limit reads, attached meanwhile.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_racing_an_own_limit_or_a_tag_is_refused() {
    let (e, _program) = with_program().await;
    let key = json!({"name": "env", "values": [{"name": "prod"}, {"name": "dev"}]});
    let (status, said) = e.ask("POST", "/v1/orgs/acme/tagKeys", key).await;
    assert_eq!(status, 200, "{said}");
    let tag = async |value: &str| {
        let body = json!({"key": "env", "value": value});
        let (status, said) = e.ask("POST", TAGS, body).await;
        assert_eq!(status, 200, "{said}");
        e.store.get(&at(WEB_TAGS)).await.unwrap().unwrap().value
    };
    let (prod, dev) = (tag("prod").await, tag("dev").await);
    assert_ne!(prod, dev);
    let web_uid = resolve(&e.st, &web()).await.unwrap().uid;

    let by_tag = "project.tags.env == 'dev'";
    let limit = |formula| own(&[("x", "volume", BOTH, formula)]);
    for (what, now, then, status) in [
        ("limit", "true", (OWN, limit("false")), 400),
        ("limit", "true", (OWN, limit(by_tag)), 200),
        ("tag", by_tag, (WEB_TAGS, prod), 400),
        ("tag", by_tag, (WEB_TAGS, dev.clone()), 200),
    ] {
        e.delete(OWN).await;
        e.put_raw(WEB_TAGS, dev.clone()).await;
        let name = format!("{what}-{status}");
        assert_eq!(e.create("volumes", &name, &volume(1)).await.0, 200);
        e.own(&[("x", "volume", BOTH, now)]).await;
        let by = let_in(&e.st, &web()).await.unwrap();
        let (st, acme) = (e.st.clone(), e.acme);
        let store = e.store.clone();
        let by = by.meanwhile(async move {
            let (key, value) = then;
            let put = store.put(at(key), value, Precondition::None);
            put.await.unwrap();
            // As every write of a tag does.
            change_state(&st, &org(), acme, Meanwhile::PutBack).await;
        });
        change_state(&e.st, &web(), web_uid, Meanwhile::PutBack).await;
        let path = axum::extract::Path(("acme".into(), "web".into(), name));
        let body = Ok(axum::Json(from(json!({"spec": volume(2)}))));
        let st = State(e.st.clone());
        let done = crate::storage::update_volume(st, Extension(by), path, body).await;
        let refused = done.err();
        let as_wanted = match status {
            200 => refused.is_none(),
            _ => matches!(refused, Some(ApiError::ConstraintViolated(_))),
        };
        assert!(as_wanted, "{what}, {status}: {refused:?}");
    }
    // Without the tag its limit has no answer.
    e.own(&[("x", "volume", BOTH, by_tag)]).await;
    e.delete(WEB_TAGS).await;
    assert_eq!(
        failed(&e.create("volumes", "none", &volume(1)).await),
        ["custom/x"]
    );
    // Tags that cannot be read, or have no name, are not taken for none.
    let nameless = String::from_utf8(dev.clone()).unwrap();
    let key_uid = e.ask("GET", "/v1/orgs/acme/tagKeys/env", json!(null)).await;
    let key_uid = key_uid.1["uid"].as_str().unwrap().to_owned();
    let nameless = nameless.replace(&key_uid, &Uuid::now_v7().to_string());
    for damaged in [nameless.into_bytes(), b"{}".to_vec()] {
        assert_ne!(damaged, dev);
        e.put_raw(WEB_TAGS, damaged).await;
        for formula in [by_tag, "true || 'env' in project.tags"] {
            e.own(&[("x", "volume", BOTH, formula)]).await;
            let (status, said) = e.create("volumes", "none", &volume(1)).await;
            assert_eq!(status, 503, "{formula}: {said}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A create that was answered is answered the same when it is sent again, whatever the limits are by
/// then, and without the program too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_create_answers_after_an_own_limit() {
    let (mut e, _program) = with_program().await;
    for (kind, spec, id) in [
        ("instance", instance(1, 64, 1), 1),
        ("volume", volume(1), 2),
    ] {
        e.delete(OWN).await;
        let id = Uuid::from_u128(id);
        let uri = format!("{PROJECT}/{kind}s?{kind}_id=one&request_id={id}");
        let body = json!({"spec": spec});
        let (status, first) = e.ask("POST", &uri, body.clone()).await;
        assert_eq!(status, 200, "{first}");
        e.own(&[("x", kind, BOTH, "false")]).await;
        let again = e.ask("POST", &uri, body.clone()).await;
        assert_eq!(again, (200, first.clone()), "{kind}");
        let other = e.create(&format!("{kind}s"), "two", &spec).await;
        assert_eq!(violated(&other), ["custom/x"]);
        let program = std::mem::take(&mut e.st.formulas);
        assert_eq!(e.ask("POST", &uri, body).await, (200, first), "{kind}");
        e.st.formulas = program;
    }
    e.store.shutdown().await.unwrap();
}

/// Limits that cannot be read are never taken for none: nothing of a kind that one could be on is
/// made or changed. A stop and a delete go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_limits_that_cannot_be_read_hold_every_create_and_change() {
    let (e, program) = with_program().await;
    for (kind, spec, _) in kinds() {
        assert_eq!(e.create(kind, "one", &spec).await.0, 200, "{kind}");
    }
    e.put_raw(OWN, b"{\"v\":2,\"limits\":[]}".to_vec()).await;
    let before = e.made().await;
    for (kind, spec, _) in kinds() {
        let labels = json!({"labels": {"a": "b"}});
        for refused in [
            e.create(kind, "two", &spec).await,
            e.patch(kind, "one", labels).await,
        ] {
            let reason = &refused.1["error"]["details"][0]["reason"];
            assert_eq!(
                (refused.0, reason),
                (503, &json!("CUSTOM_CONSTRAINTS_UNREADABLE")),
                "{kind}"
            );
        }
    }
    assert_eq!(e.made().await, before);
    let (status, said) = e.power("one", "stop").await;
    assert_eq!(status, 200, "{said}");
    let (status, said) = e.power("one", "start").await;
    let reason = &said["error"]["details"][0]["reason"];
    assert_eq!(
        (status, reason),
        (503, &json!("CUSTOM_CONSTRAINTS_UNREADABLE"))
    );
    let one = format!("{PROJECT}/instances/one");
    let (status, said) = e.ask("DELETE", &one, json!(null)).await;
    assert_eq!(status, 200, "{said}");
    assert!(program.asked().is_empty());
    e.store.shutdown().await.unwrap();
}

/// A limit that another program checked than the one that runs is checked again before its answer
/// counts: one that is not taken any more has none, and without the check nothing is made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_limit_that_another_program_checked_is_checked_again() {
    static LATE: AtomicBool = AtomicBool::new(false);
    let mut e = env().await;
    let program = FormulaProgram::start(e._dir.path().join("formulas"), |request| {
        if request["op"] != "check" {
            return runs(request);
        }
        let formulas = request["formulas"].as_array().unwrap().iter();
        let said = formulas.map(|f| match f.as_str().unwrap() {
            _ if LATE.load(Ordering::Relaxed) => json!({"failed": "too_slow"}),
            "true && true" => json!({"failed": "not_allowed"}),
            "true && true && true" => json!({"names": [], "depth": 1000, "nodes": 1}),
            _ => json!({"names": [], "depth": 1, "nodes": 1}),
        });
        Some(said.collect())
    });
    e.st.formulas = program.formulas();
    let limits = own(&[
        ("a", "volume", CREATE, "true"),
        ("b", "volume", CREATE, "true && true"),
        ("c", "volume", CREATE, "true && true && true"),
    ]);
    e.put_raw(OWN, limits.clone()).await;
    let (status, said) = e.create("volumes", "one", &volume(1)).await;
    assert_eq!((status, program.asked().len()), (200, 1), "{said}");

    let older = String::from_utf8(limits).unwrap();
    let older = older.replace("stand-in 1", "stand-in 0");
    e.put_raw(OWN, older.into_bytes()).await;
    let two = e.create("volumes", "two", &volume(1)).await;
    assert_eq!(failed(&two), ["custom/b", "custom/c"]);
    let asked = program.asked();
    let ops: Vec<_> = asked[1..].iter().map(|r| r["op"].clone()).collect();
    assert_eq!(ops, ["evaluate", "check"]);

    LATE.store(true, Ordering::Relaxed);
    let two = e.create("volumes", "two", &volume(1)).await;
    assert_eq!(two.0, 503, "{}", two.1);
    let gone = format!("{PROJECT}/volumes/two");
    assert_eq!(e.ask("GET", &gone, json!(null)).await.0, 404);
    e.store.shutdown().await.unwrap();
}

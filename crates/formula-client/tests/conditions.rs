//! What is asked about conditions, against a stand-in for the program that serves them, and what it is
//! taken at its word for. `client.rs` has what holds for every request.
#![allow(clippy::unwrap_used, clippy::panic)]

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{Value, json};
use tempfile::TempDir;
use time::OffsetDateTime;
use time::format_description::well_known::Rfc3339;
use tokio::net::UnixListener;
use tokio::time::Instant;
use torngat_api::Name;
use torngat_api::custom_constraint::{ConstrainedKind, MAX_EXPRESSION_LEN};
use torngat_api::deny::MAX_DENY_RULES_PER_ORGANIZATION;
use torngat_formula_client::frame::{MAX_FRAME, read_frame, write_frame};
use torngat_formula_client::message::{Failed, Truth};
use torngat_formula_client::{
    CallError, CheckedCondition, Down, Evaluated, Formulas, MAX_CONDITIONS, MAX_CONDITIONS_CHECKED,
    MeasuredCondition, NamedTag, Reason,
};
use torngat_iam::{FormulaEnv, MAX_CONDITIONS_PER_NODE, MAX_FORMULA_LEN, MAX_FORMULAS_ASKED};

const HELLO: &str = r#"{"protocol":1,"views":["condition/1"],"implementation":"cel-go 0.33.5"}"#;
const LIMITS: &str = r#"{"protocol":1,"views":["limit/image/1","limit/instance/1","limit/network/1","limit/volume/1"],"implementation":"cel-go 0.33.5"}"#;

/// Says `hello`, then the same `answer` to every request, with its id for `ID`.
struct StandIn {
    dir: TempDir,
    bodies: Arc<Mutex<Vec<String>>>,
}

impl StandIn {
    fn new(hello: &'static str, answer: &str) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let listener = UnixListener::bind(dir.path().join("s")).unwrap();
        let bodies = Arc::<Mutex<Vec<String>>>::default();
        let (seen, answer) = (bodies.clone(), answer.to_owned());
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                let mut said = hello.to_owned();
                while let Ok(body) = read_frame(&mut stream).await {
                    let body = String::from_utf8(body).unwrap();
                    if let Some(id) = serde_json::from_str::<Value>(&body).unwrap().get("id") {
                        said = answer.replace("ID", &id.to_string());
                    }
                    seen.lock().unwrap().push(body);
                    if write_frame(&mut stream, said.as_bytes()).await.is_err() {
                        break;
                    }
                }
            }
        });
        Self { dir, bodies }
    }

    fn client(&self) -> Formulas {
        in_time(Formulas::for_conditions(self.dir.path().join("s")))
    }

    fn client_for_limits(&self) -> Formulas {
        in_time(Formulas::new(self.dir.path().join("s")))
    }

    fn bodies(&self) -> Vec<String> {
        self.bodies.lock().unwrap().clone()
    }
}

/// By when a call is to be over that has all the time it needs.
fn later() -> Instant {
    Instant::now() + Duration::from_secs(20)
}

/// Longer than any answer takes, on a loaded machine too.
fn in_time(mut formulas: Formulas) -> Formulas {
    formulas.set_within(Duration::from_secs(20));
    formulas
}

fn tags(all: &[(&str, &str)]) -> BTreeMap<Name, String> {
    all.iter()
        .map(|&(k, v)| (Name::new(k).unwrap(), v.to_owned()))
        .collect()
}

fn at(time: &str) -> OffsetDateTime {
    OffsetDateTime::parse(time, &Rfc3339).unwrap()
}

/// The messages on conditions, byte for byte: `formulas/internal/serve` has the program's side.
#[tokio::test]
async fn the_protocol_of_conditions_known_answers() {
    let hello = concat!(
        r#"{"protocol":1,"views":["condition/1"],"implementation":"torngat "#,
        env!("CARGO_PKG_VERSION"),
        r#""}"#
    );
    let p = StandIn::new(
        HELLO,
        r#"{"id":ID,"results":[{"names":["resource.tags"],"tags":[{"key":"env","values":["dev","prod"]},{"key":"team","values":[]}],"depth":5,"nodes":11},{"failed":"not_allowed","at":24}]}"#,
    );
    let formulas = [
        "resource.tags.env in ['prod','dev'] && has(resource.tags.team)",
        "request.time < timestamp('soon')",
    ];
    let checked = p.client().check_conditions(&formulas).await.unwrap();
    assert_eq!(checked.implementation, "cel-go 0.33.5");
    let named = |key: &str, values: &[&str]| NamedTag {
        key: key.into(),
        values: values.iter().map(|&v| v.into()).collect(),
    };
    let measured = MeasuredCondition {
        names: vec!["resource.tags".into()],
        tags: vec![named("env", &["dev", "prod"]), named("team", &[])],
        depth: 5,
        nodes: 11,
    };
    let failed = |reason, at| Failed { reason, at };
    assert_eq!(
        checked.results,
        [
            CheckedCondition::Measured(measured),
            CheckedCondition::Failed(failed(Reason::NotAllowed, Some(24))),
        ]
    );
    assert_eq!(
        p.bodies(),
        [
            hello,
            r#"{"id":1,"op":"check","env":"condition/1","formulas":["resource.tags.env in ['prod','dev'] && has(resource.tags.team)","request.time < timestamp('soon')"]}"#,
        ]
    );

    let p = StandIn::new(
        HELLO,
        r#"{"id":ID,"results":[{"value":true},{"value":false},{"failed":"missing_key","at":13}]}"#,
    );
    // A value can be a text that no tag has.
    let on = tags(&[("env", "prod"), ("cost-center", "\0")]);
    let formulas = ["true", "false", "resource.tags.team == 'core'"];
    let ran = p
        .client()
        .evaluate_conditions(&formulas, &on, at("2027-03-01T00:00:00.5Z"), later())
        .await
        .unwrap();
    assert_eq!(
        ran.results,
        [
            Evaluated::Truth(Truth { value: true }),
            Evaluated::Truth(Truth { value: false }),
            Evaluated::Failed(failed(Reason::MissingKey, Some(13))),
        ]
    );
    assert_eq!(
        p.bodies()[1],
        r#"{"id":1,"op":"evaluate","env":"condition/1","formulas":["true","false","resource.tags.team == 'core'"],"keep":true,"input":{"resource":{"tags":{"cost-center":"\u0000","env":"prod"}},"request":{"time":"2027-03-01T00:00:00.5Z"}}}"#
    );
}

/// The tags that a formula is said to name are kept with it, and the tags of a node are compared by
/// them: a list that cannot be of the formula is no answer.
#[tokio::test]
async fn tags_that_cannot_be_of_a_condition_are_no_answer() {
    let formula = r"resource.tags.env in ['prod', 'dev', 'it\'s'] || has(resource.tags.team)";
    let said = |names: Value, tags: Value| {
        json!({"id": "ID", "results": [{"names": names, "tags": tags, "depth": 1, "nodes": 1}]})
            .to_string()
            .replace(r#""ID""#, "ID")
    };
    let all = json!(["resource.tags"]);
    let one = |key: &str, values: Value| json!([{"key": key, "values": values}]);
    let check = async |answer: &str| {
        let p = StandIn::new(HELLO, answer);
        p.client().check_conditions(&[formula]).await
    };
    for right in [
        one("env", json!(["dev", "it's", "prod"])),
        json!([{"key": "env", "values": ["dev"]}, {"key": "team", "values": []}]),
    ] {
        assert!(
            check(&said(all.clone(), right.clone())).await.is_ok(),
            "{right}"
        );
    }
    let none = json!(["request.time"]);
    assert!(check(&said(none.clone(), json!([]))).await.is_ok());
    for (names, tags) in [
        // Not in the formula.
        (&all, one("owner", json!([]))),
        (&all, one("env", json!(["test"]))),
        // Twice, or not in their order.
        (&all, one("env", json!(["dev", "dev"]))),
        (&all, one("env", json!(["prod", "dev"]))),
        (
            &all,
            json!([{"key": "env", "values": []}, {"key": "env", "values": ["dev"]}]),
        ),
        (
            &all,
            json!([{"key": "team", "values": []}, {"key": "env", "values": []}]),
        ),
        // The field without a tag, and a tag without the field.
        (&all, json!([])),
        (&none, one("env", json!([]))),
        // Another shape.
        (&all, json!([{"key": "env"}])),
        (&all, json!([{"key": "env", "values": [], "more": 1}])),
        (&all, json!([{"key": "env", "values": [1]}])),
        (&all, json!([["env", []]])),
        (&all, json!({"env": []})),
        (&all, Value::Null),
        // A field that the view does not have, or one twice.
        (&json!(["project.tags"]), one("env", json!([]))),
        (
            &json!(["resource.tags", "resource.tags"]),
            one("env", json!([])),
        ),
    ] {
        let answer = said(names.clone(), tags);
        assert_eq!(check(&answer).await, Err(CallError::Lost), "{answer}");
    }
    // As a limit's is told, without the tags.
    let as_limit = r#"{"id":ID,"results":[{"names":[],"depth":1,"nodes":1}]}"#;
    assert_eq!(check(as_limit).await, Err(CallError::Lost));
}

/// 96 formulas are sent and 97 are not; nor is a request that no frame holds, nor what the scan
/// refuses.
#[tokio::test]
async fn a_request_on_conditions_over_a_bound_is_not_sent() {
    let results = vec![r#"{"value":true}"#; MAX_CONDITIONS].join(",");
    let p = StandIn::new(HELLO, &format!(r#"{{"id":ID,"results":[{results}]}}"#));
    let c = p.client();
    let now = OffsetDateTime::now_utc();
    // At their longest, as they are and with every character written as two.
    let longest = format!("'{}'", "a".repeat(MAX_EXPRESSION_LEN - 2));
    let escaped = format!("'{}'", r"\\".repeat((MAX_EXPRESSION_LEN - 2) / 2));
    // As many as a node can have, its own and its organization's.
    let names: Vec<String> = (0..32).map(|i| format!("a{i:062}")).collect();
    let on = tags(
        &names
            .iter()
            .map(|n| (n.as_str(), n.as_str()))
            .collect::<Vec<_>>(),
    );
    let full = [longest.as_str(); MAX_CONDITIONS];
    let ran = c.evaluate_conditions(&full, &on, now, later()).await;
    let ran = ran.unwrap();
    assert!(ran.results.iter().all(Evaluated::passes));
    assert_eq!(ran.results.len(), 96);
    let sent = p.bodies();
    assert!(sent[1].len() > 100 * 1024 && sent[1].len() <= MAX_FRAME);

    let over = [longest.as_str(); MAX_CONDITIONS + 1];
    for formulas in [
        &[][..],
        &over,
        &[escaped.as_str(); MAX_CONDITIONS],
        &["true", "0x10 == 16"],
    ] {
        let unasked = CallError::Unasked;
        assert_eq!(c.check_conditions(formulas).await, Err(unasked));
        let ran = c.evaluate_conditions(formulas, &on, now, later()).await;
        assert_eq!(ran, Err(unasked));
    }
    assert_eq!(p.bodies().len(), sent.len());
}

/// A check has at most as many formulas as a node can have, and none with an escape that the look for
/// its tags does not know: such a formula is not sent, so a right answer to one is never `Lost`.
#[tokio::test]
async fn a_check_of_conditions_has_its_own_bound_and_no_other_escape() {
    let none = r#"{"names":[],"tags":[],"depth":1,"nodes":1}"#;
    let results = vec![none; MAX_CONDITIONS_CHECKED].join(",");
    let p = StandIn::new(HELLO, &format!(r#"{{"id":ID,"results":[{results}]}}"#));
    let c = p.client();
    let full = ["true"; MAX_CONDITIONS_CHECKED];
    let checked = c.check_conditions(&full).await.unwrap();
    assert_eq!(checked.results.len(), 32);
    let asked = c.check_conditions(&["true"; MAX_CONDITIONS_CHECKED + 1]);
    assert_eq!(asked.await, Err(CallError::Unasked));
    for escape in [
        r"\x6f",
        r"\r",
        r"\157",
        r"\u006f",
        r"\U0000006f",
        r"\a",
        r"\?",
    ] {
        let formula = format!("resource.tags.env == 'pr{escape}d'");
        let asked = c.check_conditions(&[&formula]).await;
        assert_eq!(asked, Err(CallError::Unasked), "{formula}");
    }
    assert_eq!(p.bodies().len(), 2);
}

/// Once the time that the call was given is over nothing is sent, on a connection that is there neither.
#[tokio::test]
async fn nothing_is_sent_when_nobody_waits_any_more() {
    let p = StandIn::new(HELLO, r#"{"id":ID,"results":[{"value":true}]}"#);
    let (c, none, now) = (p.client(), BTreeMap::new(), OffsetDateTime::now_utc());
    let over = c.evaluate_conditions(&["true"], &none, now, Instant::now());
    assert!(over.await.is_err());
    let ran = c.evaluate_conditions(&["true"], &none, now, later()).await;
    assert!(ran.is_ok());
    let over = c.evaluate_conditions(&["true"], &none, now, Instant::now());
    assert_eq!(over.await, Err(CallError::Busy));
    let bodies = p.bodies();
    let sent = bodies.iter().filter(|b| b.contains("formulas"));
    assert_eq!(sent.count(), 1, "{bodies:?}");
}

/// A client is for limits or for conditions, and so is its program: the one is never asked about the
/// other.
#[tokio::test]
async fn limits_and_conditions_are_asked_of_their_own_program() {
    let truth = r#"{"id":ID,"results":[{"value":true}]}"#;
    let now = OffsetDateTime::now_utc();
    let none = BTreeMap::new();
    let p = StandIn::new(HELLO, truth);
    let asked = p.client().check(ConstrainedKind::Instance, &["true"]).await;
    assert_eq!(asked, Err(CallError::Unasked));
    let limits = p.client_for_limits();
    let asked = limits.evaluate_conditions(&["true"], &none, now, later());
    assert_eq!(asked.await, Err(CallError::Unasked));
    assert_eq!(p.bodies().len(), 0);

    // On the socket of the other.
    let other = Err(CallError::Down(Down::OtherVersion));
    let ran = limits
        .evaluate(ConstrainedKind::Instance, &["true"], &json!({}))
        .await;
    assert_eq!(ran, other);
    let q = StandIn::new(LIMITS, truth);
    let client = q.client();
    let ran = client.evaluate_conditions(&["true"], &none, now, later());
    assert_eq!(ran.await, other);
    assert_eq!((p.bodies().len(), q.bodies().len()), (1, 1));
}

/// What `crates/iam` stores and asks is what is sent here.
#[test]
fn the_bounds_and_the_view_of_conditions_are_those_of_what_is_stored() {
    // What one node has, and the deny rules, are each in one request. All of a decision can be more.
    let together = MAX_CONDITIONS_PER_NODE.max(MAX_DENY_RULES_PER_ORGANIZATION);
    assert!(together <= MAX_CONDITIONS && MAX_CONDITIONS < MAX_FORMULAS_ASKED);
    assert_eq!(MAX_CONDITIONS_CHECKED, MAX_CONDITIONS_PER_NODE);
    assert_eq!(MAX_EXPRESSION_LEN, MAX_FORMULA_LEN);
    let env = serde_json::to_value(FormulaEnv::Condition1).unwrap();
    assert!(HELLO.contains(&env.to_string()));
}

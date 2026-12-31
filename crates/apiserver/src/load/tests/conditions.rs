//! Decisions that rest on conditions ([`crate::conditions`]), judged by a stand-in for the formula
//! program. These write the records themselves; those that a request makes are in `saved`.

use std::sync::atomic::AtomicBool;
use std::sync::{Condvar, Mutex};

use futures_util::StreamExt as _;
use futures_util::stream::FuturesUnordered;
use torngat_api::deny::MAX_DENY_RULES_PER_ORGANIZATION;
use torngat_iam::{MAX_CONDITIONS_PER_NODE, MAX_FORMULA_LEN};

use super::grants::{ACME, give, parsed, with_granter};
use super::tags::named::naming;
use super::tags::{KEYS, env_key};
use super::*;
use crate::formulas::WAITING_OF_ONE;
use crate::testing::FormulaProgram;

pub(super) mod saved;

const UNANSWERED: &str = "CONDITION_UNANSWERED";

/// A condition with the formula `text`, which names no tag.
pub(super) fn cond(text: &str) -> Value {
    json!({"title": "", "formula": {"env": "condition/1", "text": text, "tags": []}})
}

/// `condition` with `text` for its formula.
fn with_text(mut condition: Value, text: &str) -> Value {
    condition["formula"]["text"] = json!(text);
    condition
}

/// What the stand-in says of a formula: by what its text starts with.
fn said(text: &str) -> Option<Value> {
    let failed = |why| Some(json!({ "failed": why }));
    match text.split(' ').next()? {
        "yes" => Some(json!({"value": true})),
        "no" => Some(json!({"value": false})),
        "tagless" => failed("missing_key"),
        "slow" => failed("too_slow"),
        "costly" => failed("too_complex"),
        "odd" => Some(json!({"value": "true"})),
        "ends" => None,
        _ => failed("other"),
    }
}

/// The formulas of a request.
pub(super) fn texts(request: &Value) -> Vec<&str> {
    let formulas = request["formulas"].as_array().unwrap();
    formulas.iter().map(|f| f.as_str().unwrap()).collect()
}

fn all_said(request: &Value) -> Option<Value> {
    let said: Option<Vec<_>> = texts(request).into_iter().map(said).collect();
    said.map(Value::from)
}

/// A gate that a stand-in waits at, until it is opened.
#[derive(Default)]
struct Held(Mutex<bool>, Condvar);

impl Held {
    /// In a task of a runtime with several threads, whose other tasks go on.
    fn wait(&self) {
        tokio::task::block_in_place(|| {
            let open = self.0.lock().unwrap();
            drop(self.1.wait_while(open, |open| !*open).unwrap());
        });
    }

    fn open(&self) {
        *self.0.lock().unwrap() = true;
        self.1.notify_all();
    }
}

/// Opens it when a test ends, or one that failed would wait for the stand-in for ever.
struct Opens(Arc<Held>);

impl Drop for Opens {
    fn drop(&mut self) {
        self.0.open();
    }
}

impl Env {
    /// The conditions of this API are judged by a program that `says` this.
    pub(super) fn judged_by(
        &mut self,
        says: impl Fn(&Value) -> Option<Value> + Send + Sync + 'static,
    ) -> FormulaProgram {
        let program = FormulaProgram::start(self._dir.path().join("formulas"), says);
        self.st.formulas = program.formulas();
        program
    }

    /// Gives `role` on `on` to `id` under `condition`: the uid of the role binding.
    pub(super) async fn grant_under(
        &self,
        on: &Scope,
        role: &str,
        id: &str,
        condition: Value,
    ) -> Uuid {
        let binding = Uuid::now_v7();
        let node_uid = uid(&self.store, on).await;
        let mut record = grant(binding, on, Some(node_uid), role, id);
        record["condition"] = condition;
        self.put_given(on, binding, record).await;
        binding
    }

    /// The answer to `id`'s read of the networks of `web`: `403` and `503` with their reason, and
    /// whether it says to come again.
    async fn reads(&self, id: &str) -> (u16, Value) {
        self.sends_as(id, "GET", NETWORKS, json!(null)).await
    }

    async fn sends_as(&self, id: &str, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, headers, body) = self.call(self.user(id), method, uri, body).await;
        let comes_again = headers.contains_key(header::RETRY_AFTER);
        assert_eq!(comes_again, status == 503, "{status} {body}");
        (status.as_u16(), parsed(&body))
    }
}

/// A program that says of every formula what it was told to last: its first answer is true.
#[derive(Clone)]
pub(super) struct Says(Arc<AtomicUsize>);

impl Says {
    pub(super) fn new() -> Self {
        Self(Arc::new(AtomicUsize::new(1)))
    }

    /// From now on: true, false or, for `None`, nothing.
    pub(super) fn now(&self, answer: Option<bool>) {
        self.0
            .store(answer.map_or(2, usize::from), Ordering::SeqCst);
    }

    pub(super) fn of(&self, request: &Value) -> Option<Value> {
        let one = match self.0.load(Ordering::SeqCst) {
            2 => json!({"failed": "other"}),
            answer => json!({"value": answer == 1}),
        };
        Some(texts(request).iter().map(|_| one.clone()).collect())
    }
}

/// That it was refused for want of an answer, to come again.
pub(super) fn open((status, v): &(u16, Value)) {
    let reason = &v["error"]["details"][0]["reason"];
    assert_eq!((*status, reason), (503, &json!(UNANSWERED)), "{v}");
}

/// A role binding gives while its condition is true, on the organization as on the project; it gives
/// nothing when it is false, and without an answer the request is to come again. A deny rule refuses
/// while its condition is true and is passed over only when it is false: never for want of an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_condition_counts_as_the_program_says() {
    let mut e = Env::new().await;
    let _program = e.judged_by(all_said);
    e.grant(&org(), "admin", "ada").await;
    let mut n = 0;
    for on in [org(), web()] {
        for (text, binding, rule) in [
            ("yes", 200, 403),
            ("no", 403, 200),
            ("costly", 503, 503),
            ("slow", 503, 503),
            ("other", 503, 503),
            // No key is named that the node could lack: it is not said to lack one.
            ("tagless", 503, 503),
            ("odd", 503, 503),
            ("ends", 503, 503),
        ] {
            n += 1;
            let who = format!("u{n}");
            e.grant_under(&on, "viewer", &who, cond(text)).await;
            let got = e.reads(&who).await;
            assert_eq!(got.0, binding, "{on:?} {text}: {}", got.1);
            if binding == 503 {
                open(&got);
            }

            e.rule_naming(&on, "r", cond(text)).await;
            let new = format!("{NETWORKS}?network_id=n{n}");
            let got = e.sends_as("ada", "POST", &new, network()).await;
            assert_eq!(got.0, rule, "{on:?} {text}: {}", got.1);
            if rule == 503 {
                open(&got);
            }
            e.no_rule("r").await;
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A program that is not there, for a side that has none too: nothing that a condition could change is
/// decided, and what it could not change is.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn without_the_program_nothing_under_a_condition_is_allowed() {
    let mut e = Env::new().await;
    e.grant_under(&org(), "viewer", "eve", cond("yes")).await;
    e.grant(&org(), "viewer", "vic").await;
    for formulas in [
        crate::Formulas::default(),
        crate::Formulas::at("none".into(), e._dir.path().join("none")),
    ] {
        e.st.formulas = formulas;
        open(&e.reads("eve").await);
        assert_eq!(e.reads("vic").await.0, 200);
        assert_eq!(e.reads("nobody").await.0, 403);
    }
    e.store.shutdown().await.unwrap();
}

/// A decision that no condition could change asks the program nothing: whatever others have under
/// one, and what the caller has under one beside a role that gives the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_decision_without_a_formula_asks_nothing() {
    let mut e = Env::new().await;
    let program = e.judged_by(all_said);
    e.grant_under(&org(), "admin", "eve", cond("yes")).await;
    e.grant_under(&web(), "admin", "eve", cond("yes 2")).await;
    e.grant(&org(), "admin", "ada").await;
    e.grant_under(&web(), "viewer", "ada", cond("no")).await;
    e.rule_naming(&web(), "r", cond("yes")).await;
    let whoami = "/v1/orgs/acme/whoami";
    for (who, method, uri, want) in [
        ("ada", "GET", NETWORKS, 200),
        ("ada", "GET", ACME, 200),
        // Belongs to the organization: which role, and under what, makes no difference.
        ("eve", "GET", whoami, 200),
        // Has nothing that would let them, so no rule either is asked about.
        ("nobody", "POST", NEW_NETWORK, 403),
        ("eve", "GET", "/v1/platform/nodes", 403),
        ("eve", "GET", "/v1/orgs/none/projects/web/networks", 403),
    ] {
        let got = e.status(e.user(who), method, uri).await;
        assert_eq!(got, want, "{who} {method} {uri}");
    }
    let by_key = e.status(Roles::default(), "POST", NEW_NETWORK).await;
    assert_eq!(by_key, 200);
    assert_eq!(program.asked(), Vec::<Value>::new());

    assert_eq!(e.reads("eve").await.0, 200);
    let asked = program.asked();
    assert_eq!(asked.len(), 1, "the organization's decides: {asked:?}");
    assert_eq!(texts(&asked[0]), ["yes"]);
    e.store.shutdown().await.unwrap();
}

/// No answer is kept: each decision has its own, and none when the program is away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_answer_is_taken_from_an_earlier_decision() {
    let mut e = Env::new().await;
    let is_true = Arc::new(AtomicBool::new(true));
    let now = is_true.clone();
    let program = e.judged_by(move |r| {
        let value = now.load(Ordering::SeqCst);
        Some(texts(r).iter().map(|_| json!({ "value": value })).collect())
    });
    e.grant_under(&org(), "viewer", "eve", cond("x")).await;
    assert_eq!(e.reads("eve").await.0, 200);
    is_true.store(false, Ordering::SeqCst);
    assert_eq!(e.reads("eve").await.0, 403);
    is_true.store(true, Ordering::SeqCst);
    assert_eq!(e.reads("eve").await.0, 200);
    let asked = program.asked();
    assert_eq!(asked.len(), 3);
    // Each at its own time.
    let time = |r: &Value| r["input"]["request"]["time"].as_str().unwrap().to_owned();
    assert!(time(&asked[0]) < time(&asked[2]), "{asked:?}");
    drop(program);
    open(&e.reads("eve").await);
    e.store.shutdown().await.unwrap();
}

/// A formula that had no time left is asked again within the decision, alone, and at most twice more.
/// One whose request was lost is not: it may be why the program ended. Nor is one that failed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_what_was_too_slow_is_asked_again() {
    let mut e = Env::new().await;
    let asked_before = AtomicUsize::new(0);
    let program = e.judged_by(move |r| {
        let said = texts(r).into_iter().map(|text| match text {
            "then" if asked_before.fetch_add(1, Ordering::SeqCst) == 0 => said("slow"),
            "then" => said("yes"),
            text => said(text),
        });
        said.collect::<Option<Vec<_>>>().map(Value::from)
    });
    let asked = || {
        let all = program.asked();
        let all = all.iter().map(|r| texts(r).join(","));
        all.collect::<Vec<_>>()
    };
    e.grant_under(&org(), "viewer", "eve", cond("no")).await;
    e.grant_under(&org(), "viewer", "eve", cond("then")).await;
    assert_eq!(e.reads("eve").await.0, 200);
    assert_eq!(asked(), ["no,then", "then"]);

    let mut before = 2;
    for (text, times) in [("slow", 3), ("ends", 1), ("costly", 1)] {
        e.grant_under(&org(), "viewer", text, cond(text)).await;
        open(&e.reads(text).await);
        assert_eq!(asked()[before..], vec![text; times]);
        before += times;
    }
    e.store.shutdown().await.unwrap();
}

/// Those of a project's conditions that take long hold up neither the organization's nor other
/// requests of it: one request for a project's is with the program, and the next waits for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_project_s_slow_conditions_leave_a_turn_for_the_organization_s() {
    let mut e = Env::new().await;
    let held = Arc::new(Held::default());
    let (gate, _opens) = (held.clone(), Opens(held.clone()));
    let program = e.judged_by(move |r| {
        if texts(r).contains(&"yes held") {
            gate.wait();
        }
        all_said(r)
    });
    e.grant_under(&web(), "viewer", "pat", cond("yes held"))
        .await;
    e.grant_under(&org(), "viewer", "eve", cond("yes")).await;
    let count = |text| {
        let asked = program.asked();
        asked.iter().filter(|r| texts(r).contains(&text)).count()
    };
    // Those for limits are apart.
    let acme = Name::new("acme").unwrap();
    let _limits = (
        e.st.formulas.turn(&acme).await.unwrap(),
        e.st.formulas.turn(&acme).await.unwrap(),
    );
    let pats = async {
        let (a, b, c) = tokio::join!(e.reads("pat"), e.reads("pat"), e.reads("pat"));
        [a.0, b.0, c.0]
    };
    let others = async {
        while count("yes held") == 0 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        for _ in 0..3 {
            assert_eq!(e.reads("eve").await.0, 200);
        }
        assert_eq!(count("yes held"), 1);
        held.open();
    };
    let (pats, ()) = tokio::join!(pats, others);
    assert_eq!(pats, [200; 3]);
    assert_eq!(count("yes held"), 3);
    e.store.shutdown().await.unwrap();
}

/// The program works on what nobody waits for any more: the turn is held until it has answered.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_turn_is_held_while_the_program_works() {
    let mut e = Env::new().await;
    let held = Arc::new(Held::default());
    let (gate, _opens) = (held.clone(), Opens(held.clone()));
    let program = e.judged_by(move |r| {
        gate.wait();
        all_said(r)
    });
    e.grant_under(&web(), "viewer", "pat", cond("yes")).await;
    // The program has all the time there is, and a decision little.
    e.st.formulas = program.formulas_within(Duration::from_millis(300));
    while program.asked().is_empty() {
        open(&e.reads("pat").await);
    }
    for _ in 0..2 {
        open(&e.reads("pat").await);
    }
    assert_eq!(program.asked().len(), 1);
    held.open();
    let mut tries = 0;
    while e.reads("pat").await.0 != 200 {
        tries += 1;
        assert!(tries < 100, "the turn was not given back");
    }
    e.store.shutdown().await.unwrap();
}

/// What waits for a place at the program when its decision is over is not sent any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn nothing_is_asked_for_a_decision_that_is_over() {
    let mut e = Env::new().await;
    let held = Arc::new(Held::default());
    let (gate, _opens) = (held.clone(), Opens(held.clone()));
    let program = e.judged_by(move |r| {
        gate.wait();
        all_said(r)
    });
    e.st.formulas = program.formulas_within(Duration::from_millis(300));
    let asked = |text| {
        let asked = program.asked();
        asked.iter().filter(|r| texts(r).contains(&text)).count()
    };
    let mut who = Vec::new();
    for (org, text) in [
        ("one", "yes 1"),
        ("two", "yes 2"),
        ("late", "yes late"),
        ("late", "yes next"),
    ] {
        let on = Scope::Organization {
            org: Name::new(org).unwrap(),
        };
        if who.len() < 3 {
            testing::write_project(&e.store, org, "web").await;
            let of_org = format!("iam/orgs/{org}/providers/idp");
            e.put(&of_org, provider(&on, IDP)).await;
        }
        e.grant_under(&on, "viewer", text, cond(text)).await;
        let caller = As::of(uid(&e.store, &on).await, text);
        who.push((caller, format!("/v1/orgs/{org}/projects/web/networks")));
    }
    let reads = async |i: usize| {
        let (caller, uri) = &who[i];
        e.status(caller.clone(), "GET", uri).await
    };
    // Two organizations have the program's four places.
    for (i, text) in [(0, "yes 1"), (1, "yes 2")] {
        while asked(text) < 2 {
            assert_eq!(reads(i).await, 503);
        }
    }
    assert_eq!(reads(2).await, 503);
    held.open();
    let mut tries = 0;
    while reads(3).await != 200 {
        tries += 1;
        assert!(tries < 100, "the places were not given back");
    }
    assert_eq!(asked("yes late"), 0);
    e.store.shutdown().await.unwrap();
}

/// A decision that waits for the program keeps none of the places that all organizations' reads share:
/// while the program answers nothing to one of them, another without a condition is answered. Of the
/// one, so many wait, and the next are told at once to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn who_waits_for_the_program_holds_up_nobody_without_a_condition() {
    const SENT: usize = SETS + 8;
    let mut e = Env::new().await;
    let other = Scope::Organization {
        org: Name::new("other").unwrap(),
    };
    testing::write_project(&e.store, "other", "web").await;
    e.put("iam/orgs/other/providers/idp", provider(&other, IDP))
        .await;
    e.grant(&other, "viewer", "bea").await;
    let bea = As::of(uid(&e.store, &other).await, "bea");
    e.grant_under(&org(), "viewer", "eve", cond("yes")).await;
    e.grant(&org(), "viewer", "vic").await;
    let held = Arc::new(Held::default());
    let (gate, _opens) = (held.clone(), Opens(held.clone()));
    let program = e.judged_by(move |r| {
        gate.wait();
        all_said(r)
    });

    let mut sent: FuturesUnordered<_> = (0..SENT).map(|_| e.reads("eve")).collect();
    let mut refused = Vec::new();
    let some_seconds = Duration::from_secs(5);
    while let Ok(Some(got)) = tokio::time::timeout(some_seconds, sent.next()).await {
        refused.push(got);
        if refused.len() == SENT - WAITING_OF_ONE {
            break;
        }
    }
    let networks = "/v1/orgs/other/projects/web/networks";
    assert_eq!(e.status(bea, "GET", networks).await, 200);
    assert_eq!(e.reads("vic").await.0, 200, "of the same organization");
    assert_eq!(refused.len(), SENT - WAITING_OF_ONE);
    refused.iter().for_each(open);
    assert!(program.asked().len() <= 2, "nothing was asked for them");

    held.open();
    let waited: Vec<_> = sent.map(|got| got.0).collect().await;
    assert_eq!(waited, [200; WAITING_OF_ONE]);
    e.store.shutdown().await.unwrap();
}

/// A write that is decided again, as what it rested on changed, keeps none of the turns to read role
/// bindings, which all organizations share, while the program is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn who_gives_a_role_keeps_no_turn_while_the_program_is_asked_again() {
    let mut e = Env::new().await;
    let held = Arc::new(Held::default());
    let (gate, _opens) = (held.clone(), Opens(held.clone()));
    let holds = Arc::new(AtomicBool::new(false));
    let is_held = holds.clone();
    let program = e.judged_by(move |r| {
        if is_held.load(Ordering::SeqCst) {
            gate.wait();
        }
        all_said(r)
    });
    e.grant(&org(), "admin", "ada").await;
    let mut rule = e.rule_on(&org(), "r").await;
    rule["spec"]["sets"] = json!([]);
    rule["spec"]["permissions"] = json!(["network.networks.create"]);
    rule["condition"] = cond("no");
    e.put_rule("r", rule.to_string().into_bytes()).await;

    let state = state_key(&org()).unwrap();
    let (reached, go) = e.store.pause_next_get(state.clone());
    let gives = e.sends_as("ada", "POST", ACME, give("editor", "user", "x"));
    let meanwhile = async {
        reached.await.unwrap();
        let asked = program.asked().len();
        assert!(asked > 0, "the first decision asks");
        // Written as it is: the decision rests on an earlier revision.
        let as_it_is = e.store.get(&state).await.unwrap().unwrap().value;
        e.put_raw(state.as_str(), as_it_is).await;
        holds.store(true, Ordering::SeqCst);
        drop(go);
        let again = async {
            while program.asked().len() == asked {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        let some_seconds = Duration::from_secs(10);
        tokio::time::timeout(some_seconds, again).await.unwrap();
        assert_eq!(e.st.loads.given.available_permits(), GIVEN);
        held.open();
    };
    let (got, ()) = tokio::join!(gives, meanwhile);
    assert_eq!(got.0, 200, "{}", got.1);
    e.store.shutdown().await.unwrap();
}

/// Owner's decision Q810: a tag that the node does not have is an answer, and the same one to every
/// request until it has the tag. It is `403` and not to come again, and says which tag to who may read
/// tags alone. Beside a condition without an answer the request is to come again all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_missing_tag_is_a_refusal_that_names_it() {
    let mut e = Env::new().await;
    let _program = e.judged_by(all_said);
    let env = e.does("POST", KEYS, env_key()).await;
    let needs_env = with_text(naming(&env, Some("prod")), "tagless");
    e.role("reads-tags", 1, &["iam.tagKeys.list"]).await;
    for who in ["bob", "tim"] {
        e.grant_under(&web(), "viewer", who, needs_env.clone())
            .await;
    }
    e.give_own(ACME, "reads-tags", "tim").await;
    let text = |v: &Value| v["error"]["message"].as_str().unwrap().to_owned();
    let (status, v) = e.reads("bob").await;
    assert_eq!(status, 403, "{v}");
    assert!(!v.to_string().contains("env"), "{v}");
    let (status, v) = e.reads("tim").await;
    assert_eq!(status, 403, "{v}");
    let names = ": a condition needs the tag env, which it does not have";
    assert!(text(&v).ends_with(names), "{v}");

    // A rule refuses, and is named as ever.
    e.grant(&org(), "admin", "ada").await;
    e.rule_naming(&web(), "r", needs_env.clone()).await;
    let (status, v) = e.sends_as("ada", "POST", NEW_NETWORK, network()).await;
    assert_eq!(status, 403, "{v}");
    let by = &v["error"]["details"][0]["decided_by"];
    assert_eq!(by, &json!(["orgs/acme/denyRules/r"]), "{v}");
    assert!(text(&v).ends_with(names), "{v}");

    // Another condition could let them in.
    e.grant_under(&web(), "viewer", "bob", cond("costly")).await;
    open(&e.reads("bob").await);

    // The node has it: that it is missing is not so, and what the program says is no answer.
    e.tagged(&web(), &env, "dev", None).await;
    open(&e.reads("tim").await);
    e.store.shutdown().await.unwrap();
}

/// What the program is told of the node's tags: those that an asked formula names, by the uids of its
/// record, those of the organization too. A key or a value made again under its name is not the one
/// that the formula means.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_formula_is_asked_with_the_tags_that_it_means() {
    let mut e = Env::new().await;
    let program = e.judged_by(all_said);
    let env = e.does("POST", KEYS, env_key()).await;
    let team = json!({"name": "team", "values": [{"name": "a"}, {"name": "b"}]});
    let team = e.does("POST", KEYS, team).await;
    let sent = async |who: &str, condition: Value| {
        e.grant_under(&web(), "viewer", who, with_text(condition, "yes"))
            .await;
        assert_eq!(e.reads(who).await.0, 200);
        let asked = program.asked();
        asked.last().unwrap()["input"]["resource"]["tags"].clone()
    };
    e.tagged(&org(), &env, "dev", None).await;
    let on_prod = naming(&env, Some("prod"));
    assert_eq!(
        sent("a", on_prod.clone()).await,
        json!({"env": "(another value)"})
    );
    assert_eq!(
        sent("b", naming(&env, Some("dev"))).await,
        json!({"env": "dev"}),
        "of the organization"
    );
    e.tagged(&web(), &env, "prod", None).await;
    assert_eq!(sent("c", on_prod.clone()).await, json!({"env": "prod"}));
    assert_eq!(sent("d", naming(&team, Some("a"))).await, json!({}));

    let mut other_key = on_prod.clone();
    other_key["formula"]["tags"][0]["key_uid"] = json!(Uuid::from_u128(99));
    assert_eq!(sent("e", other_key.clone()).await, json!({}));
    let mut other_value = on_prod.clone();
    other_value["formula"]["tags"][0]["values"][0]["uid"] = json!(Uuid::from_u128(99));
    assert_eq!(
        sent("f", other_value).await,
        json!({"env": "(another value)"})
    );

    // Two that mean another tag by one name: neither gets the other's.
    let both = "g";
    e.grant_under(&org(), "viewer", both, with_text(on_prod, "no"))
        .await;
    e.grant_under(&web(), "viewer", both, with_text(other_key, "yes"))
        .await;
    open(&e.reads(both).await);
    assert_eq!(texts(program.asked().last().unwrap()), ["no"]);
    // The same of two that ask for no value: only whether the node has the tag.
    let is_there = naming(&env, None);
    let mut is_another = is_there.clone();
    is_another["formula"]["tags"][0]["key_uid"] = json!(Uuid::from_u128(99));
    let both = "h";
    e.grant_under(&org(), "viewer", both, with_text(is_there, "no"))
        .await;
    e.grant_under(&web(), "viewer", both, with_text(is_another, "yes"))
        .await;
    open(&e.reads(both).await);
    assert_eq!(texts(program.asked().last().unwrap()), ["no"]);
    e.store.shutdown().await.unwrap();
}

/// Who gives a role is refused by a rule that denies them a permission of it, as its condition says:
/// one that is not about what they ask for itself is asked too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rule_on_what_a_role_has_is_asked_when_it_is_given() {
    let mut e = Env::new().await;
    let program = e.judged_by(all_said);
    e.grant(&org(), "admin", "ada").await;
    for (text, want) in [("yes", 403), ("costly", 503), ("no", 200)] {
        let mut rule = e.rule_on(&org(), "r").await;
        rule["spec"]["sets"] = json!([]);
        rule["spec"]["permissions"] = json!(["network.networks.create"]);
        rule["condition"] = cond(text);
        e.put_rule("r", rule.to_string().into_bytes()).await;
        let got = e
            .sends_as("ada", "POST", ACME, give("editor", "user", "x"))
            .await;
        assert_eq!(got.0, want, "{text}: {}", got.1);
        if want == 503 {
            open(&got);
        }
        // None of what this one has is denied.
        let before = program.asked().len();
        let other = give("auditor", "user", text);
        let got = e.sends_as("ada", "POST", ACME, other).await;
        assert_eq!(got.0, 200, "{text}: {}", got.1);
        assert_eq!(program.asked().len(), before);
        e.no_rule("r").await;
    }
    e.store.shutdown().await.unwrap();
}

/// What a handler asks besides, when it has no answer. The policy of a project is answered with its own
/// role bindings, and those above it are said to be hidden, as from who may not list them. A role that
/// somebody has already is refused as that, without saying which role binding gives it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_is_told_besides_does_not_wait_for_an_answer() {
    let mut e = Env::new().await;
    let _program = e.judged_by(all_said);
    e.grant(&org(), "viewer", "vic").await;
    let policy = "/v1/orgs/acme/projects/web/policy";
    for (who, text, shown) in [
        ("pat", "yes", true),
        ("pit", "no", false),
        ("pol", "costly", false),
    ] {
        e.grant(&web(), "auditor", who).await;
        e.grant_under(&org(), "auditor", who, cond(text)).await;
        let (status, v) = e.sends_as(who, "GET", policy, json!(null)).await;
        assert_eq!(status, 200, "{text}: {v}");
        let all = v["bindings"].as_array().unwrap();
        let is_above = |b: &Value| b["metadata"]["node"] == json!(node(&org()));
        assert_eq!(all.iter().any(is_above), shown, "{text}: {v}");
        assert_eq!(v["inherited_hidden"], json!(!shown), "{text}");
    }

    e.grant(&org(), "granter", "ann").await;
    e.grant(&org(), "viewer", "ann").await;
    let ann = As(e.user("ann").0, with_granter());
    let body = give("viewer", "user", "vic");
    for (text, says_which) in [("costly", false), ("yes", true)] {
        e.grant_under(&org(), "auditor", "ann", cond(text)).await;
        let (status, _, v) = e.call(ann.clone(), "POST", ACME, body.clone()).await;
        assert_eq!(status, StatusCode::CONFLICT, "{text}: {v}");
        let which = &parsed(&v)["error"]["details"][0]["metadata"]["role_binding"];
        assert_eq!(which.is_string(), says_which, "{text}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// What holds a delete back is not named while it is not known whether the caller may see it, and the
/// delete is refused as ever, not to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn what_holds_a_delete_back_is_not_named_without_an_answer() {
    let mut e = Env::new().await;
    let _program = e.judged_by(all_said);
    e.role("ops", 1, &["network.networks.list"]).await;
    e.role("remover", 2, &["iam.roles.delete"]).await;
    let id = e.give_own(ACME, "ops", "ann").await;
    for (text, named) in [("costly", false), ("no", false), ("yes", true)] {
        e.give_own(ACME, "remover", text).await;
        e.grant_under(&org(), "auditor", text, cond(text)).await;
        let ops = "/v1/orgs/acme/roles/ops";
        let (status, v) = e.sends_as(text, "DELETE", ops, json!({})).await;
        assert_eq!(status, 400, "{text}: {v}");
        assert!(v.to_string().contains("is given to someone"), "{text}: {v}");
        assert_eq!(v.to_string().contains(&id), named, "{text}: {v}");
    }
    e.store.shutdown().await.unwrap();
}

/// The list of an organization's suspensions, which no deny rule can keep from anybody, still needs a role:
/// whose only one has a condition without an answer is told to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_suspensions_are_shown_when_the_only_role_is_known_to_count() {
    let mut e = Env::new().await;
    let _program = e.judged_by(all_said);
    for (text, want) in [("yes", 200), ("no", 403), ("costly", 503)] {
        e.grant_under(&org(), "viewer", text, cond(text)).await;
        let got = e
            .sends_as(text, "GET", "/v1/orgs/acme/suspensions", json!(null))
            .await;
        assert_eq!(got.0, want, "{text}: {}", got.1);
        if want == 503 {
            open(&got);
        }
    }
    e.store.shutdown().await.unwrap();
}

/// A change that says what only the server sets is compared with what is there, for who may read it:
/// while it is not known whether they may, it is to come again, and nothing is changed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_change_waits_to_know_whether_its_caller_may_read() {
    let mut e = Env::new().await;
    let _program = e.judged_by(all_said);
    let made = e.status(Roles::default(), "POST", NEW_NETWORK).await;
    assert_eq!(made, 200);
    let one = format!("{NETWORKS}/n1");
    let stored = async || {
        let key = at("network/orgs/acme/projects/web/networks/n1");
        e.store.get(&key).await.unwrap().unwrap()
    };
    let before = stored().await;
    e.role("changer", 1, &["network.networks.update"]).await;
    let change = json!({"labels": {"a": "b"}, "metadata": {"name": "n1"}});
    for (who, want) in [("no", 400), ("costly", 503), ("yes", 200)] {
        e.give_own(ACME, "changer", who).await;
        e.grant_under(&web(), "viewer", who, cond(who)).await;
        let got = e.sends_as(who, "PATCH", &one, change.clone()).await;
        assert_eq!(got.0, want, "{who}: {}", got.1);
        if want == 503 {
            open(&got);
        }
        assert_eq!(stored().await != before, want == 200, "{who}");
    }
    e.store.shutdown().await.unwrap();
}

/// All the conditions that an organization and a project can have, with formulas that are the longest
/// as JSON, are asked in one decision: in three requests, none too large for the program.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_most_conditions_that_can_be_stored_are_all_asked() {
    let mut e = Env::new().await;
    let program = e.judged_by(|r| {
        let no = texts(r).iter().map(|_| json!({"value": false})).collect();
        Some(no)
    });
    // A string of quotes: one that is not closed is asked of no program.
    let quotes = |n: usize, len: usize| {
        let start = format!("{n} == '");
        format!("{start}{}'", "\"".repeat(len - start.len() - 1))
    };
    let mut n = 100;
    for on in [org(), web()] {
        for _ in 0..MAX_CONDITIONS_PER_NODE {
            n += 1;
            // 16 KiB for all of them, where a quote takes two.
            e.grant_under(&on, "editor", "eve", cond(&quotes(n, 200)))
                .await;
        }
    }
    for i in 0..MAX_DENY_RULES_PER_ORGANIZATION {
        n += 1;
        e.rule_naming(&web(), &format!("r{i}"), cond(&quotes(n, MAX_FORMULA_LEN)))
            .await;
    }
    let got = e.sends_as("eve", "POST", NEW_NETWORK, network()).await;
    assert_eq!(got.0, 403, "{}", got.1);
    let mut asked: Vec<_> = program
        .asked()
        .iter()
        .map(|r| texts(r).iter().map(|&t| t.to_owned()).collect::<Vec<_>>())
        .collect();
    asked.sort();
    assert_eq!(asked.iter().map(Vec::len).collect::<Vec<_>>(), [32; 3]);
    let mut asked = asked.concat();
    asked.sort();
    asked.dedup();
    assert_eq!(asked.len(), 96);
    e.store.shutdown().await.unwrap();
}

/// The log says which role binding or deny rule had no answer and why, once in a while, and never what
/// its formula is.
#[tokio::test]
async fn a_condition_without_an_answer_is_in_the_log() {
    let mut e = Env::new().await;
    let _program = e.judged_by(all_said);
    let (_set, lines) = crate::places::tests::logged("a condition had no answer");
    let binding = e
        .grant_under(&web(), "viewer", "eve", cond("costly secret-text"))
        .await;
    e.grant(&org(), "admin", "ada").await;
    e.rule_naming(&org(), "r", cond("costly secret-text")).await;
    for _ in 0..2 {
        open(&e.reads("eve").await);
        open(&e.sends_as("ada", "POST", NEW_NETWORK, network()).await);
    }
    let lines = lines();
    assert_eq!(lines.len(), 2, "{lines:?}");
    let of = format!("orgs/acme/projects/web/roleBindings/{binding}");
    assert!(lines[0].contains(&of), "{lines:?}");
    assert!(lines[1].contains("orgs/acme/denyRules/r"), "{lines:?}");
    for line in lines {
        assert!(line.contains("TooComplex"), "{line}");
        assert!(!line.contains("secret-text"), "{line}");
    }
    e.store.shutdown().await.unwrap();
}

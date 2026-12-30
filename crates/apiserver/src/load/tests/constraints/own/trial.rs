//! A formula tried on one object ([`crate::custom_constraints`], `POST .../constraints/custom:test`): it
//! says what a limit with it would say, and does nothing else.

use super::*;

const TEST: &str = "/v1/orgs/acme/constraints/custom:test";

/// The object `one` of the kind `plural`, given.
fn given(plural: &str, spec: &Value) -> Value {
    json!({kind_of(plural): {"name": "one", "spec": spec}})
}

fn existing(plural: &str, name: &str) -> Value {
    json!({"kind": kind_of(plural), "project": "web", "name": name})
}

impl Env {
    async fn result(&self, body: Value) -> Value {
        let (status, said) = self.ask("POST", TEST, body.clone()).await;
        assert_eq!(status, 200, "{body}: {said}");
        said["result"].clone()
    }
}

/// #561: of each kind, an object that is given and one that exists are read as a create of it is, tags
/// too, and a change as an update is. Nothing is stored, and the limits that are stored are not asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_formula_is_tried_on_what_a_limit_would_read() {
    let (e, program) = with_program().await;
    let key = json!({"name": "env", "values": [{"name": "dev"}]});
    for (uri, body) in [
        ("/v1/orgs/acme/tagKeys", key),
        (TAGS, json!({"key": "env", "value": "dev"})),
    ] {
        assert_eq!(e.ask("POST", uri, body).await.0, 200);
    }
    let input = || program.asked().pop().unwrap()["input"].clone();
    // A formula that no limit has takes the place of none that one has: the program does not keep it.
    let keeps = || program.asked().pop().unwrap()["keep"].as_bool().unwrap();
    // The words of it make a limit read the tags.
    let reads_all = "true // project.tags";
    let project = json!({"name": "web", "tags": {"env": "dev"}});
    for (kind, spec, no) in kinds() {
        let of = kind_of(kind);
        e.own(&[("x", of, BOTH, reads_all)]).await;
        assert_eq!(e.create(kind, "one", &spec).await.0, 200, "{kind}");
        let made = input();
        assert!(keeps(), "{kind}: a create");
        assert_eq!(made["project"], project);
        let labels = json!({"labels": {"a": "b"}});
        assert_eq!(e.patch(kind, "one", labels).await.0, 200, "{kind}");
        let changed = input();
        assert!(keeps(), "{kind}: an update");
        assert_eq!(changed["request"]["method"], "update");

        e.own(&[("x", of, BOTH, "false")]).await;
        let (before, limits) = (e.made().await, e.store.get(&at(OWN)).await.unwrap());
        let mut labelled = given(kind, &spec);
        let given = given(kind, &spec);
        labelled[of]["labels"] = json!({"a": "b"});
        for (formula, want) in [
            (reads_all, "true"),
            (no, "false"),
            ("resource.labels.none == 'a'", "no_answer"),
        ] {
            let asked = json!({"expression": formula, "object": given, "project": project});
            assert_eq!(e.result(asked).await, want, "{kind}: {formula}");
            assert_eq!(input(), made, "{kind}: given");
            assert!(!keeps(), "{kind}: given");
            let asked = json!({"expression": formula, "existing": existing(kind, "one")});
            assert_eq!(e.result(asked).await, want, "{kind}: {formula}");
            let mut as_it_is = made.clone();
            as_it_is["resource"]["labels"] = json!({"a": "b"});
            assert_eq!(input(), as_it_is, "{kind}: existing");
            assert!(!keeps(), "{kind}: existing");
        }
        // What exists has the label already: put without it, it is changed the other way.
        let back = json!({
            "expression": "old.labels.a == 'b'", "object": given, "existing": existing(kind, "one"),
        });
        assert_eq!(e.result(back).await, "true", "{kind}");
        let mut other_way = changed.clone();
        other_way["old"] = changed["resource"].clone();
        other_way["resource"] = changed["old"].clone();
        assert_eq!(input(), other_way, "{kind}: a change");
        assert!(!keeps(), "{kind}: a change");
        assert_eq!(e.made().await, before, "{kind}");
        assert_eq!(e.store.get(&at(OWN)).await.unwrap(), limits, "{kind}");
    }
    e.store.shutdown().await.unwrap();
}

/// User data and keys in what is given reach no formula, nor an answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trial_shows_the_program_no_user_data() {
    let (e, program) = with_program().await;
    let mut spec = instance(1, 64, 1);
    spec["user_data"] = json!("#cloud-config\n# hush");
    let asked = json!({
        "expression": "resource.spec.user_data == 'x'",
        "object": given("instances", &spec), "project": {"name": "web"},
    });
    let (status, said) = e.ask("POST", TEST, asked).await;
    let why = "it reads a key that is not there: ask 'key' in the map first";
    assert_eq!(said, json!({"result": "no_answer", "reason": why}));
    assert_eq!(status, 200);
    let asked = format!("{:?}", program.asked());
    assert!(asked.contains("vcpus") && !asked.contains("hush"));
    e.store.shutdown().await.unwrap();
}

/// #561: a trial is for whoever may make a limit. Of an object that exists it says no more than its
/// caller may read, of the object and of its project's tags, and whether it is there neither. No
/// program is asked for who may not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trial_says_nothing_that_its_caller_may_not_read() {
    let (e, program) = with_program().await;
    for (who, role) in [("ann", "admin"), ("vera", "viewer")] {
        e.grant(&org(), role, who).await;
    }
    for (kind, spec, _) in kinds() {
        assert_eq!(e.create(kind, "one", &spec).await.0, 200, "{kind}");
    }
    let on =
        |kind: &str, name: &str| json!({"expression": "true", "existing": existing(kind, name)});
    let object = given("volumes", &volume(1));
    let alone = json!({"expression": "true", "object": object, "project": {"name": "web"}});
    let try_as = async |who: &str, body: &Value| {
        let (status, _, said) = e.call(e.user(who), "POST", TEST, body.clone()).await;
        (status.as_u16(), said)
    };
    for who in ["vera", "nobody"] {
        for body in [&alone, &on("volumes", "one")] {
            assert_eq!(try_as(who, body).await.0, 403, "{who}: {body}");
        }
    }
    assert!(program.asked().is_empty());

    let reads = [
        "compute.instances.get",
        "storage.volumes.get",
        "compute.images.get",
        "network.networks.get",
    ];
    for ((kind, _, _), read) in kinds().into_iter().zip(reads) {
        assert_eq!(try_as("ann", &on(kind, "one")).await.0, 200, "{kind}");
        assert_eq!(try_as("ann", &on(kind, "none")).await.0, 404, "{kind}");
        for denied in [read, "iam.tagKeys.list"] {
            let mut rule = e.rule_on(&web(), "hidden").await;
            rule["spec"]["sets"] = json!([]);
            rule["spec"]["permissions"] = json!([denied]);
            e.put_rule("hidden", rule.to_string().into_bytes()).await;
            let asked = program.asked().len();
            let refused = try_as("ann", &on(kind, "one")).await;
            assert_eq!(refused.0, 403, "{kind}, {denied}: {}", refused.1);
            assert!(refused.1.contains(denied), "{}", refused.1);
            assert_eq!(try_as("ann", &on(kind, "none")).await, refused, "{kind}");
            assert_eq!(program.asked().len(), asked, "{kind}, {denied}");
            // What is given says nothing of what is there.
            assert_eq!(try_as("ann", &alone).await.0, 200, "{kind}, {denied}");
            e.no_rule("hidden").await;
        }
    }
    let mut elsewhere = on("volumes", "one");
    elsewhere["existing"]["project"] = json!("none");
    assert_eq!(try_as("ann", &elsewhere).await.0, 404);

    let asked = program.asked().len();
    let suspension = e.suspension_to(&org(), "changes").await;
    for body in [&alone, &on("volumes", "one")] {
        let (status, said) = try_as("ann", body).await;
        assert_eq!(status, 403, "{said}");
        assert!(said.contains("SUSPENDED"), "{said}");
    }
    assert_eq!(program.asked().len(), asked);
    e.resume(&suspension).await;
    assert_eq!(try_as("ann", &alone).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// What cannot be kept is refused as at a save, and what a create of the object would be too, before
/// the program is asked. Without the program's answer it is said to come again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trial_is_refused_as_a_save_and_a_create_are() {
    let mut e = env().await;
    let program = FormulaProgram::start(e._dir.path().join("formulas"), |request| {
        match (request["op"] == "check", request["formulas"][0].as_str()?) {
            (true, "'syntax'") => Some(json!([{"failed": "syntax", "at": 4}])),
            (true, "'deep'") => Some(json!([{"names": [], "depth": 1000, "nodes": 1}])),
            (true, "'late check'") => Some(json!([{"failed": "too_slow"}])),
            (false, "'ends'") => None,
            (false, "'zero'") => Some(json!([{"failed": "arithmetic", "at": 6}])),
            (false, "'long'") => Some(json!([{"failed": "too_complex"}])),
            (false, "'other'") => Some(json!([{"failed": "other"}])),
            _ => runs(request),
        }
    });
    e.st.formulas = program.formulas();
    let on_true = |object: &Value| json!({"expression": "true", "object": object, "project": {"name": "web"}});
    let good = on_true(&given("volumes", &volume(1)));
    let with = |formula: &str| {
        let mut body = good.clone();
        body["expression"] = json!(formula);
        body
    };
    for (formula, calls, why) in [
        ("(", 0, "expression has a bracket"),
        (
            "'syntax'",
            1,
            "expression is not a formula in CEL, at character 5",
        ),
        ("'deep'", 1, "expression is too long or too deep"),
    ] {
        let before = program.asked().len();
        let (status, said) = e.ask("POST", TEST, with(formula)).await;
        assert_eq!(status, 400, "{formula}: {said}");
        let message = said["error"]["message"].as_str().unwrap();
        assert!(message.starts_with(why), "{message}");
        assert_eq!(program.asked().len() - before, calls, "{formula}");
    }
    for (formula, why) in [
        (
            "'zero'",
            "it divides by zero, or a number is too large, at character 7",
        ),
        ("'long'", "it has too much to go through"),
        ("'other'", "it cannot be run on this object"),
    ] {
        let said = e.ask("POST", TEST, with(formula)).await;
        let want = json!({"result": "no_answer", "reason": why});
        assert_eq!(said, (200, want), "{formula}");
    }

    let before = program.asked().len();
    let mut label = given("volumes", &volume(1));
    label["volume"]["labels"] = json!({"NOT ONE": "a"});
    let mut unknown = given("volumes", &volume(1));
    unknown["volume"]["spec"]["sise_gib"] = json!(1);
    let mut disk = instance(1, 64, 1);
    disk["boot_disk"] = json!({"volume_type": "fast", "size_gib": 10, "image": {"name": "debian"}});
    let mut long = given("instances", &disk);
    assert_eq!(e.ask("POST", TEST, on_true(&long)).await.0, 200);
    long["instance"]["name"] = json!("a".repeat(60));
    let (_, said) = e.ask("POST", TEST, on_true(&long)).await;
    let message = said["error"]["message"].as_str().unwrap();
    assert!(message.contains("too long for its boot disk"), "{message}");
    let before = before + 2;
    for object in [
        long,
        given("volumes", &volume(0)),
        given("instances", &instance(0, 64, 1)),
        given("images", &image(Some("ftp://images.example/a"))),
        given("networks", &json!({"private": {"cidr": "10.0.0.0/31"}})),
        label,
        unknown,
    ] {
        let body = on_true(&object);
        let (status, said) = e.ask("POST", TEST, body.clone()).await;
        assert_eq!(status, 400, "{body}: {said}");
    }
    assert_eq!(program.asked().len(), before);

    let waits = async |e: &Env, formula: &str| {
        let (status, headers, said) = e.call(key(), "POST", TEST, with(formula)).await;
        assert_eq!(status, 503, "{formula}: {said}");
        assert!(headers.contains_key(header::RETRY_AFTER), "{formula}");
        assert!(said.contains("cannot be checked now"), "{said}");
    };
    for formula in ["'late check'", NO_TIME, "'ends'"] {
        waits(&e, formula).await;
    }
    e.st.formulas = crate::Formulas::at(e._dir.path().join("none"), "none".into());
    waits(&e, "true").await;
    assert!(e.store.get(&at(OWN)).await.unwrap().is_none());
    assert!(e.made().await.is_empty());
    e.store.shutdown().await.unwrap();
}

/// #561: a trial takes one of its organization's two turns with the program, from the check to the
/// answer: with two there, a third is told to come again and asks nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_trial_takes_a_turn_of_its_organization() {
    static GO_ON: AtomicBool = AtomicBool::new(false);
    let mut e = env().await;
    let program = FormulaProgram::start(e._dir.path().join("formulas"), |request| {
        // One is held in its check, the other in its run.
        let held = match request["formulas"][0].as_str()? {
            "true" => request["op"] == "check",
            "true && true" => request["op"] == "evaluate",
            _ => false,
        };
        tokio::task::block_in_place(|| {
            while held && !GO_ON.load(Ordering::Relaxed) {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
        });
        runs(request)
    });
    // The third waits as long as in a running program: both turns are held until it is refused.
    e.st.formulas = program.formulas_with_turn_within(torngat_formula_client::ANSWER_WITHIN);
    let try_one = async |formula: &str| {
        let object = given("volumes", &volume(1));
        let body = json!({"expression": formula, "object": object, "project": {"name": "web"}});
        e.ask("POST", TEST, body).await
    };
    let third = async {
        // The check of one, the check and the run of the other: 3, looked at below.
        for _ in 0..4000 {
            if program.asked().len() == 3 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let refused = try_one("false").await;
        let asked = program.asked().len();
        GO_ON.store(true, Ordering::Relaxed);
        (refused, asked)
    };
    let (one, two, (refused, asked)) =
        tokio::join!(try_one("true"), try_one("true && true"), third);
    assert_eq!((refused.0, asked), (503, 3), "{}", refused.1);
    let yes = (200, json!({"result": "true"}));
    assert_eq!((&one, &two), (&yes, &yes));
    assert_eq!(try_one("false").await, (200, json!({"result": "false"})));
    e.store.shutdown().await.unwrap();
}

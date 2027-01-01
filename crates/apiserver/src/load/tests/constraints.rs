//! The constraints of an organization ([`crate::constraints`], #561): their route, and what is refused
//! for them.

use axum::Extension;
use axum::extract::{Query, State};
use serde::de::DeserializeOwned;
use torngat_api::constraints::{ConstraintsRecord, ConstraintsSpec};

use super::*;
use crate::auth::proof::let_in;
use crate::tenancy::race_tests::{Meanwhile, change_state};
use crate::tenancy::resolve;

mod own;

const LIMITS: &str = "/v1/orgs/acme/constraints";
const RECORD: &str = "iam/orgs/acme/constraints";
const PROJECT: &str = "/v1/orgs/acme/projects/web";

/// The administrator's key: decided by the roles.
fn key() -> Roles {
    Roles::default()
}

/// [`Env`], with the volume type `fast` and the provider networks `outside` and `inside`, whose
/// addresses are external and internal.
async fn env() -> Env {
    let e = Env::new().await;
    let platform = |name: &str, spec: Value| {
        let meta = json!({"name": name, "scope": Scope::Platform, "uid": Uuid::now_v7()});
        json!({"metadata": meta, "spec": spec, "status": {}})
    };
    let fast = platform("fast", json!({"pools": []}));
    e.put("platform/volumetypes/fast", fast).await;
    for (name, scope) in [("outside", "external"), ("inside", "internal")] {
        let pool = json!({
            "scope": scope, "cidr": "192.0.2.0/24", "gateway": "192.0.2.1",
            "first": "192.0.2.10", "last": "192.0.2.20",
        });
        let spec = json!({"physnet": "phys", "pool": pool, "tenants": true});
        e.put(
            &format!("platform/providernetworks/{name}"),
            platform(name, spec),
        )
        .await;
    }
    e
}

/// The record of the limits `spec`.
fn record(spec: &Value) -> Vec<u8> {
    let spec: ConstraintsSpec = serde_json::from_value(spec.clone()).unwrap();
    let at = time::OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
    let record = ConstraintsRecord::new(spec, at, "test".into());
    record.encode().unwrap()
}

fn volume(gib: u64) -> Value {
    json!({"volume_type": "fast", "size_gib": gib})
}

fn instance(vcpus: u32, memory_mib: u64, boot_gib: u64) -> Value {
    json!({"vcpus": vcpus, "memory_mib": memory_mib, "boot_disk": volume(boot_gib)})
}

fn image(url: Option<&str>) -> Value {
    let mut source = json!({"checksum": {"sha256": "0".repeat(64)}});
    if let Some(url) = url {
        source["url"] = json!(url);
    }
    json!({"volume_type": "fast", "source": source})
}

fn on(network: &str) -> Value {
    json!({"provider": {"network": network}})
}

/// The largest limits that the largest of what is made here is under, and the smallest over.
fn tight() -> Value {
    json!({
        "compute": {
            "project_images": "uploads_only",
            "max_instance": {"vcpus": 2, "memory_mib": 1024},
        },
        "storage": {"max_volume_gib": 10},
        "network": {"external_networks": false},
    })
}

impl Env {
    async fn limit(&self, spec: &Value) {
        self.put_raw(RECORD, record(spec)).await;
    }

    /// The administrator's request: its status and its body.
    async fn ask(&self, method: &str, uri: &str, body: Value) -> (u16, Value) {
        let (status, _, body) = self.call(key(), method, uri, body).await;
        (status.as_u16(), serde_json::from_str(&body).unwrap())
    }

    /// The administrator's create of `new` in the project: its status and its body.
    async fn create(&self, kind: &str, new: &str, spec: &Value) -> (u16, Value) {
        let id = format!("{}_id", kind.strip_suffix('s').unwrap());
        let uri = format!("{PROJECT}/{kind}?{id}={new}");
        self.ask("POST", &uri, json!({"spec": spec})).await
    }

    /// The administrator's `method` (`start`, `stop`) of the instance `name`, once the platform is done
    /// with what was asked of it before.
    async fn power(&self, name: &str, method: &str) -> (u16, Value) {
        let key = format!("compute/orgs/acme/projects/web/instances/{name}");
        let read = self.store.get(&at(&key)).await.unwrap().unwrap();
        let mut record: Value = serde_json::from_slice(&read.value).unwrap();
        let status = record["status"].as_object_mut().unwrap();
        status.remove("pending_operation");
        self.put(&key, record).await;
        let uri = format!("{PROJECT}/instances/{name}:{method}");
        self.ask("POST", &uri, json!(null)).await
    }
}

/// The fields and the names of the limits that `answer` says the request goes over.
fn over(answer: &(u16, Value)) -> Vec<(&str, &str)> {
    let error = &answer.1["error"];
    assert_eq!(answer.0, 400, "{error}");
    assert_eq!(error["status"], "CONSTRAINT_VIOLATED", "{error}");
    let detail = &error["details"][0];
    assert_eq!(
        detail["@type"],
        format!("{}/ConstraintViolated", torngat_pki::API_NAME)
    );
    let all = detail["violations"].as_array().unwrap();
    let said = error["message"].as_str().unwrap();
    let mut over = Vec::new();
    for v in all {
        let text = |name: &str| v[name].as_str().unwrap();
        let (field, limit) = (text("field"), text("constraint"));
        assert_eq!(text("set_on"), "orgs/acme", "{error}");
        assert!(said.contains(field) && said.contains(limit), "{error}");
        over.push((field, limit));
    }
    over
}

/// Nobody set any: every limit is what it is by default, and lets everything be made. The first
/// `PUT` is on the etag of that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_absent_record_is_every_default() {
    let e = env().await;
    let (status, none) = e.ask("GET", LIMITS, json!(null)).await;
    assert_eq!(status, 200, "{none}");
    let defaults = serde_json::to_value(ConstraintsSpec::default()).unwrap();
    let etag = crate::revision::etag(testing::cluster(), 0);
    assert_eq!(none, json!({"spec": defaults, "etag": etag}));
    // Nor does a quota stop what is made here.
    let free: serde_json::Map<_, _> = ["vcpus", "memory_mib", "storage_gib"]
        .map(|of| (of.to_owned(), json!("unlimited")))
        .into_iter()
        .collect();
    let quota = json!({"v": 1, "of": e.acme, "limits": free, "by": "operator",
        "time": "2026-01-01T00:00:00Z"});
    e.put("quotas/orgs/acme", quota).await;
    for (kind, spec) in [
        ("instances", instance(512, 1024 * 1024, 65536)),
        ("volumes", volume(65536)),
        ("images", image(Some("https://images.example/a"))),
        ("networks", on("outside")),
    ] {
        let made = e.create(kind, "new", &spec).await;
        assert_eq!(made.0, 200, "{kind}: {}", made.1);
    }
    let put = json!({"spec": tight(), "etag": none["etag"]});
    let (status, set) = e.ask("PUT", LIMITS, put).await;
    assert_eq!((status, &set["spec"]), (200, &tight()), "{set}");
    // Who set them is in the record, and not in the answer, which every member reads.
    let stored = e.store.get(&at(RECORD)).await.unwrap().unwrap();
    let stored = ConstraintsRecord::decode(&stored.value).unwrap();
    assert_eq!(stored.updated_by, testing::principal().author());
    assert!(
        set["update_time"].is_string() && set.get("updated_by").is_none(),
        "{set}"
    );
    assert_eq!(e.ask("GET", LIMITS, json!(null)).await, (200, set));
    e.store.shutdown().await.unwrap();
}

/// The etag of the last read is required: a change made since is not lost, and of two that set the
/// first limits one does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_constraints_put_needs_its_etag() {
    let e = env().await;
    let (_, none) = e.ask("GET", LIMITS, json!(null)).await;
    let put = |etag: &Value, gib| {
        let spec = json!({"storage": {"max_volume_gib": gib}});
        json!({"spec": spec, "etag": etag})
    };
    for bad in [
        json!({"spec": {}}),
        json!({"spec": {}, "etag": null}),
        json!({"spec": {}, "etag": "*"}),
        json!({"spec": {}, "etag": none["etag"], "more": 1}),
        json!({"spec": {"storage": {"max_volume": 1}}, "etag": none["etag"]}),
        json!({"spec": {"storage": {"max_volume_gib": 0}}, "etag": none["etag"]}),
    ] {
        let (status, answer) = e.ask("PUT", LIMITS, bad.clone()).await;
        assert_eq!(status, 400, "{bad}: {answer}");
    }
    let (status, set) = e.ask("PUT", LIMITS, put(&none["etag"], 5)).await;
    assert_eq!(status, 200, "{set}");
    let (status, again) = e.ask("PUT", LIMITS, put(&none["etag"], 6)).await;
    assert_eq!(
        (status, &again["error"]["status"]),
        (409, &json!("ABORTED"))
    );
    let (status, now) = e.ask("PUT", LIMITS, put(&set["etag"], 7)).await;
    assert_eq!(status, 200, "{now}");
    let old = e.ask("PUT", LIMITS, put(&set["etag"], 8)).await;
    assert_eq!(old.0, 409, "{}", old.1);
    assert_eq!(e.ask("GET", LIMITS, json!(null)).await, (200, now));
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_first_puts_make_one_record() {
    let e = env().await;
    let (_, none) = e.ask("GET", LIMITS, json!(null)).await;
    let put = |gib| {
        let spec = json!({"storage": {"max_volume_gib": gib}});
        e.ask("PUT", LIMITS, json!({"spec": spec, "etag": none["etag"]}))
    };
    let (a, b) = tokio::join!(put(1), put(2));
    let won = if a.0 == 200 { &a } else { &b };
    let lost = if a.0 == 200 { &b } else { &a };
    assert_eq!((won.0, lost.0), (200, 409), "{a:?} {b:?}");
    assert_eq!(e.ask("GET", LIMITS, json!(null)).await, *won);
    e.store.shutdown().await.unwrap();
}

/// What a request goes over is all said at once, each with its limit. The boot disk of an instance is
/// a volume like another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_violation_is_listed() {
    let e = env().await;
    e.limit(&tight()).await;
    let cpus = ("spec.vcpus", "compute.max_instance");
    let memory = ("spec.memory_mib", "compute.max_instance");
    let boot = ("spec.boot_disk.size_gib", "storage.max_volume_gib");
    for (spec, want) in [
        (instance(3, 1025, 11), vec![cpus, memory, boot]),
        (instance(2, 1025, 10), vec![memory]),
        (instance(2, 1024, 11), vec![boot]),
    ] {
        let answer = e.create("instances", "new", &spec).await;
        assert_eq!(over(&answer), want);
    }
    let answer = e.create("instances", "new", &instance(3, 64, 11)).await;
    assert_eq!(
        answer.1["error"]["message"],
        "spec.vcpus is 3: orgs/acme allows at most 2 (compute.max_instance); \
         spec.boot_disk.size_gib is 11: orgs/acme allows at most 10 (storage.max_volume_gib)"
    );
    assert_eq!(
        answer.1["error"]["details"][0]["violations"][0]["limit"],
        "2"
    );
    let answer = e.create("volumes", "new", &volume(11)).await;
    assert_eq!(over(&answer), [("spec.size_gib", "storage.max_volume_gib")]);
    // At the limits, all is made.
    for (kind, spec) in [
        ("instances", instance(2, 1024, 10)),
        ("volumes", volume(10)),
    ] {
        let made = e.create(kind, "new", &spec).await;
        assert_eq!(made.0, 200, "{kind}: {}", made.1);
    }
    e.store.shutdown().await.unwrap();
}

/// What exists stays above a limit that is set later: it is changed, and made smaller, and only what
/// makes it larger is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_constraint_is_checked_when_its_field_rises() {
    let e = env().await;
    for (kind, spec) in [
        ("instances", instance(8, 8192, 20)),
        ("volumes", volume(20)),
    ] {
        let made = e.create(kind, "old", &spec).await;
        assert_eq!(made.0, 200, "{kind}: {}", made.1);
    }
    e.limit(&tight()).await;
    let patch = async |kind: &str, body: Value| {
        let uri = format!("{PROJECT}/{kind}/old");
        e.ask("PATCH", &uri, body).await
    };
    // Stopped, it is started again above them too.
    for method in ["stop", "start"] {
        let asked = e.power("old", method).await;
        assert_eq!(asked.0, 200, "{method}: {}", asked.1);
    }
    // Its size changes only while no start is asked: a stop takes the place of that one.
    let stop = format!("{PROJECT}/instances/old:stop");
    let stopped = e.ask("POST", &stop, json!(null)).await;
    assert_eq!(stopped.0, 200, "{}", stopped.1);
    for (kind, body) in [
        ("instances", json!({"labels": {"env": "dev"}})),
        ("instances", json!({"spec": instance(8, 8192, 20)})),
        ("instances", json!({"spec": instance(4, 8192, 20)})),
        ("volumes", json!({"labels": {"env": "dev"}})),
        ("volumes", json!({"spec": volume(15)})),
    ] {
        let changed = patch(kind, body.clone()).await;
        assert_eq!(changed.0, 200, "{body}: {}", changed.1);
    }
    let cpus = ("spec.vcpus", "compute.max_instance");
    let memory = ("spec.memory_mib", "compute.max_instance");
    let boot = ("spec.boot_disk.size_gib", "storage.max_volume_gib");
    for (kind, spec, want) in [
        ("instances", instance(5, 64, 20), vec![cpus]),
        ("instances", instance(4, 8193, 20), vec![memory]),
        ("instances", instance(4, 8192, 21), vec![boot]),
        (
            "volumes",
            volume(16),
            vec![("spec.size_gib", "storage.max_volume_gib")],
        ),
    ] {
        assert_eq!(over(&patch(kind, json!({"spec": spec})).await), want);
    }
    // Below the limit, it rises up to it.
    for (cpus, status) in [(1, 200), (2, 200), (3, 400)] {
        let spec = json!({"spec": instance(cpus, 64, 20)});
        assert_eq!(patch("instances", spec).await.0, status, "{cpus}");
    }
    // A patch of one field: only that one is asked about, also beside a disk that is over the limit.
    for (spec, want) in [
        (json!({"memory_mib": 128}), vec![]),
        (json!({"vcpus": 3}), vec![cpus]),
        (json!({"boot_disk": {"size_gib": 21}}), vec![boot]),
    ] {
        let changed = patch("instances", json!({"spec": spec})).await;
        if want.is_empty() {
            assert_eq!(changed.0, 200, "{spec}: {}", changed.1);
        } else {
            assert_eq!(over(&changed), want, "{spec}");
        }
    }
    e.store.shutdown().await.unwrap();
}

/// Where a project's images come from; the platform's are not concerned. A description changes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_image_s_source_is_checked_at_its_create() {
    let e = env().await;
    let fetched = image(Some("https://images.example/a"));
    let from = |p: &str| json!({"compute": {"project_images": p}});
    let source = [("spec.source", "compute.project_images")];
    assert_eq!(e.create("images", "old", &fetched).await.0, 200);
    for (limit, new, by_url, uploaded) in [
        ("any", "a", true, true),
        ("uploads_only", "b", false, true),
        ("none", "c", false, false),
    ] {
        e.limit(&from(limit)).await;
        for (spec, may, name) in [(&fetched, by_url, "url"), (&image(None), uploaded, "up")] {
            let answer = e.create("images", &format!("{new}-{name}"), spec).await;
            if may {
                assert_eq!(answer.0, 200, "{limit} {name}: {}", answer.1);
            } else {
                assert_eq!(over(&answer), source, "{limit} {name}");
            }
        }
    }
    let mut described = fetched.clone();
    described["description"] = json!("mine");
    let uri = format!("{PROJECT}/images/old");
    let changed = e.ask("PATCH", &uri, json!({"spec": described})).await;
    assert_eq!(changed.0, 200, "{}", changed.1);
    let uri = "/v1/platform/images?image_id=debian";
    let made = e.ask("POST", uri, json!({"spec": fetched})).await;
    assert_eq!(made.0, 200, "{}", made.1);
    e.store.shutdown().await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_new_network_on_an_external_pool() {
    let e = env().await;
    assert_eq!(e.create("networks", "old", &on("outside")).await.0, 200);
    e.limit(&json!({"network": {"external_networks": false}}))
        .await;
    let answer = e.create("networks", "new", &on("outside")).await;
    let want = [("spec.provider.network", "network.external_networks")];
    assert_eq!(over(&answer), want);
    let private = json!({"private": {"cidr": "10.0.0.0/24"}});
    for (name, spec) in [("in", on("inside")), ("own", private)] {
        let made = e.create("networks", name, &spec).await;
        assert_eq!(made.0, 200, "{name}: {}", made.1);
    }
    let labels = json!({"labels": {"env": "dev"}});
    let old = format!("{PROJECT}/networks/old");
    assert_eq!(e.ask("PATCH", &old, labels).await.0, 200);
    e.store.shutdown().await.unwrap();
}

/// Limits that cannot be read are not taken for none: what they would be asked for is refused, and
/// nothing else is. They are set again with the etag of what is there.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unreadable_record_is_replaceable() {
    let e = env().await;
    assert_eq!(e.create("volumes", "old", &volume(20)).await.0, 200);
    let mut later: Value = serde_json::from_slice(&record(&tight())).unwrap();
    later["v"] = json!(2);
    for bad in [b"{".to_vec(), later.to_string().into_bytes()] {
        e.put_raw(RECORD, bad).await;
        for (kind, spec) in [
            ("instances", instance(1, 64, 1)),
            ("volumes", volume(1)),
            ("images", image(None)),
            ("networks", on("inside")),
        ] {
            let refused = e.create(kind, "new", &spec).await;
            assert_eq!(refused.0, 503, "{kind}: {}", refused.1);
            let error = &refused.1["error"];
            let why = "the constraints of orgs/acme cannot be read, so nothing was made or changed: its \
                       administrator sets them again";
            assert_eq!(error["message"], why, "{kind}");
            assert_eq!(
                error["details"][0]["reason"], "CONSTRAINTS_UNREADABLE",
                "{kind}"
            );
        }
        // To come again does not help, and nobody is told to. Who may not make it is not told at all.
        let uri = format!("{PROJECT}/volumes?volume_id=new");
        let body = json!({"spec": volume(1)});
        let (status, headers, _) = e.call(key(), "POST", &uri, body.clone()).await;
        assert_eq!(status, 503);
        assert!(!headers.contains_key(header::RETRY_AFTER));
        let (status, _, said) = e.call(e.user("nobody"), "POST", &uri, body).await;
        assert_eq!(status, 403, "{said}");
        assert!(!said.contains("limits"), "{said}");
        let old = format!("{PROJECT}/volumes/old");
        let grown = e.ask("PATCH", &old, json!({"spec": volume(21)})).await;
        assert_eq!(grown.0, 503, "{}", grown.1);
        let reason = &grown.1["error"]["details"][0]["reason"];
        assert_eq!(reason, "CONSTRAINTS_UNREADABLE");
        let labels = json!({"labels": {"at": Uuid::now_v7()}});
        assert_eq!(e.ask("PATCH", &old, labels).await.0, 200);

        let (status, seen) = e.ask("GET", LIMITS, json!(null)).await;
        assert_eq!(status, 200, "{seen}");
        assert_eq!(seen, json!({"etag": seen["etag"], "unreadable": true}));
        let put = json!({"spec": tight(), "etag": seen["etag"]});
        let (status, set) = e.ask("PUT", LIMITS, put).await;
        assert_eq!((status, &set["spec"]), (200, &tight()), "{set}");
        assert_eq!(
            over(&e.create("volumes", "new", &volume(11)).await).len(),
            1
        );
    }
    e.store.shutdown().await.unwrap();
}

/// The limits as they were read are taken when they are set, what only the platform sets with them.
/// Another value of that is refused by its name, and a field they do not have too. `null` is no
/// limit.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_limits_are_taken_as_they_were_read() {
    let e = env().await;
    let read = async || e.ask("GET", LIMITS, json!(null)).await.1;
    // None set, then some.
    for spec in [None, Some(tight())] {
        if let Some(spec) = spec {
            e.limit(&spec).await;
        }
        let whole = read().await;
        let (status, set) = e.ask("PUT", LIMITS, whole.clone()).await;
        assert_eq!((status, &set["spec"]), (200, &whole["spec"]), "{set}");
        // What was read then is of other limits now.
        let (status, said) = e.ask("PUT", LIMITS, whole).await;
        assert_eq!((status, &said["error"]["status"]), (409, &json!("ABORTED")));
    }
    let now = read().await;
    for (field, value) in [
        ("update_time", json!("2026-01-01T00:00:00Z")),
        ("update_time", json!(null)),
        ("unreadable", json!(true)),
    ] {
        let mut sent = now.clone();
        sent[field] = value;
        let (status, said) = e.ask("PUT", LIMITS, sent).await;
        let said = said["error"]["message"].as_str().unwrap();
        let named = format!("{field} is not what the object has now: ");
        assert!(status == 400 && said.starts_with(&named), "{said}");
    }
    for field in ["s3cret", "updated_by", "metadata"] {
        let mut sent = now.clone();
        sent[field] = json!("s3cret");
        let (status, said) = e.ask("PUT", LIMITS, sent).await;
        assert_eq!(status, 400, "{field}: {said}");
        assert!(!said.to_string().contains("s3cret"), "{said}");
    }
    assert_eq!(read().await, now);

    let mut sent = now.clone();
    sent["spec"]["storage"]["max_volume_gib"] = json!(null);
    let (status, set) = e.ask("PUT", LIMITS, sent).await;
    assert_eq!(status, 200, "{set}");
    assert_eq!(set["spec"]["storage"]["max_volume_gib"], json!(null));

    // Those that cannot be read have no `spec`: with one, what was read is taken too.
    e.put_raw(RECORD, b"{".to_vec()).await;
    let mut sent = read().await;
    assert_eq!(
        (&sent["unreadable"], sent.get("spec")),
        (&json!(true), None)
    );
    sent["spec"] = tight();
    let (status, set) = e.ask("PUT", LIMITS, sent).await;
    assert_eq!((status, &set["spec"]), (200, &tight()), "{set}");
    e.store.shutdown().await.unwrap();
}

/// Who may change the limits and not read them learns nothing of them by sending what they guess:
/// right or not, what only the platform sets is refused alike.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_that_may_not_be_read_are_not_compared() {
    let e = env().await;
    e.grant(&org(), "admin", "ann").await;
    e.limit(&tight()).await;
    let rule = json!({"node": node(&org()), "spec": {
        "principals": [{"kind": "all"}], "permissions": ["tenancy.constraints.get"],
    }});
    let made = "/v1/orgs/acme/denyRules?deny_rule_id=no-reading";
    let (status, said) = e.ask("POST", made, rule).await;
    assert_eq!(status, 200, "{said}");
    assert_eq!(e.status(e.user("ann"), "GET", LIMITS).await, 403);
    // The key is under no rule, and reads what she would guess.
    let (_, now) = e.ask("GET", LIMITS, json!(null)).await;
    let right = now["update_time"].clone();
    assert!(right.is_string(), "{now}");
    let put = async |update_time: Option<Value>| {
        let mut body = json!({"spec": {}, "etag": now["etag"]});
        if let Some(at) = update_time {
            body["update_time"] = at;
        }
        let (status, _, said) = e.call(e.user("ann"), "PUT", LIMITS, body).await;
        (status, said)
    };
    let blind = put(Some(right)).await;
    assert_eq!(blind.0, 400, "{}", blind.1);
    let only = "a change has only spec, etag";
    assert!(blind.1.contains(only), "{}", blind.1);
    let wrong = json!("2026-01-01T00:00:00Z");
    assert_eq!(put(Some(wrong)).await, blind);
    assert_eq!(e.ask("GET", LIMITS, json!(null)).await, (200, now.clone()));
    let (status, said) = put(None).await;
    assert_eq!(status, 200, "{said}");
    e.store.shutdown().await.unwrap();
}

/// The limits hold for the administrator's key, the administrator of the organization and whoever
/// else may make things. Who may not is told only that; who sees the project reads the limits, and
/// the administrator of the organization alone changes them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_constraint_holds_for_every_caller() {
    let e = env().await;
    e.grant(&org(), "admin", "ann").await;
    e.grant(&org(), "editor", "ed").await;
    e.grant(&org(), "viewer", "vera").await;
    e.grant(&web(), "admin", "pat").await;
    e.limit(&tight()).await;
    let uri = format!("{PROJECT}/volumes?volume_id=new");
    let body = json!({"spec": volume(11)});
    assert_eq!(
        over(&e.create("volumes", "new", &volume(11)).await).len(),
        1
    );
    for who in ["ann", "ed", "pat"] {
        let (status, _, said) = e.call(e.user(who), "POST", &uri, body.clone()).await;
        let said = (status.as_u16(), serde_json::from_str(&said).unwrap());
        assert_eq!(over(&said).len(), 1, "{who}");
    }
    for who in ["vera", "nobody"] {
        let (status, _, said) = e.call(e.user(who), "POST", &uri, body.clone()).await;
        assert_eq!(status, 403, "{who}: {said}");
        for of_limits in ["storage.max", "CONSTRAINT", "at most"] {
            assert!(!said.contains(of_limits), "{who}: {said}");
        }
    }
    let (_, now) = e.ask("GET", LIMITS, json!(null)).await;
    for (who, reads, sets) in [
        ("ed", 200, 403),
        ("vera", 200, 403),
        ("pat", 403, 403),
        ("nobody", 403, 403),
        ("ann", 200, 200),
    ] {
        let (status, _, said) = e.call(e.user(who), "GET", LIMITS, json!(null)).await;
        assert_eq!(status, reads, "{who}: {said}");
        let put = json!({"spec": {}, "etag": now["etag"]});
        let (status, _, said) = e.call(e.user(who), "PUT", LIMITS, put).await;
        assert_eq!(status, sets, "{who}: {said}");
    }
    e.store.shutdown().await.unwrap();
}

/// A create that a deny rule refuses is told the rule, and nothing of the limit it goes over too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deny_rule_is_told_before_a_limit() {
    let e = env().await;
    e.grant(&org(), "admin", "ann").await;
    e.limit(&tight()).await;
    let uri = format!("{PROJECT}/volumes?volume_id=new");
    let body = json!({"spec": volume(11)});
    let rule = json!({"node": node(&org()), "spec": {
        "principals": [{"kind": "all"}], "permissions": ["storage.volumes.create"],
    }});
    let made = "/v1/orgs/acme/denyRules?deny_rule_id=no-volumes";
    let (status, said) = e.ask("POST", made, rule).await;
    assert_eq!(status, 200, "{said}");
    let (status, _, said) = e.call(e.user("ann"), "POST", &uri, body).await;
    assert_eq!(status, 403, "{said}");
    assert!(said.contains("DENIED_BY_RULE"), "{said}");
    for of_limits in ["storage.max", "CONSTRAINT", "at most"] {
        assert!(!said.contains(of_limits), "{said}");
    }
    // The key is under no rule, and is told the limit.
    assert_eq!(
        over(&e.create("volumes", "new", &volume(11)).await).len(),
        1
    );
    e.store.shutdown().await.unwrap();
}

/// A create sent again with its request id answers what it made, whatever the limits are by then;
/// another one is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_repeated_create_answers_after_a_tightening() {
    let e = env().await;
    let sent = |kind: &str, spec: Value, id: u128| {
        let uri = format!(
            "{PROJECT}/{kind}s?{kind}_id=vm-{id}&request_id={}",
            Uuid::from_u128(id)
        );
        (uri, json!({"spec": spec}))
    };
    for (kind, spec, id) in [
        ("instance", instance(8, 64, 1), 1),
        ("volume", volume(20), 2),
    ] {
        e.delete(RECORD).await;
        let (uri, body) = sent(kind, spec.clone(), id);
        let (status, first) = e.ask("POST", &uri, body.clone()).await;
        assert_eq!(status, 200, "{first}");
        e.limit(&tight()).await;
        assert_eq!(e.ask("POST", &uri, body).await, (200, first), "{kind}");
        let (uri, body) = sent(kind, spec, id + 10);
        assert_eq!(over(&e.ask("POST", &uri, body).await).len(), 1, "{kind}");
    }
    e.store.shutdown().await.unwrap();
}

/// The constraints of an organization go with it, those that cannot be read too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_deleted_organization_leaves_no_limits() {
    for limits in [record(&tight()), b"{".to_vec()] {
        let e = env().await;
        e.put_raw(RECORD, limits).await;
        let project = format!("{PROJECT}?uid={}", uid(&e.store, &web()).await);
        for uri in [&project[..], "/v1/platform/organizations/acme"] {
            assert!(e.store.get(&at(RECORD)).await.unwrap().is_some(), "{uri}");
            assert_eq!(e.status(key(), "DELETE", uri).await, 200, "{uri}");
        }
        assert!(e.store.get(&at(RECORD)).await.unwrap().is_none());
        e.store.shutdown().await.unwrap();
    }
}

/// What the request asks: `v` as the handler gets it.
fn from<T: DeserializeOwned>(v: Value) -> T {
    serde_json::from_value(v).unwrap()
}

/// Sends the create of the `kind` by its handler, whose limits, those at `key`, become `then` between
/// its reading of them and its write.
async fn create_meanwhile(
    e: &Env,
    kind: &str,
    spec: Value,
    (key, then): (&'static str, Vec<u8>),
) -> Result<(), ApiError> {
    let by = let_in(&e.st, &web()).await.unwrap();
    let store = e.store.clone();
    let by = by.meanwhile(async move {
        let put = store.put(at(key), then, Precondition::None);
        put.await.unwrap();
    });
    // The write fails first for the state key alone, so that the request is decided again.
    let uid = resolve(&e.st, &web()).await.unwrap().uid;
    change_state(&e.st, &web(), uid, Meanwhile::PutBack).await;
    let (st, by) = (State(e.st.clone()), Extension(by));
    let body = json!({"spec": spec});
    let id = Uuid::now_v7();
    match kind {
        "instance" => {
            let q = Ok(Query(from(json!({"instance_id": "new", "request_id": id}))));
            let made = crate::handlers::create_instance(st, by, q, Ok(axum::Json(from(body))));
            made.await.map(drop)
        }
        "volume" | "volume by id" => {
            let mut q = json!({"volume_id": "new"});
            if kind == "volume by id" {
                q["request_id"] = json!(id);
            }
            let q = Ok(Query(from(q)));
            let made = crate::storage::create_volume(st, by, q, Ok(axum::Json(from(body))));
            made.await.map(drop)
        }
        "image" => {
            let q = Ok(Query(from(json!({"image_id": "new"}))));
            let made = crate::images::create_image(st, by, q, Ok(axum::Json(from(body))));
            made.await.map(drop)
        }
        _ => {
            let q = Ok(Query(from(json!({"network_id": "new"}))));
            let made = crate::networks::create_network(st, by, q, Ok(axum::Json(from(body))));
            made.await.map(drop)
        }
    }
}

/// #561: a limit set between the read of the limits and the write of a create refuses it, for each
/// kind that a limit is on, also when it is the first ever set in the organization. One that the
/// create is under lets it be made.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_create_racing_a_tighter_constraint_is_refused() {
    for (kind, spec) in [
        ("instance", instance(3, 64, 1)),
        ("volume", volume(11)),
        ("volume by id", volume(11)),
        ("image", image(Some("https://images.example/a"))),
        ("network", on("outside")),
    ] {
        for before in [None, Some(json!({}))] {
            for (then, refused) in [(tight(), true), (json!({}), false)] {
                let e = env().await;
                if let Some(before) = &before {
                    e.limit(before).await;
                }
                let made = (RECORD, record(&then));
                let made = create_meanwhile(&e, kind, spec.clone(), made).await;
                let what = format!("{kind}, {before:?} then {then}: {made:?}");
                if refused {
                    assert!(
                        matches!(made, Err(ApiError::ConstraintViolated(_))),
                        "{what}"
                    );
                } else {
                    assert!(made.is_ok(), "{what}");
                }
                let mut stored = 0;
                for keyspace in ["compute", "storage", "images", "network", "ops"] {
                    let all = Prefix::new(keyspace, []).unwrap();
                    stored += e.store.list(&all, None, 10).await.unwrap().len();
                }
                assert_eq!(stored == 0, refused, "{what}");
                e.store.shutdown().await.unwrap();
            }
        }
    }
}

/// The same for what makes an object larger, with an etag, which gives it one attempt, and without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resize_racing_a_tighter_constraint_is_refused() {
    let e = env().await;
    let uid = resolve(&e.st, &web()).await.unwrap().uid;
    for (kind, old, new) in [
        ("instances", instance(1, 64, 1), instance(3, 64, 1)),
        ("volumes", volume(1), volume(11)),
    ] {
        for with_etag in [true, false] {
            let name = format!("a-{with_etag}");
            for (then, refused) in [(tight(), true), (json!({}), false)] {
                e.delete(RECORD).await;
                e.create(kind, &name, &old).await;
                let uri = format!("{PROJECT}/{kind}/{name}");
                let (_, now) = e.ask("GET", &uri, json!(null)).await;
                let mut body = json!({"spec": new});
                if with_etag {
                    body["etag"] = now["metadata"]["etag"].clone();
                }
                let by = let_in(&e.st, &web()).await.unwrap();
                let (store, then) = (e.store.clone(), record(&then));
                let by = by.meanwhile(async move {
                    let put = store.put(at(RECORD), then, Precondition::None);
                    put.await.unwrap();
                });
                change_state(&e.st, &web(), uid, Meanwhile::PutBack).await;
                let (st, by) = (State(e.st.clone()), Extension(by));
                let path = ("acme".into(), "web".into(), name.clone());
                let path = axum::extract::Path(path);
                let done = if kind == "instances" {
                    let body = Ok(axum::Json(from(body)));
                    let done = crate::handlers::update_instance(st, by, path, body);
                    done.await.map(drop)
                } else {
                    let body = Ok(axum::Json(from(body)));
                    let done = crate::storage::update_volume(st, by, path, body);
                    done.await.map(drop)
                };
                let (_, after) = e.ask("GET", &uri, json!(null)).await;
                let what = format!("{kind}, etag {with_etag}: {done:?}");
                if refused {
                    assert!(
                        matches!(done, Err(ApiError::ConstraintViolated(_))),
                        "{what}"
                    );
                    assert_eq!(after, now, "{what}");
                } else {
                    assert!(done.is_ok(), "{what}");
                    assert_ne!(after["spec"], now["spec"], "{what}");
                }
            }
        }
    }
    e.store.shutdown().await.unwrap();
}

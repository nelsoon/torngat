#![allow(clippy::unwrap_used, clippy::panic)]
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::*;
use crate::answer::Answer;

const REWRITE: &str = "cargo run -p torngat-apiserver --features describe --example describe";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn of(side: Side) -> Value {
    document(&crate::routes::table(), side).unwrap()
}

fn both() -> [Value; 2] {
    [of(Side::Tenant), of(Side::Platform)]
}

/// Each operation with its method and path.
fn operations(document: &Value) -> Vec<(String, &Value)> {
    let paths = document["paths"].as_object().unwrap();
    let on = |(path, methods): (&String, _)| {
        let methods: &Value = methods;
        let methods = methods.as_object().unwrap().iter();
        methods
            .map(|(m, o)| (format!("{} {path}", m.to_uppercase()), o))
            .collect::<Vec<_>>()
    };
    paths.iter().flat_map(on).collect()
}

fn operation<'a>(document: &'a Value, of: &str) -> &'a Value {
    let all = operations(document);
    let found = all.into_iter().find(|(call, _)| call == of);
    found.unwrap_or_else(|| panic!("no {of}")).1
}

/// Calls `f` with every object of `v` and the keyword it is under.
fn walk<'a>(v: &'a Value, under: &'a str, f: &mut impl FnMut(&'a str, &'a Map<String, Value>)) {
    match v {
        Value::Object(fields) => {
            f(under, fields);
            fields.iter().for_each(|(k, v)| walk(v, k, f));
        }
        Value::Array(items) => items.iter().for_each(|v| walk(v, under, f)),
        _ => {}
    }
}

/// `schema` and every schema in it.
fn all_in(schema: &Value) -> Vec<Value> {
    let mut schema = schema.clone();
    let mut all = vec![schema.clone()];
    all.extend(within(&mut schema).flat_map(|s| all_in(s)));
    all
}

/// Every schema of the document: the named ones, and those of the calls.
fn schemas(document: &Value) -> Vec<Value> {
    let named = document["components"]["schemas"].as_object().unwrap();
    let mut all: Vec<_> = named.values().flat_map(all_in).collect();
    for part in [&document["paths"], &document["components"]["responses"]] {
        walk(part, "", &mut |_, fields| {
            all.extend(fields.get("schema").into_iter().flat_map(all_in));
        });
    }
    all
}

/// The names of the schemas that `from` reaches.
fn reached(document: &Value, from: &Value) -> BTreeSet<String> {
    let mut found = BTreeSet::new();
    let mut next = vec![from];
    while let Some(v) = next.pop() {
        walk(v, "", &mut |_, fields| {
            let to = fields.get("$ref").and_then(Value::as_str);
            if let Some(name) = to.and_then(|to| to.strip_prefix(SCHEMAS))
                && found.insert(name.to_owned())
            {
                next.push(&document["components"]["schemas"][name]);
            }
        });
    }
    found
}

/// Every text of the document.
fn descriptions(document: &Value) -> BTreeSet<&str> {
    let mut all = BTreeSet::new();
    walk(document, "", &mut |_, fields| {
        all.extend(fields.get("description").and_then(Value::as_str));
    });
    all
}

/// E1, E20: what is committed is what the code says, byte for byte.
#[test]
fn the_committed_description_is_the_generated_one() {
    let files = files().unwrap();
    for (path, text) in &files {
        let committed = std::fs::read_to_string(root().join(path)).unwrap_or_default();
        let lines = committed.lines().map(Some).chain(std::iter::repeat(None));
        let differ: Vec<_> = text
            .lines()
            .zip(lines)
            .enumerate()
            .filter(|(_, (new, old))| Some(*new) != *old)
            .take(10)
            .map(|(n, (new, old))| format!("{}: {old:?} is now {new:?}", n + 1))
            .collect();
        assert!(
            committed == *text,
            "{path} is not what the code says. Write it again with\n  {REWRITE}\n{}",
            differ.join("\n")
        );
    }
    let there = std::fs::read_dir(root().join("api/openapi")).unwrap();
    assert_eq!(
        there.count(),
        files.len(),
        "a file there that is not generated"
    );
}

#[test]
fn the_description_is_the_same_twice() {
    assert_eq!(files().unwrap(), files().unwrap());
}

/// E21: a release changes no file of `api/`.
#[test]
fn the_description_names_the_api_version_not_the_release() {
    for (path, text) in files().unwrap() {
        let document: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(document["info"]["version"], texts::VERSION);
        let start = format!("/{}/", texts::VERSION);
        for path in document["paths"].as_object().unwrap().keys() {
            assert!(path.starts_with(&start), "{path}");
        }
        assert!(!text.contains(env!("CARGO_PKG_VERSION")), "{path}");
    }
}

/// E19, E28: every call of the table, and no other, in the file of the side that serves it; the
/// version, which both serve, in both.
#[test]
fn every_route_is_described_once() {
    let table = crate::routes::table();
    let calls = table.calls().iter().map(|c| {
        let call = format!("{} {}{}", c.verb.method(), c.path, c.suffix);
        let platform = c.path.starts_with("/v1/platform/");
        (call, (!platform, platform))
    });
    let mut want: BTreeMap<_, _> = calls.collect();
    assert_eq!(want.len(), table.calls().len());
    want.insert("GET /v1/version".into(), (true, true));

    let sides = both();
    let mut found = BTreeMap::new();
    for (n, side) in sides.iter().enumerate() {
        for (call, _) in operations(side) {
            let on: &mut (bool, bool) = found.entry(call).or_default();
            *(if n == 0 { &mut on.0 } else { &mut on.1 }) = true;
        }
    }
    assert_eq!(found, want);
}

/// E18: neither a route, a permission nor a stored object of the operator's.
#[test]
fn the_customers_description_holds_no_operator_route_or_type() {
    let customer = of(Side::Tenant);
    for (call, operation) in operations(&customer) {
        assert!(!call.contains("/platform/"), "{call}");
        assert_ne!(operation["x-torngat-scope"], "platform", "{call}");
        let permission = operation["x-torngat-permission"].as_str();
        assert!(
            !permission.is_some_and(|p| p.starts_with("platform.")),
            "{call}"
        );
    }

    // What only the platform's calls take or answer. The second list is what the customers' do too:
    // a type is added to it only if a tenant may read all of it.
    let operator = of(Side::Platform);
    let theirs = operations(&operator).into_iter();
    let theirs = theirs.filter(|(call, _)| call != "GET /v1/version");
    let theirs: BTreeSet<_> = theirs
        .flat_map(|(_, o)| reached(&operator, &o["responses"]["200"]))
        .collect();
    let named = customer["components"]["schemas"].as_object().unwrap();
    let shared: Vec<_> = theirs.iter().filter(|n| named.contains_key(*n)).collect();
    assert_eq!(shared, SHARED_TYPES);
    assert!(theirs.contains("ObjectMeta") && theirs.contains("NodeStatus"));
    assert!(!named.contains_key("ObjectMeta"), "a stored object");
    let table = crate::routes::table();
    let whole = table.calls().iter().filter(|c| c.answer == Answer::Whole);
    for c in whole.filter(|c| c.path != "/v1/version") {
        assert!(c.path.starts_with("/v1/platform/"), "{}", c.path);
    }
}

const SHARED_TYPES: [&str; 18] = [
    "Checksum",
    "Cidr",
    "Deleted",
    "Empty",
    "Etag",
    "ImageFormat",
    "ImagePhase",
    "ImageSource",
    "ImageSpec",
    "InstancePhase",
    "Name",
    "OrganizationSpec",
    "Scope",
    "TenancyPhase",
    "Time",
    "Upload",
    "UploadPart",
    "VolumePhase",
];

/// Two types that would have one name are refused, whichever of the two lists each is in.
#[test]
fn two_types_are_never_given_one_name() {
    #[derive(JsonSchema)]
    #[schemars(rename = "PlacedThingPhase")]
    struct Long {
        #[allow(dead_code)]
        a: String,
    }
    #[derive(JsonSchema)]
    #[schemars(rename = "PlacedThing")]
    struct Short {
        #[allow(dead_code)]
        b: String,
    }
    let finish = |sent: &[Write], answered: &[Write]| -> Result<Vec<String>, String> {
        let mut writer = Writer::new();
        sent.iter().for_each(|write| drop(write(&mut writer.sent)));
        answered
            .iter()
            .for_each(|write| drop(write(&mut writer.answered)));
        let mut document = json!({"components": {}});
        writer.finish(&mut document)?;
        let named = document["components"]["schemas"].as_object().cloned();
        Ok(named.unwrap().keys().cloned().collect::<Vec<_>>())
    };
    let long: Write = |g| g.subschema_for::<Long>();
    let short: Write = |g| g.subschema_for::<Short>();
    let refused = Err("two types would be named PlacedThing".to_owned());
    assert_eq!(finish(&[], &[long, short]), refused);
    assert_eq!(finish(&[long, short], &[]), refused);
    assert_eq!(finish(&[long], &[short]), refused);
    assert_eq!(finish(&[long], &[long]), Ok(vec!["PlacedThing".into()]));
}

/// Every keyword of a schema is one that `validate.rs` checks, that the web's types are made of,
/// and that a reader of the file is told of. No example and no default: no value of ours.
#[test]
fn the_description_uses_only_known_keywords() {
    const KNOWN: [&str; 19] = [
        "type",
        "properties",
        "required",
        "additionalProperties",
        "items",
        "enum",
        "const",
        "oneOf",
        "anyOf",
        "allOf",
        "$ref",
        "format",
        "pattern",
        "minimum",
        "maximum",
        "minLength",
        "maxLength",
        "maxItems",
        "description",
    ];
    for document in both() {
        for schema in schemas(&document) {
            for keyword in schema.as_object().unwrap().keys() {
                assert!(KNOWN.contains(&keyword.as_str()), "{keyword}: {schema}");
            }
        }
        walk(&document, "", &mut |under, fields| {
            for not in ["example", "examples", "default"] {
                let field = under == "properties";
                assert!(field || !fields.contains_key(not), "{not} in {under}");
            }
        });
    }
}

/// E2: every JSON that is sent or answered has fields that are known, and so has each field.
#[test]
fn no_operation_has_an_untyped_body() {
    let says = ["type", "$ref", "const", "enum", "oneOf", "anyOf", "allOf"];
    let typed = |schema: &Value| says.iter().any(|s| !schema[s].is_null());
    for document in both() {
        let mut untyped = Vec::new();
        for (call, operation) in operations(&document) {
            for part in [&operation["requestBody"], &operation["responses"]] {
                walk(part, "", &mut |under, fields| {
                    if under == "application/json" {
                        assert!(fields.contains_key("schema"), "{call}");
                    }
                });
            }
        }
        for schema in schemas(&document) {
            for (name, field) in schema["properties"].as_object().into_iter().flatten() {
                // Of any type to its reader, which its text says.
                let any = name == torngat_api::node::UNKNOWN_PARTS;
                assert!(any || typed(field), "{name}: {field}");
                untyped.extend(any.then(|| field.clone()));
            }
        }
        for schema in schemas(&document) {
            assert!(typed(&schema) || untyped.contains(&schema), "{schema}");
        }
    }
}

/// E6: what a later release adds to an answer, a client that goes by this description takes: a
/// field, a value of an enum, a kind of an object. For every type that is answered, errors too.
#[test]
fn every_answer_is_described_open() {
    for document in both() {
        let responses = operations(&document).into_iter();
        let responses = responses.map(|(call, o)| (call, &o["responses"]));
        let errors = &document["components"]["responses"];
        for (call, answers) in responses.chain([("errors".into(), errors)]) {
            let mut inline = Vec::new();
            walk(answers, "", &mut |_, fields| {
                inline.extend(fields.get("schema").into_iter().flat_map(all_in));
            });
            let named = reached(&document, answers);
            let named = named
                .iter()
                .flat_map(|n| all_in(&document["components"]["schemas"][n]));
            for schema in inline.into_iter().chain(named) {
                assert_ne!(schema["additionalProperties"], false, "{call}: {schema}");
                assert!(schema["enum"].is_null(), "{call}: {schema}");
                assert!(schema["oneOf"].is_null(), "{call}: {schema}");
                // Kinds of an object: one of a later release is taken.
                if let Some(any) = schema["anyOf"].as_array() {
                    let kinds = any.iter().any(|s| !s["properties"].is_null());
                    assert!(
                        !kinds || any.contains(&json!({"type": "object"})),
                        "{schema}"
                    );
                }
            }
        }
    }
}

/// E5: the value that stands for one of a later release is not told as one to expect. A pool's
/// health may be `unknown`, which is a value like the others.
#[test]
fn unknown_is_not_a_known_value() {
    for document in both() {
        let named = document["components"]["schemas"].as_object().unwrap();
        for (name, schema) in named {
            for text in descriptions(schema) {
                let known = text.split_once("Known values: ").map_or("", |(_, k)| k);
                let unknown = known.contains("`unknown`");
                assert_eq!(unknown, name == "PoolHealthState", "{name}: {text}");
            }
        }
    }
}

/// The body of `call` with `value`, against the description.
fn takes(document: &Value, call: &str, value: &Value) -> bool {
    let body = &operation(document, call)["requestBody"]["content"]["application/json"]["schema"];
    match torngat_api::validate::validate(document, body, value) {
        Ok(()) => true,
        Err(torngat_api::validate::Invalid::Value { .. }) => false,
        Err(e) => panic!("{call}: {e}"),
    }
}

/// What a reader refuses, the description does; and what it takes, too.
#[test]
fn a_body_is_described_as_strict_as_its_reader() {
    use crate::crud::{Input, Update};
    use torngat_api::storage::{VolumeSpec, VolumeTypeSpec};
    let [customer, operator] = both();

    const VOLUMES: &str = "/v1/orgs/{org}/projects/{project}/volumes";
    let good = json!({"spec": {"volume_type": "fast", "size_gib": 1}});
    let with = |field: &str, v: Value| {
        let mut body = good.clone();
        body["spec"][field] = v;
        body
    };
    let cases = [
        good.clone(),
        json!({"spec": {"volume_type": "fast"}}),
        json!({"spec": {"volume_type": "Fast", "size_gib": 1}}),
        json!({"labels": {"a": "b"}, "spec": good["spec"]}),
        json!({"labels": null, "spec": good["spec"]}),
        json!({"metadata": {"name": "x"}, "spec": good["spec"]}),
        with("size_gb", json!(1)),
        with("size_gib", json!("1")),
    ];
    let mut taken = 0;
    for body in &cases {
        let read = serde_json::from_value::<Input<VolumeSpec>>(body.clone()).is_ok();
        taken += usize::from(read);
        assert_eq!(
            takes(&customer, &format!("POST {VOLUMES}"), body),
            read,
            "{body}"
        );
        let read = serde_json::from_value::<Update<VolumeSpec>>(body.clone()).is_ok();
        let patch = format!("PATCH {VOLUMES}/{{volume}}");
        assert_eq!(takes(&customer, &patch, body), read, "update: {body}");
    }
    assert!((2..cases.len()).contains(&taken), "{taken}");

    for body in [
        json!({"spec": {"pools": ["ssd"]}}),
        json!({"spec": {"pools": ["ssd"], "pool": "ssd"}}),
        json!({"etag": null, "labels": null, "spec": null}),
    ] {
        let read = serde_json::from_value::<Update<VolumeTypeSpec>>(body.clone()).is_ok();
        let call = "PATCH /v1/platform/volumeTypes/{type}";
        assert_eq!(takes(&operator, call, &body), read, "{body}");
    }
}

/// The one body that the server takes as free JSON at first is described as it is then read, and
/// has a text of its own.
#[test]
fn a_change_is_described_as_it_is_read() {
    use torngat_api::compute::InstanceSpec;
    use torngat_api::network::NetworkSpec;
    use torngat_api::node::NodeSpec;
    let table = crate::routes::table();
    let calls = table.calls().iter();
    let merged = calls.filter(|c| c.shape.media == Some(MERGE_PATCH));
    let merged: BTreeSet<_> = merged.map(|c| format!("PATCH {}", c.path)).collect();
    let [customer, operator] = both();
    let mut told = BTreeSet::new();
    for (call, o) in [&customer, &operator].into_iter().flat_map(operations) {
        if o["requestBody"]["description"] == texts::MERGE_PATCH {
            let content = o["requestBody"]["content"].as_object().unwrap();
            assert_eq!(content.keys().collect::<Vec<_>>(), [MERGE_PATCH], "{call}");
            told.insert(call);
        }
    }
    assert_eq!(told, merged);
    assert!(texts::MERGE_PATCH.contains("`application/json`"));

    const NODE: &str = "PATCH /v1/platform/nodes/{node}";
    const INSTANCE: &str = "PATCH /v1/orgs/{org}/projects/{project}/instances/{instance}";
    const NETWORK: &str = "PATCH /v1/orgs/{org}/projects/{project}/networks/{network}";
    let node = json!({"roles": ["compute"], "host_version": "2026.1.0"});
    let instance = json!({"vcpus": 2, "memory_mib": 64, "user_data": "x",
        "boot_disk": {"volume_type": "fast", "size_gib": 10, "image": {"name": "debian"}},
        "disks": [{"volume": "a"}], "interfaces": [{"network": "lan"}]});
    let network = json!({"private": {"cidr": "10.0.0.0/24"}});
    type Reads = fn(&Value, &Value) -> bool;
    let on_node = (&operator, NODE, &node, changes::<NodeSpec> as Reads);
    let on_instance = (
        &customer,
        INSTANCE,
        &instance,
        changes::<InstanceSpec> as Reads,
    );
    let on_network = (
        &customer,
        NETWORK,
        &network,
        changes::<NetworkSpec> as Reads,
    );
    for ((document, call, stored, reads), spec, want) in [
        (on_node, json!({}), true),
        (on_node, json!({"roles": []}), true),
        (on_node, json!({"placement": "eligible"}), true),
        (on_node, json!({"role_placement": {}}), true),
        (
            on_node,
            json!({"role_placement": {"compute": "eligible"}}),
            true,
        ),
        (on_node, json!({"role_placement": {"compute": null}}), false),
        (
            on_node,
            json!({"role_placement": {"none": "eligible"}}),
            false,
        ),
        (on_node, json!({"host_version": ""}), true),
        (on_node, json!({"host_version": null}), true),
        (on_node, json!({"roles": null}), false),
        (on_node, json!({"roles": ["none"]}), false),
        (on_node, json!({"note": "x"}), false),
        (on_node, json!(1), false),
        (on_instance, json!({"vcpus": 4}), true),
        (on_instance, json!({"boot_disk": {"size_gib": 20}}), true),
        (
            on_instance,
            json!({"boot_disk": {"image": {"name": "other"}}}),
            true,
        ),
        (
            on_instance,
            json!({"boot_disk": {"image": {"names": "other"}}}),
            false,
        ),
        (on_instance, json!({"boot_disk": {"size": 20}}), false),
        (
            on_instance,
            json!({"boot_disk": null, "user_data": null}),
            true,
        ),
        (on_instance, json!({"vcpus": null}), false),
        (
            on_instance,
            json!({"disks": [{"volume": "b"}, {"volume": "c"}]}),
            true,
        ),
        (on_instance, json!({"disks": [{}]}), false),
        (
            on_instance,
            json!({"disks": [{"volume": "b", "size": 1}]}),
            false,
        ),
        (on_instance, json!({"disks": {"volume": "b"}}), false),
        (
            on_network,
            json!({"private": {"cidr": "10.1.0.0/24"}}),
            true,
        ),
        (
            on_network,
            json!({"private": {"cidr": "10.1.0.0/24", "x": 1}}),
            false,
        ),
        (on_network, json!({"other": {}}), false),
    ] {
        let body = json!({"spec": spec});
        let both = (reads(stored, &body), takes(document, call, &body));
        assert_eq!(both, (want, want), "{call}: {body}");
    }
    for (body, want) in [
        (json!({}), true),
        (json!({"labels": {"a": "b", "c": null}}), true),
        (json!({"labels": null, "etag": null}), true),
        (json!({"labels": {"a": 1}}), false),
        (json!({"spec": null}), false),
        (json!({"status": {}, "metadata": {"name": "x"}}), true),
        (json!({"status": 1}), false),
        (json!({"note": 1}), false),
    ] {
        let both = (
            changes::<NodeSpec>(&node, &body),
            takes(&operator, NODE, &body),
        );
        assert_eq!(both, (want, want), "{body}");
    }
}

/// Every reader refuses a field that is not known, at every depth, so every body says so.
#[test]
fn every_body_is_described_closed() {
    for document in both() {
        let mut bodies = 0;
        for (call, o) in operations(&document) {
            // What is told as read is not what a reader takes: it is compared.
            let mut body = o["requestBody"].clone();
            for (_, media) in body["content"].as_object_mut().into_iter().flatten() {
                let fields = media["schema"]["properties"].as_object_mut();
                fields
                    .into_iter()
                    .for_each(|f| f.retain(|_, field| field["readOnly"] != true));
            }
            let named = reached(&document, &body);
            let named = named.iter().map(|n| &document["components"]["schemas"][n]);
            for schema in named.chain([&body]) {
                walk(schema, "", &mut |_, fields| {
                    if fields.get("properties").is_some_and(Value::is_object) {
                        let more = fields.get("additionalProperties");
                        assert_eq!(more, Some(&json!(false)), "{call}");
                        bodies += 1;
                    }
                });
            }
        }
        assert!(bodies > 20, "{bodies}");
    }
}

/// What the platform sets is told in a change as what is only read, and never as required.
#[test]
fn a_change_tells_what_only_the_platform_sets() {
    let [customer, operator] = both();
    let mut told = 0;
    for (call, o) in [&customer, &operator].into_iter().flat_map(operations) {
        let schema = &o["requestBody"]["content"][MERGE_PATCH]["schema"];
        if schema.is_object() {
            for part in ["metadata", "status"] {
                assert_eq!(schema["properties"][part]["readOnly"], true, "{call}");
            }
            assert!(schema["required"].is_null(), "{call}");
            told += 1;
        }
    }
    assert!(told > 10, "{told}");
}

/// Who may call it: a person's session where the gate takes one, and it alone for what is asked
/// about it; the provider's token where a session is made.
#[test]
fn an_operation_says_what_it_is_called_with() {
    let customer = of(Side::Tenant);
    let told = |call: &str| operation(&customer, call)["security"].clone();
    let key = json!({"adminKey": []});
    let session = json!({"session": []});
    for (call, want) in [
        ("GET /v1/version", json!([key])),
        ("GET /v1/operations/{id}", json!([key])),
        ("GET /v1/orgs/{org}/whoami", json!([key, session])),
        (
            "GET /v1/orgs/{org}/projects/{project}/volumes",
            json!([key, session]),
        ),
        (
            "POST /v1/orgs/{org}/sessions",
            json!([{"providerToken": []}]),
        ),
        ("DELETE /v1/orgs/{org}/sessions/current", json!([session])),
    ] {
        assert_eq!(told(call), want, "{call}");
    }
    for (call, o) in operations(&of(Side::Platform)) {
        if call.contains(" /v1/platform/") {
            assert_eq!(o["security"], json!([key]), "{call}");
        }
    }
}

/// No program takes what a person signs in with (`only_the_api_server_checks_tokens`), and the
/// description says so, until the first that does.
#[test]
fn a_sign_in_that_no_program_serves_is_said_so() {
    for document in both() {
        for scheme in ["providerToken", "session"] {
            let told = &document["components"]["securitySchemes"][scheme]["description"];
            assert!(told.as_str().unwrap().contains("Not in use yet"), "{told}");
        }
    }
}

/// The status of a success is the one the server gives: a new session is `201`.
#[test]
fn a_new_session_is_told_as_201() {
    let customer = of(Side::Tenant);
    let good = operations(&customer).into_iter().flat_map(|(call, o)| {
        let codes = o["responses"].as_object().unwrap().keys();
        let codes: Vec<_> = codes.filter(|c| c.starts_with('2')).cloned().collect();
        codes.into_iter().map(move |code| format!("{call} {code}"))
    });
    let other: Vec<_> = good.filter(|told| !told.ends_with(" 200")).collect();
    assert_eq!(other, ["POST /v1/orgs/{org}/sessions 201"]);
}

/// A body that may be left out is said so, and no other.
#[test]
fn a_body_that_may_be_left_out_is_not_required() {
    let sides = both();
    let all = sides.iter().flat_map(operations);
    let free = all.filter(|(_, o)| o["requestBody"]["required"] == false);
    let free: BTreeSet<_> = free.map(|(call, _)| call).collect();
    assert_eq!(
        Vec::from_iter(free),
        [
            "POST /v1/orgs/{org}/identityProviders/{provider}:disable",
            "POST /v1/platform/identityProviders/{provider}:disable",
        ]
    );
}

/// A permission that only one call asks names it, so `SHARED` has no such call and none that is gone.
#[test]
fn every_shared_name_is_used() {
    let table = crate::routes::table();
    let ids: Vec<_> = table
        .calls()
        .iter()
        .flat_map(operations)
        .filter(|(_, o)| !o["requestBody"]["description"].is_null())
        .map(|(call, o)| (call, o["requestBody"]["description"].clone()))
        .collect();
    assert_eq!(told, [(CALL.to_owned(), json!(texts::NODE_UPDATE))]);
    for (body, want) in [
        (json!({"spec": {"roles": ["compute"]}}), true),
        (
            json!({"spec": {"roles": [], "placement": "eligible"}}),
            true,
        ),
        (json!({"spec": {"roles": [], "role_placement": {}}}), true),
        (json!({"spec": {"roles": [], "host_version": ""}}), true),
        (json!({"spec": {"roles": [], "host_version": null}}), false),
        (json!({"spec": {"roles": [], "host": "x"}}), false),
        (json!({"spec": {"roles": ["none"]}}), false),
        (json!({"spec": {}}), false),
        (json!({"spec": 1}), false),
    ] {
        let read = crate::platform::nodes::node_update(body.clone()).is_ok();
        assert_eq!(
            (read, takes(&operator, CALL, &body)),
            (want, want),
            "{body}"
        );
    }
}

/// E10.
#[test]
fn no_two_operations_share_an_id() {
    for document in both() {
        let mut seen = BTreeSet::new();
        for (call, operation) in operations(&document) {
            let id = operation["operationId"].as_str().unwrap();
            assert!(seen.insert(id), "{call}: {id}");
        }
    }
}

/// The ids are names that clients are generated with: one that changes breaks them.
#[test]
fn the_operation_ids_known_answer() {
    let mut found = Vec::new();
    for document in both() {
        for (call, operation) in operations(&document) {
            let id = operation["operationId"].as_str().unwrap();
            if operation["x-torngat-permission"] != id {
                found.push(format!("{call} {id}"));
            }
        }
    }
    found.sort();
    found.dedup();
    // Every other operation's id is its permission's name, which
    // `the_routes_permissions_known_answer` pins.
    let known = "\
GET /v1/orgs/{org}/projects/{project}/images/{image}/upload compute.images.getUpload
GET /v1/platform/images/{image}/upload platform.images.getUpload
GET /v1/platform/placement/images platform.placement.listImages
GET /v1/platform/placement/instances platform.placement.listInstances
GET /v1/platform/placement/volumes platform.placement.listVolumes
GET /v1/version version.get
POST /v1/orgs/{org}/projects/{project}/images/{image}/upload:finish compute.images.finishUpload
POST /v1/platform/images/{image}/upload:finish platform.images.finishUpload
PUT /v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part} compute.images.uploadPart
PUT /v1/platform/images/{image}/upload/parts/{part} platform.images.uploadPart";
    assert_eq!(found, known.lines().collect::<Vec<_>>());
}

/// E11: no two types share a name, in one file or across both. Two of one name are told apart by
/// `schemars` with a number at the end; a query's type has no name at all.
#[test]
fn schema_names_are_unique() {
    let [customer, operator] = both();
    let named = |d: &Value| d["components"]["schemas"].as_object().unwrap().clone();
    let (customer, operator) = (named(&customer), named(&operator));
    for (name, schema) in &customer {
        if let Some(other) = operator.get(name) {
            assert_eq!(schema, other, "{name}");
        }
    }
    for name in customer.keys().chain(operator.keys()) {
        assert!(!name.ends_with(|c: char| c.is_ascii_digit()), "{name}");
        assert!(!name.ends_with("Query"), "{name}");
    }
}

/// Every name is reached, and every one that is meant is there.
#[test]
fn every_named_schema_is_used_and_there() {
    for document in both() {
        let responses = &document["components"]["responses"];
        let mut used = reached(&document, &document["paths"]);
        used.extend(reached(&document, responses));
        let named = document["components"]["schemas"].as_object().unwrap();
        assert_eq!(used, named.keys().cloned().collect());
    }
}

/// E12: the names of the schemas, which a client's generated types have.
#[test]
fn the_schema_names_known_answer() {
    let names = both().map(|document| {
        let named = document["components"]["schemas"].as_object().unwrap();
        named.keys().map(|n| format!("{n}\n")).collect::<String>()
    });
    assert_eq!(names, [CUSTOMER_NAMES, OPERATOR_NAMES]);
}

const CUSTOMER_NAMES: &str = include_str!("customer.names");
const OPERATOR_NAMES: &str = include_str!("operator.names");

/// E9: a path for each method of a node, none for the path they share.
#[test]
fn a_custom_method_has_its_own_path_and_permission() {
    let operator = of(Side::Platform);
    let posts: Vec<_> = operations(&operator)
        .into_iter()
        .filter(|(call, _)| call.starts_with("POST /v1/platform/nodes/{node}"))
        .map(|(call, o)| {
            let permission = o["x-torngat-permission"].as_str().unwrap();
            let suffix = call.trim_start_matches("POST /v1/platform/nodes/{node}");
            format!("{suffix} {permission}")
        })
        .collect();
    assert_eq!(
        posts,
        [
            ":forceRemoveRole platform.nodes.forceRemoveRole",
            ":renewalToken platform.nodes.createRenewalToken",
            ":withdrawForce platform.nodes.withdrawForce",
        ]
    );
    let node = &operator["paths"]["/v1/platform/nodes/{node}"];
    assert!(node["get"].is_object() && node["post"].is_null());
}

/// E14, E15: what is not JSON.
#[test]
fn the_stream_routes_are_described_as_streams() {
    let [customer, operator] = both();
    const INSTANCE: &str = "GET /v1/orgs/{org}/projects/{project}/instances/{instance}";
    let console = &operation(&customer, &format!("{INSTANCE}/console"))["responses"];
    assert_eq!(
        console["101"]["x-torngat-websocket"],
        json!({"messages": "binary"})
    );
    assert!(console["200"].is_null() && console["101"]["content"].is_null());

    let bytes = json!({BYTES: {}});
    let output = &operation(&customer, &format!("{INSTANCE}/consoleOutput"))["responses"]["200"];
    let backup = &operation(&operator, "GET /v1/platform/backup")["responses"]["200"];
    assert_eq!([&output["content"], &backup["content"]], [&bytes, &bytes]);
    assert!(output["headers"].is_null() && backup["headers"]["Repr-Digest"].is_object());

    const PROJECT: &str = "/v1/orgs/{org}/projects/{project}";
    const PLATFORM: &str = "/v1/platform";
    for (document, on) in [(&customer, PROJECT), (&operator, PLATFORM)] {
        let part = format!("PUT {on}/images/{{image}}/upload/parts/{{part}}");
        let part = operation(document, &part);
        assert_eq!(part["requestBody"]["content"], bytes);
        assert_eq!(part["requestBody"]["x-torngat-max-bytes"], 64 << 20);
        let number = part["parameters"].as_array().unwrap().iter();
        let number = number.clone().find(|p| p["name"] == "part").unwrap();
        assert_eq!(
            number["schema"],
            json!({"type": "integer", "minimum": 1, "maximum": 10_000})
        );
    }
}

/// Every read takes the parameters that its description says every read takes: with them it is
/// answered as without.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_described_read_takes_the_parameters_of_a_read() {
    use axum::body::{Body, to_bytes};
    use axum::http::Request;
    use tower::ServiceExt;

    let dir = tempfile::tempdir().unwrap();
    let store = crate::testing::open_store(dir.path()).await;
    // Without them a list is `404` before its query is looked at.
    crate::testing::write_project(&store, "x", "x").await;
    let cluster = crate::testing::cluster();
    let token = crate::revision::RevisionToken {
        cluster,
        position: 1,
    };
    let both = format!("?consistency=leader&min_revision={}", token.encode());
    let mut asked = 0;
    for side in [Side::Tenant, Side::Platform] {
        let state = crate::testing::state(&store, dir.path());
        let app = crate::testing::router_of(side, state);
        let get = async |uri: String| {
            let request = Request::builder()
                .uri(uri)
                .extension(crate::testing::admin())
                .extension(crate::Listener::Network)
                .body(Body::empty())
                .unwrap();
            let answer = app.clone().oneshot(request).await.unwrap();
            let status = answer.status();
            let body = to_bytes(answer.into_body(), 1 << 20).await.unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        };
        for (call, operation) in operations(&of(side)) {
            let Some(path) = call.strip_prefix("GET ") else {
                continue;
            };
            // A name, or an id, in place of each `{..}`.
            let parts = path.split('/').map(|part| match part {
                "{id}" => "00000000-0000-7000-8000-000000000000",
                part if part.starts_with('{') => "x",
                part => part,
            });
            let path = parts.collect::<Vec<_>>().join("/");
            let (plain, _) = get(path.clone()).await;
            let (with, body) = get(path + &both).await;
            assert_eq!(with, plain, "{call}: {body}");
            let list = operation["x-torngat-paged"] == true;
            assert!(!list || with == StatusCode::OK, "{call}: {body}");
            assert!(!body.contains("invalid query"), "{call}: {body}");
            asked += 1;
        }
    }
    assert!(asked > 40, "{asked}");
    store.shutdown().await.unwrap();
}

/// What each operation says besides its types.
#[test]
fn an_operation_says_how_it_is_called() {
    let [customer, operator] = both();
    for document in [&customer, &operator] {
        for (call, o) in operations(document) {
            let names: Vec<_> = o["parameters"].as_array().unwrap().iter().collect();
            let query = |n: &str| names.iter().any(|p| p["name"] == n && p["in"] == "query");
            let read = call.starts_with("GET ");
            assert_eq!(query("consistency"), read, "{call}");
            assert_eq!(query("min_revision"), read, "{call}");
            assert_eq!(o["security"], json!([{"adminKey": []}]), "{call}");
            assert_eq!(query("page_token"), o["x-torngat-paged"] == true, "{call}");
            let any = o["x-torngat-access"] == "any-caller";
            assert_eq!(any, o["x-torngat-permission"].is_null(), "{call}");
            assert_eq!(any, o["x-torngat-scope"].is_null(), "{call}");
            for p in names {
                let (name, at) = (p["name"].as_str().unwrap(), p["in"].as_str().unwrap());
                assert_eq!(
                    at == "path",
                    call.contains(&format!("{{{name}}}")),
                    "{call}"
                );
                assert!(at == "query" || p["required"] == true, "{call}: {name}");
            }
        }
    }
    let create = operation(
        &customer,
        "POST /v1/orgs/{org}/projects/{project}/instances",
    );
    assert_eq!(create["x-torngat-long-running"], true);
    assert_eq!(create["x-torngat-scope"], "project");
    let of = |name: &str| {
        let mut all = create["parameters"].as_array().unwrap().iter();
        all.find(|p| p["name"] == name).unwrap()["required"].clone()
    };
    assert_eq!(
        [of("instance_id"), of("request_id")],
        [json!(true), json!(false)]
    );
    let read = operation(&customer, "GET /v1/operations/{id}");
    assert_eq!(read["x-torngat-scope"], "operation");
    assert!(read["x-torngat-long-running"].is_null());
}

/// A call whose permission no role can hold is told as the key's alone, and beside those only the
/// ones that the route table marks.
#[test]
fn a_call_that_no_role_can_hold_is_told_as_the_keys_alone() {
    let operator = of(Side::Platform);
    let table = crate::routes::table();
    let mut unmarked = Vec::new();
    for c in table.calls() {
        let of_the_key = permission(c).is_some_and(|p| p.class() == Class::KeyOnly);
        let call = format!("{} {}{}", c.verb.method(), c.path, c.suffix);
        if of_the_key || c.key_alone {
            let told = operation(&operator, &call);
            assert_eq!(told["x-torngat-access"], "admin-key", "{call}");
            assert_eq!(told["description"], texts::KEY_ALONE, "{call}");
        }
        if of_the_key && !c.key_alone {
            unmarked.push(call);
        }
    }
    assert_eq!(
        unmarked,
        ["GET /v1/platform/backup", "GET /v1/platform/adminKeys"]
    );
    let all = operations(&operator);
    let told = all
        .iter()
        .filter(|(_, o)| o["x-torngat-access"] == "admin-key");
    let marked = table.calls().iter().filter(|c| c.key_alone);
    assert_eq!(told.count(), marked.count() + unmarked.len());
}

/// The numbers in the texts of the parameters are the code's.
#[test]
fn the_limits_told_are_the_servers() {
    use crate::console::{DEFAULT_BYTES, MAX_BYTES};
    use crate::handlers::{DEFAULT_PAGE, MAX_PAGE};
    let text = |name: &str| {
        let mut all = texts::PARAMETERS.iter();
        all.find(|(n, _)| *n == name).unwrap().1
    };
    let bytes = text("bytes");
    assert!(bytes.contains(&format!("1 to {MAX_BYTES}, {DEFAULT_BYTES} if absent")));
    let page = text("page_size");
    assert!(page.contains(&format!(
        "{DEFAULT_PAGE} if absent, never more than {MAX_PAGE}"
    )));

    use torngat_api::{join, node};
    let life = (
        join::MIN_TTL_SECONDS,
        join::MAX_TTL_SECONDS,
        join::DEFAULT_TTL_SECONDS,
    );
    let wait = (
        0,
        node::FORCE_WAIT_MAX_SECONDS,
        node::FORCE_WAIT_DEFAULT_SECONDS,
    );
    let operator = of(Side::Platform);
    let field = |of: &str, name: &str| {
        let field = &operator["components"]["schemas"][of]["properties"][name];
        field["description"].as_str().unwrap().to_owned()
    };
    for (of, name, (least, most, absent)) in [
        ("CreateJoinTokenRequest", "ttl_seconds", life),
        ("CreateRenewalTokenRequest", "ttl_seconds", life),
        ("ForceRemoveRole", "wait_seconds", wait),
    ] {
        let told = field(of, name);
        let limits = format!(": {least} to {most}, {absent} if absent.");
        assert!(told.contains(&limits), "{of}: {told}");
    }
    let peer = field("NodeSpec", "peer_address");
    assert!(peer.ends_with(&format!("at port {}.", node::PEER_PORT)));
}

/// A text in `torngat_api` for a parameter or a status that no call has says nothing true.
#[test]
fn no_text_is_left_over() {
    let sides = both();
    let mut used = BTreeSet::new();
    for document in &sides {
        for (_, o) in operations(document) {
            let all = o["parameters"].as_array().unwrap().iter();
            used.extend(all.map(|p| p["name"].as_str().unwrap()));
        }
    }
    let told: Vec<_> = texts::PARAMETERS.iter().map(|(n, _)| *n).collect();
    assert_eq!(told, used.into_iter().collect::<Vec<_>>());
}

/// The words of every doc comment and text of `api/src`, as [`texts::public`] writes them.
fn api_texts() -> String {
    fn read(dir: &Path, all: &mut String) {
        for file in std::fs::read_dir(dir).unwrap() {
            let path = file.unwrap().path();
            if path.is_dir() {
                read(&path, all);
            } else if !path.ends_with("tests.rs") {
                for line in std::fs::read_to_string(path).unwrap().lines() {
                    let line = line.trim();
                    all.push_str(line.trim_start_matches("///").trim_end_matches('\\'));
                    all.push(' ');
                }
            }
        }
    }
    let mut all = String::new();
    read(&root().join("api/src"), &mut all);
    let words: Vec<_> = all.split_whitespace().collect();
    texts::public(&words.join(" "))
}

/// E23: the files are Apache-2.0; no sentence of an AGPL crate is in one.
#[test]
fn every_description_comes_from_api() {
    let ours = api_texts();
    for document in both() {
        for text in descriptions(&document) {
            let (text, _) = text.split_once("Known values: ").unwrap_or((text, ""));
            assert!(ours.contains(text.trim()), "not in api/src: {text}");
        }
    }
}

/// The words that say how the platform is built or run, which a customer does not see.
#[test]
fn no_description_tells_a_customer_of_the_platforms_inside() {
    const INSIDE: [&str; 5] = ["controller", "leader", "node", "region", "operator"];
    // The parameter's value.
    const ALLOWED: [&str; 1] = [
        "`leader`: a read is answered from the newest state, never from a copy that may be some \
         seconds old.",
    ];
    let customer = of(Side::Tenant);
    let told = descriptions(&customer).into_iter().filter(|text| {
        let text = text.to_lowercase();
        INSIDE.iter().any(|word| text.contains(word))
    });
    assert_eq!(Vec::from_iter(told), ALLOWED);
}

/// What a text for the public does not hold: an issue or a decision of ours, a link or a name of the
/// code, how a value is kept or checked, a file, a machine.
fn internal(text: &str, types: &BTreeSet<String>) -> Option<String> {
    const NOT: [&str; 24] = [
        "::",
        "[",
        "]",
        ".rs",
        ".md",
        ".json",
        "://",
        "TODO",
        "owner's decision",
        "untrusted",
        "agent",
        "torngat_",
        "torngat-",
        "openraft",
        "etcd",
        "Rust",
        "serde",
        "derive",
        "None",
        "this release",
        "earlier release",
        "compare-and-swap",
        "stripped",
        "not for tenants",
    ];
    // Of an address in a text, which is one for documentation.
    let words = text
        .replace("[2001:db8::1]:7443", "")
        .replace("[/{name}]", "")
        .replace("torngat-platform", "");
    if let Some(not) = NOT.iter().find(|n| words.contains(*n)) {
        return Some((*not).into());
    }
    if texts::numbered(text) {
        return Some("a number".into());
    }
    let upper = |c: char| c.is_ascii_uppercase();
    let codes = text.split('`').skip(1).step_by(2).filter(|code| {
        let word = code
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "_*".contains(c));
        let constant = code.contains('_') && !code.contains(|c: char| c.is_ascii_lowercase());
        let of_code = code.starts_with(upper)
            && code[1..].contains(|c: char| c.is_ascii_lowercase())
            && !types.contains(*code)
            && *code != "Location";
        let error = ApiError::kinds().iter().any(|k| k.status.name() == *code);
        word && (of_code || (constant && !error))
    });
    codes.map(str::to_owned).next()
}

/// The texts are for the people who use the API: nothing of how the code or the project is made,
/// and no machine of ours.
#[test]
fn no_description_says_anything_internal() {
    let mut found = BTreeSet::new();
    for document in both() {
        let types = document["components"]["schemas"].as_object().unwrap();
        let types = types.keys().cloned().collect();
        for not in [
            "kept (#167).",
            "as Q12 says",
            "a `NodeRecord`",
            "`HOW_DONE`",
            "[`Node`]",
        ] {
            assert!(internal(not, &types).is_some(), "{not}");
        }
        assert_eq!(internal("Its `etag`: `409` or `ABORTED`.", &types), None);
        for text in descriptions(&document) {
            found.extend(internal(text, &types).map(|why| format!("{why}: {text}")));
        }
    }
    assert!(found.is_empty(), "{}", Vec::from_iter(found).join("\n"));
}

/// E17: the answers that no `ApiError` makes. `405` is provoked here; `307` is by the tests of
/// `tests/forward.rs`, `431` by those of `tests/listeners.rs`. A body that is too large is a `400`.
#[tokio::test]
async fn an_answer_outside_the_error_table_is_listed() {
    use axum::body::Body;
    use axum::http::{Method, Request};
    use tower::ServiceExt;

    let kinds: BTreeSet<_> = ApiError::kinds().iter().map(|k| k.code.as_u16()).collect();
    let others: Vec<_> = refusals().iter().map(|c| c.as_u16()).collect();
    let others: Vec<_> = others.into_iter().filter(|c| !kinds.contains(c)).collect();
    assert_eq!(others, [307, 405, 431]);

    let dir = tempfile::tempdir().unwrap();
    let store = crate::testing::open_store(dir.path()).await;
    let app = crate::testing::router_of(Side::Platform, crate::testing::state(&store, dir.path()));
    let send = async |method: Method, body: Body| {
        let request = Request::builder()
            .method(method)
            .uri("/v1/platform/nodes")
            .extension(crate::testing::admin())
            .extension(crate::Listener::Network)
            .body(body)
            .unwrap();
        app.clone().oneshot(request).await.unwrap()
    };
    let refused = send(Method::PUT, Body::empty()).await;
    assert_eq!(refused.status(), 405);
    let document = of(Side::Platform);
    for (call, o) in operations(&document) {
        for code in refusals() {
            let to = json!(format!("#/components/responses/Error{}", code.as_u16()));
            assert_eq!(o["responses"][code.as_str()]["$ref"], to, "{call}");
        }
    }
    let answers = &document["components"]["responses"];
    assert!(answers["Error307"]["headers"]["Location"].is_object());
    assert!(answers["Error405"]["content"].is_null());
    assert!(answers["Error503"]["headers"]["Retry-After"].is_object());
    assert!(answers["Error404"]["headers"].is_null());
    store.shutdown().await.unwrap();
}

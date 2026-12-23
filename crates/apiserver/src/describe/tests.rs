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
    for document in both() {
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
            // Said in its text: there, and `true`.
            let any = schema["description"].as_str();
            let any = any.is_some_and(|d| d.starts_with("There, and `true`"));
            assert!(any || says.iter().any(|s| !schema[s].is_null()), "{schema}");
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

/// The one body that is free JSON at first says so, and is described as it is then read.
#[test]
fn a_node_update_says_that_it_is_free_json() {
    let operator = of(Side::Platform);
    const CALL: &str = "PATCH /v1/platform/nodes/{node}";
    let told: Vec<_> = both()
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
        named.keys().cloned().collect::<Vec<_>>().join(" ")
    });
    assert_eq!(names, [CUSTOMER_NAMES, OPERATOR_NAMES]);
}

const CUSTOMER_NAMES: &str = "\
    BootDisk BootDiskInput Capability CapabilityInput Checksum ChecksumInput Cidr \
    Consistency Deleted DiskRef Empty ErrorBody ErrorDetail ErrorInfo Etag FillView \
    IdentityProviderSpec IdentityProviderSpecInput IdentityProviderStatusView \
    IdentityProviderView IdentityProviderViewList ImageFormat ImagePhase ImageRef \
    ImageRefInput ImageSource ImageSourceInput ImageSpec ImageSpecInput ImageStatusView \
    ImageView ImageViewList InstancePhase InstanceSpec InstanceSpecInput InstanceStatusView \
    InstanceView InstanceViewList InterfaceRef InterfaceStatusView Name NetworkSpec \
    NetworkSpecInput NetworkStatusView NetworkView NetworkViewList Operation OperationError \
    OrganizationSpec OrganizationSpecInput OrganizationStatusView OrganizationView \
    PermissionDenied PowerState PowerStateInput ProjectSpec ProjectSpecInput \
    ProjectStatusView ProjectView ProjectViewList RoleName Scope Status SubjectClaim \
    SubjectClaimInput TenancyPhase Time TokenAlgorithm TokenAlgorithmInput Upload \
    UploadPart VersionInfo ViewMeta VolumeOwnerView VolumePhase VolumeSpec VolumeSpecInput \
    VolumeStatusView VolumeView VolumeViewList";
const OPERATOR_NAMES: &str = "\
    AdminKeyEntry AdminKeyEntryInput AdminKeyList Arch AttrValue BootCheck BootReason \
    BootResult BootSettings BootSettingsInput BudgetMode BudgetModeInput Burst BurstInput \
    Cell Checksum ChecksumInput Cidr ClearedMembership ClearingMembership ComputeRemoval \
    ComputeReport ComputeState Consistency ControllerKeys CreateJoinTokenRequest \
    CreateNodeRegistrationRequest CreateRenewalTokenRequest Deleted Device DeviceKind \
    DiskLimits DiskLimitsInput Empty ErrorBody ErrorDetail ErrorInfo Etag ForceRemoveRole \
    ForgetMember HealthRemoval HealthState HeldMembership HostNetwork HostNetworkList \
    HostNetworkSpec HostNetworkSpecInput HostNetworkStatus HostSlots HostStatus HostUpdate \
    Image ImageFormat ImageList ImagePhase ImageSettings ImageSettingsInput ImageSource \
    ImageSourceInput ImageSpec ImageSpecInput ImageStatus InstancePhase Inventory IpPool \
    IpPoolInput JoinTokenInfo JoinTokenInfoList LastHealth LevelHold LevelSettings Limit \
    LimitInput MemberHealth MemberKind MemberList MemberState MemberStatus MembershipReport \
    Name NetworkStatus NewNodesSettings NewNodesSettingsInput Node NodeCertificate NodeList \
    NodePhase NodeRegistrationInfo NodeRegistrationInfoList NodeRole NodeRoleInput NodeSpec \
    NodeSpecInput NodeStatus NodeStreamsSettings NodeStreamsSettingsInput NodeWritesChange \
    NodeWritesSettings NumaNode ObjectMeta Organization OrganizationList OrganizationSpec \
    OrganizationSpecInput OrganizationStatus PermissionDenied PlacedImagePhase \
    PlacedImagePhaseList PlacedInstancePhase PlacedInstancePhaseList PlacedKind \
    PlacedVolumePhase PlacedVolumePhaseList Placement PlacementFrom PlacementInput \
    PoolHealth PoolHealthState PoolRef PoolScan PoolScope PoolScopeInput ProviderNetwork \
    ProviderNetworkList ProviderNetworkSpec ProviderNetworkSpecInput RaftRole Reachability \
    ReachabilityState RemovalHolder RemovalState RenewalTokenInfo RoleHealth RoleName \
    RolePlacement RoleRemoval RoleRemovalList RoleStatus Runtime ScanKind SchedulerRunState \
    SchedulerStatus Scope SlotContents SlotName SocketAddress Status StorageCapabilities \
    StorageDriver StorageDriverInput StoragePool StoragePoolList StoragePoolSpec \
    StoragePoolSpecInput StoragePoolStatus StreamsFrom StreamsFromInput TenancyPhase Time \
    TpmSettings TpmSettingsInput TrafficRole TrafficRoleInput Upload UploadPart VersionInfo \
    VolumePhase VolumeType VolumeTypeList VolumeTypeSpec VolumeTypeSpecInput WithdrawForce";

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

/// What each operation says besides its types.
#[test]
fn an_operation_says_how_it_is_called() {
    let [customer, operator] = both();
    for document in [&customer, &operator] {
        for (call, o) in operations(document) {
            let names: Vec<_> = o["parameters"].as_array().unwrap().iter().collect();
            let query = |n: &str| names.iter().any(|p| p["name"] == n && p["in"] == "query");
            assert!(query("consistency") && query("min_revision"), "{call}");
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

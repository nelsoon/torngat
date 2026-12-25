use serde_json::json;
use torngat_api::compute::InstanceSpec;
use torngat_api::iam::{CreateRoleBindingRequest, ServiceAccountSpec};
use torngat_api::identity::IdentityProviderSpec;
use torngat_api::image::ImageSpec;
use torngat_api::join::CreateJoinTokenRequest;
use torngat_api::network::{HostNetworkSpec, NetworkSpec, ProviderNetworkSpec};
use torngat_api::node::NodeSpec;
use torngat_api::storage::{StoragePoolSpec, VolumeSpec, VolumeTypeSpec};
use torngat_api::tenancy::{OrganizationSpec, ProjectSpec};

use super::*;

/// The spec `stored` after `patch`, as JSON; `None`: refused, always with the fixed message.
fn patched<S: Serialize + DeserializeOwned>(stored: &Value, patch: &Value) -> Option<Value> {
    let stored: S = serde_json::from_value(stored.clone()).unwrap();
    let update: Update<S> = serde_json::from_value(json!({ "spec": patch })).unwrap();
    match update.spec_on(&stored) {
        Ok(spec) => Some(serde_json::to_value(spec.unwrap()).unwrap()),
        Err(e) => {
            let fixed = ApiError::InvalidArgument(UNREADABLE_BODY.into());
            assert_eq!(e.to_string(), fixed.to_string());
            None
        }
    }
}

type Patched = fn(&Value, &Value) -> Option<Value>;

/// The spec of a create's `body`, as JSON; `None`: refused.
fn created<S: Serialize + DeserializeOwned>(body: &Value) -> Option<Value> {
    let input: Input<S> = serde_json::from_str(&body.to_string()).ok()?;
    Some(serde_json::to_value(input.spec).unwrap())
}

type Created = fn(&Value) -> Option<Value>;

/// What reads a change of a kind, and what reads a new object of it.
fn reads<S: Serialize + DeserializeOwned>() -> (Patched, Created) {
    (patched::<S>, created::<S>)
}

/// Every kind that a client writes, with a spec that has an object or a list where it can.
fn kinds() -> Vec<(&'static str, (Patched, Created), Value)> {
    let disk = json!({"volume_type": "fast", "size_gib": 10, "image": {"name": "debian"}});
    let pool = json!({"scope": "external", "cidr": "203.0.113.0/24", "gateway": "203.0.113.1",
        "first": "203.0.113.10", "last": "203.0.113.20"});
    vec![
        (
            "instance",
            reads::<InstanceSpec>(),
            json!({"vcpus": 2, "memory_mib": 64, "boot_disk": disk, "user_data": "x",
                "disks": [{"volume": "a"}], "interfaces": [{"network": "lan"}]}),
        ),
        (
            "volume",
            reads::<VolumeSpec>(),
            json!({"volume_type": "fast", "size_gib": 1}),
        ),
        (
            "volume type",
            reads::<VolumeTypeSpec>(),
            json!({"pools": ["a"], "limits": {"iops": {"per_gib": 3, "min": 100},
                "burst": {"factor": 2, "seconds": 5}}}),
        ),
        (
            "storage pool",
            reads::<StoragePoolSpec>(),
            json!({"node": "n1", "driver": "lvm", "source": "data"}),
        ),
        (
            "image",
            reads::<ImageSpec>(),
            json!({"volume_type": "fast",
                "source": {"url": "https://h/x", "checksum": {"sha256": "ab"}}}),
        ),
        (
            "network",
            reads::<NetworkSpec>(),
            json!({"private": {"cidr": "10.0.0.0/24"}}),
        ),
        (
            "host network",
            reads::<HostNetworkSpec>(),
            json!({"node": "n1", "uplink": "eno1", "vlan": 5, "roles": ["provider"],
                "physnet": "p"}),
        ),
        (
            "provider network",
            reads::<ProviderNetworkSpec>(),
            json!({"physnet": "p", "pool": pool}),
        ),
        (
            "node",
            reads::<NodeSpec>(),
            json!({"roles": ["compute"], "role_placement": {"compute": "ineligible"}}),
        ),
        (
            "identity provider",
            reads::<IdentityProviderSpec>(),
            json!({"issuer": "https://idp.example", "audiences": ["torngat"]}),
        ),
        (
            "service account",
            reads::<ServiceAccountSpec>(),
            json!({"disabled": true}),
        ),
        (
            "organization",
            reads::<OrganizationSpec>(),
            json!({"display_name": "Acme"}),
        ),
        (
            "project",
            reads::<ProjectSpec>(),
            json!({"display_name": "Web"}),
        ),
    ]
}

/// For every object in `value`, a patch that adds `field` to that one.
fn with_field_in_each(value: &Value, field: &Value) -> Vec<Value> {
    let mut out = Vec::new();
    match value {
        Value::Object(fields) => {
            out.push(json!({ "unheard_of": field }));
            for (key, inner) in fields {
                let inner = with_field_in_each(inner, field);
                out.extend(inner.into_iter().map(|patch| json!({ key: patch })));
            }
        }
        // A list is sent whole.
        Value::Array(items) => {
            for i in (0..items.len()).filter(|i| items[*i].is_object()) {
                let mut items = items.clone();
                items[i]["unheard_of"] = field.clone();
                out.push(items.into());
            }
        }
        _ => {}
    }
    out
}

/// A field that the type does not have is refused at every depth, whatever its value, `null` too;
/// the same spec without it changes nothing.
#[test]
fn a_patch_with_an_unknown_nested_field_is_refused() {
    let mut most = 0;
    for (kind, (patched, _), stored) in kinds() {
        let whole = patched(&stored, &json!({})).unwrap();
        assert_eq!(patched(&stored, &whole).as_ref(), Some(&whole), "{kind}");
        for field in [json!(1), json!("x"), json!(null), json!({"a": [null]})] {
            let patches = with_field_in_each(&whole, &field);
            most = most.max(patches.len());
            for patch in patches {
                assert_eq!(patched(&stored, &patch), None, "{kind}: {patch}");
            }
        }
    }
    assert!(most >= 5, "{most}: the instance has five objects");
}

/// The same at a create: a field added in any object of the body, the body itself among them.
#[test]
fn a_create_with_an_unknown_field_is_refused() {
    let mut most = 0;
    for (kind, (_, created), spec) in kinds() {
        let whole = created(&json!({ "spec": spec })).unwrap();
        let body = json!({"labels": {"a": "b"}, "spec": whole});
        assert_eq!(created(&body).as_ref(), Some(&whole), "{kind}");
        for field in [json!(1), json!("x"), json!(null), json!({"a": [null]})] {
            // Not in the labels, where any name is one.
            let added = with_field_in_each(&json!({ "spec": whole }), &field);
            most = most.max(added.len());
            for added in added {
                let mut body = body.clone();
                merge(&mut body, &added);
                assert_eq!(created(&body), None, "{kind}: {body}");
            }
        }
    }
    assert!(
        most >= 6,
        "{most}: the instance has five objects, and the body"
    );
}

/// `null` clears each field that can be without a value, and only those.
#[test]
fn a_null_clears_an_optional_field_or_is_refused() {
    let optional = [
        ("instance", "boot_disk"),
        ("instance", "user_data"),
        ("host network", "vlan"),
        ("host network", "physnet"),
    ];
    let mut seen = 0;
    for (kind, (patched, _), stored) in kinds() {
        let whole = patched(&stored, &json!({})).unwrap();
        for (field, value) in whole.as_object().unwrap() {
            let after = patched(&stored, &json!({ field: null }));
            if optional.contains(&(kind, field.as_str())) {
                let after = after.unwrap();
                assert!(
                    after.get(field).is_none_or(Value::is_null),
                    "{kind}: {after}"
                );
                seen += 1;
            } else if value.is_null() {
                // Without a value already.
                assert_eq!(after.as_ref(), Some(&whole), "{kind}: {field}");
            } else {
                assert_eq!(after, None, "{kind}: {field}");
            }
        }
    }
    assert_eq!(seen, optional.len());
}

/// At a create too, `null` is no value: the same as the field left out where it can be, refused
/// where not, also for a field whose default it could be taken for.
#[test]
fn a_null_at_a_create_is_a_field_left_out_or_is_refused() {
    let new = |kind: &str, null: Option<&str>| {
        let (_, (_, created), mut spec) = kinds().into_iter().find(|k| k.0 == kind).unwrap();
        if let Some(field) = null {
            spec[field] = Value::Null;
        }
        created(&json!({ "spec": spec }))
    };
    let mut without = new("host network", None).unwrap();
    without.as_object_mut().unwrap().remove("vlan");
    let mut null = new("host network", Some("vlan")).unwrap();
    assert!(null["vlan"].is_null());
    null.as_object_mut().unwrap().remove("vlan");
    assert_eq!(null, without);
    for (kind, field) in [
        ("volume", "delete_protection"),
        ("identity provider", "disabled"),
    ] {
        assert!(new(kind, None).is_some());
        assert_eq!(new(kind, Some(field)), None, "{kind}: {field}");
    }
}

/// serde takes a list for a structure, as its fields in their order: a create does not.
#[test]
fn a_create_takes_no_list_for_an_object() {
    let spec = r#"["fast", 10]"#;
    assert!(serde_json::from_str::<VolumeSpec>(spec).is_ok());
    let body = format!(r#"{{"spec": {spec}}}"#);
    assert!(serde_json::from_str::<Input<VolumeSpec>>(&body).is_err());
    assert!(serde_json::from_str::<Input<VolumeSpec>>(&format!("[{{}}, {spec}]")).is_err());

    let token = r#"["n9", 600, "", null]"#;
    assert!(serde_json::from_str::<CreateJoinTokenRequest>(token).is_ok());
    assert!(serde_json::from_str::<Only<CreateJoinTokenRequest>>(token).is_err());

    // Stated limit: a role binding's create is not read so, as a part of it is tagged and `Only`
    // would refuse every body. `Tagged` takes a list.
    let binding = r#"{"spec": {"role": "viewer",
        "principal": {"kind": "user", "provider": "corp", "id": "ann"}}}"#;
    assert!(serde_json::from_str::<Only<CreateRoleBindingRequest>>(binding).is_err());
    let read = |body: &str| serde_json::from_str::<Tagged<CreateRoleBindingRequest>>(body);
    let Tagged(asked) = read(binding).unwrap();
    let list =
        r#"[{"role": "viewer", "principal": {"kind": "user", "provider": "corp", "id": "ann"}}]"#;
    let Tagged(listed) = read(list).unwrap();
    assert_eq!(listed, asked);
}

/// Objects are merged field by field, lists replaced whole, and nothing else changes.
#[test]
fn a_patch_changes_what_it_names() {
    let (_, (patched, _), stored) = kinds().swap_remove(0);
    let mut want = patched(&stored, &json!({})).unwrap();
    let patch = json!({"power_state": "stopped", "boot_disk": {"size_gib": 20},
        "disks": [{"volume": "b"}, {"volume": "c"}]});
    let after = patched(&stored, &patch).unwrap();
    want["power_state"] = json!("stopped");
    want["boot_disk"]["size_gib"] = json!(20);
    assert_eq!(after["disks"].as_array().unwrap().len(), 2);
    assert_eq!(after["disks"][1]["volume"], "c");
    want["disks"] = after["disks"].clone();
    assert_eq!(after, want);
}

/// A list where a structure is wanted, a choice that is two, a value of the wrong type.
#[test]
fn a_patch_of_another_form_is_refused() {
    let network = json!({"private": {"cidr": "10.0.0.0/24"}});
    for patch in [
        json!({"provider": {"network": "public"}}),
        json!({"private": null}),
        json!({"private": ["10.0.0.0/24"]}),
        json!(null),
    ] {
        assert_eq!(patched::<NetworkSpec>(&network, &patch), None, "{patch}");
    }
    let volume = json!({"volume_type": "fast", "size_gib": 1});
    for patch in [
        json!(["fast", 1]),
        json!({"size_gib": "2"}),
        json!({"size_gib": -1}),
        json!("x"),
        json!(null),
    ] {
        assert_eq!(patched::<VolumeSpec>(&volume, &patch), None, "{patch}");
    }
}

/// A name twice in one object of the body, at any depth: refused, not the last one taken. The same
/// name in two objects is fine.
#[test]
fn a_name_sent_twice_is_refused() {
    let read = |body: &str| serde_json::from_str::<Update<VolumeSpec>>(body);
    for twice in [
        r#"{"spec": {"size_gib": 1, "size_gib": 2}}"#,
        r#"{"spec": {"size_gib": 1, "size_gib": 1}}"#,
        r#"{"spec": {"a": [{"b": null, "b": null}]}}"#,
        r#"{"spec": {"a": {"b": {"c": 1}, "b": {"d": 1}}}}"#,
        r#"{"labels": {"a": "1", "a": null}}"#,
        r#"{"spec": {}, "spec": {}}"#,
    ] {
        assert!(read(twice).is_err(), "{twice}");
    }
    let new = |body: &str| serde_json::from_str::<Input<VolumeSpec>>(body);
    let spec = r#""spec": {"volume_type": "fast", "size_gib": 1}"#;
    assert!(new(&format!("{{{spec}}}")).is_ok());
    for twice in [
        r#"{"spec": {"volume_type": "fast", "size_gib": 1, "size_gib": 1}}"#.into(),
        format!("{{{spec}, {spec}}}"),
        format!(r#"{{"labels": {{"a": "1", "a": "2"}}, {spec}}}"#),
        format!(r#"{{"status": {{"a": [{{"b": 1, "b": 1}}]}}, {spec}}}"#),
        format!(r#"{{"status": 1, "status": 1, {spec}}}"#),
    ] {
        assert!(new(&twice).is_err(), "{twice}");
    }
    let once = r#"{"labels": {"a": "1"}, "spec": {"a": 1, "b": [{"a": -1.5}, {"a": true}]}}"#;
    let spec = read(once).unwrap().sent.spec;
    assert_eq!(spec, Some(json!({"a": 1, "b": [{"a": -1.5}, {"a": true}]})));
}

/// `serde_json` gives a raw value under a name of its own, and its `Value` parses the text there: a
/// client's field of that name is one that no object has, and its text is not read.
#[test]
fn a_text_in_the_spec_is_not_read_as_json() {
    let raw = |text: &str| json!({ "$serde_json::private::RawValue": text });
    let stored = json!({"vcpus": 2, "memory_mib": 64,
        "boot_disk": {"volume_type": "fast", "size_gib": 10, "image": {"name": "debian"}}});
    for patch in [
        raw(r#"{"vcpus": 4, "vcpus": 8}"#),
        json!({ "boot_disk": raw(r#"{"size_gib": 20}"#) }),
    ] {
        let done = patched::<InstanceSpec>(&stored, &patch);
        assert_eq!(done, None, "{patch}");
    }
}

/// A type that would take an unknown field without a word is refused whole, so that no kind can get
/// one unseen.
#[test]
fn a_type_that_hides_unknown_fields_is_refused() {
    #[derive(Deserialize)]
    #[expect(dead_code)]
    struct Inner {
        a: u32,
    }
    #[derive(Deserialize)]
    #[expect(dead_code)]
    struct Flattened {
        #[serde(flatten)]
        inner: Inner,
    }
    #[derive(Deserialize)]
    #[expect(dead_code)]
    #[serde(tag = "kind")]
    enum Tagged {
        One { a: u32 },
    }
    #[derive(Deserialize)]
    #[expect(dead_code)]
    #[serde(untagged)]
    enum Untagged {
        One { a: u32 },
    }
    fn hides<T: DeserializeOwned>(value: Value) {
        assert!(
            serde_json::from_value::<T>(value.clone()).is_ok(),
            "{value}"
        );
        assert!(known::<T>(value.clone()).is_none(), "{value}");
    }
    assert!(known::<Inner>(json!({"a": 1})).is_some());
    hides::<Flattened>(json!({"a": 1}));
    hides::<Tagged>(json!({"kind": "One", "a": 1}));
    hides::<Untagged>(json!({"a": 1}));
}

/// Labels by key: one sent is set, `null` takes it away, there or not; `null` for all of them.
#[test]
fn labels_are_merged_by_key() {
    let before = json!({"a": "1", "b.c/d": "2"});
    for (sent, asked, want) in [
        (json!({}), false, before.clone()),
        (json!({"labels": {}}), true, before.clone()),
        (
            json!({"labels": {"a": "3", "e": "4"}}),
            true,
            json!({"a": "3", "b.c/d": "2", "e": "4"}),
        ),
        (
            json!({"labels": {"b.c/d": null, "e": null}}),
            true,
            json!({"a": "1"}),
        ),
        (json!({"labels": null}), true, json!({})),
    ] {
        let update: Update<VolumeSpec> = serde_json::from_value(sent.clone()).unwrap();
        let mut labels = serde_json::from_value(before.clone()).unwrap();
        assert_eq!(update.relabel(&mut labels), asked, "{sent}");
        assert_eq!(json!(labels), want, "{sent}");
    }
    for bad in [json!({"labels": {"a": 1}}), json!({"labels": ["a"]})] {
        assert!(serde_json::from_value::<Update<VolumeSpec>>(bad).is_err());
    }
}

/// What the platform sets is refused when it is not what the object has, `null` too, and said so;
/// another field at the top is not the body of a change. The same is taken.
#[test]
fn a_patch_of_server_set_fields_is_refused() {
    let read = |field: &str, v: Value| {
        serde_json::from_value::<Update<VolumeSpec>>(json!({"labels": {}, field: v}))
    };
    let part = json!({"labels": {"a": "1"}, "n": 1, "in": {"list": [{"x": 1}]}});
    let shown = json!({"metadata": part, "status": part});
    let compare = |field: &str, v: Value| {
        let answer = read(field, v).unwrap().compare(&shown);
        answer.map_err(|e| e.to_string())
    };
    for field in ["metadata", "status"] {
        for (v, at) in [
            (json!(null), ""),
            (json!("x"), ""),
            (json!({"other": 1}), ""),
            (json!({"n": "1"}), ".n"),
            (json!({"n": null}), ".n"),
            (json!({"n": 1, "in": {"list": []}}), ".in.list"),
            (json!({"in": {"list": [{}]}}), ".in.list"),
            (json!({"in": {"list": [{"x": 1}], "other": 1}}), ".in"),
        ] {
            let said = compare(field, v).unwrap_err();
            let want = format!("{field}{at} is not what the object has now: ");
            assert!(said.contains(&want), "{said}");
        }
        for v in [part.clone(), json!({}), json!({"n": 1, "other": null})] {
            assert_eq!(compare(field, v), Ok(()));
        }
    }
    assert!(compare("metadata", json!({"labels": {}})).is_err());
    assert!(read("uid", json!(null)).unwrap().sent.uid.is_some());
    assert_eq!(compare("etag", json!(null)), Ok(()));
    assert!(read("label", json!({})).is_err());
}

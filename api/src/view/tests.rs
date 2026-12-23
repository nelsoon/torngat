#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::samples::{self, MARKERS, paths};
use super::*;

fn to_json(v: &impl Serialize) -> Value {
    serde_json::to_value(v).unwrap()
}

/// `v` without the value at each of `hidden`, nor an object left empty by it.
fn without(mut v: Value, hidden: &[&str]) -> Value {
    for path in hidden {
        remove(&mut v, path);
    }
    v
}

fn remove(v: &mut Value, path: &str) {
    let (parent, field) = path.rsplit_once('.').unwrap();
    if let Some(Value::Object(o)) = v.pointer_mut(&format!("/{}", parent.replace('.', "/")))
        && o.remove(field).is_some()
        && o.is_empty()
    {
        remove(v, parent);
    }
}

/// The view, with the status `V`, of the stored `objects`, which between them have every field
/// and every variant set, against the pinned lists of their kind: it shows what is listed as
/// shown and nothing else, the stored object has the fields of the two lists and no other, and
/// what is shown reads as it is stored.
fn check<V, S, St>(mut objects: Vec<Object<S, St>>, shown: &[&str], hidden: &[&str])
where
    S: Clone + Debug + PartialEq + Serialize + DeserializeOwned,
    St: Clone + Default + Serialize,
    V: From<St> + Debug + PartialEq + Serialize + DeserializeOwned,
    View<S, V>: Shown,
{
    let shown = [samples::META_SHOWN, shown].concat();
    let hidden = [samples::META_HIDDEN, hidden].concat();
    let (mut seen, mut stored) = (BTreeSet::new(), BTreeSet::new());
    // The first one in every scope too.
    for scope in samples::scopes() {
        let mut o = objects[0].clone();
        o.metadata.scope = scope;
        objects.push(o);
    }
    for object in objects {
        let whole = to_json(&object);
        let view = View::<S, V>::from(object.clone());
        let answer = to_json(&view);
        seen.extend(paths(&answer));
        stored.extend(paths(&whole));
        let text = answer.to_string();
        for m in MARKERS {
            assert!(!text.contains(m), "{m} in {text}");
        }
        // The same names, forms and values as stored; and a client reads it back.
        assert_eq!(answer, without(whole, &hidden));
        assert_eq!(serde_json::from_value::<View<S, V>>(answer).unwrap(), view);
        // What the stored object leaves out when it is not set, the view leaves out too.
        let mut bare = object;
        bare.status = St::default();
        let whole = to_json(&bare);
        let answer = to_json(&View::<S, V>::from(bare));
        assert_eq!(answer, without(whole, &hidden));
    }
    let set = |l: &[&str]| -> BTreeSet<String> { l.iter().map(|p| (*p).to_owned()).collect() };
    assert_eq!(seen, set(&shown), "shown, against the pinned list");
    let both = [shown, hidden].concat();
    assert_eq!(set(&both).len(), both.len(), "a field is pinned twice");
    assert_eq!(stored, set(&both), "stored, against both pinned lists");
}

#[test]
fn instance_view_shown_fields() {
    use samples::{INSTANCE_HIDDEN, INSTANCE_SHOWN};
    check::<InstanceStatusView, _, _>(samples::instances(), INSTANCE_SHOWN, INSTANCE_HIDDEN);
}

#[test]
fn volume_view_shown_fields() {
    use samples::{VOLUME_HIDDEN, VOLUME_SHOWN};
    check::<VolumeStatusView, _, _>(samples::volumes(), VOLUME_SHOWN, VOLUME_HIDDEN);
}

#[test]
fn image_view_shown_fields() {
    use samples::{IMAGE_HIDDEN, IMAGE_SHOWN};
    check::<ImageStatusView, _, _>(samples::images(), IMAGE_SHOWN, IMAGE_HIDDEN);
}

#[test]
fn network_view_shown_fields() {
    use samples::{NETWORK_HIDDEN, NETWORK_SHOWN};
    check::<NetworkStatusView, _, _>(samples::networks(), NETWORK_SHOWN, NETWORK_HIDDEN);
}

#[test]
fn organization_view_shown_fields() {
    use samples::{ORGANIZATION_HIDDEN, ORGANIZATION_SHOWN};
    check::<OrganizationStatusView, _, _>(
        samples::organizations(),
        ORGANIZATION_SHOWN,
        ORGANIZATION_HIDDEN,
    );
}

#[test]
fn folder_view_shown_fields() {
    use samples::{FOLDER_HIDDEN, FOLDER_SHOWN};
    check::<FolderStatusView, _, _>(samples::folders(), FOLDER_SHOWN, FOLDER_HIDDEN);
}

#[test]
fn project_view_shown_fields() {
    use samples::{PROJECT_HIDDEN, PROJECT_SHOWN};
    check::<ProjectStatusView, _, _>(samples::projects(), PROJECT_SHOWN, PROJECT_HIDDEN);
}

#[test]
fn identity_provider_view_shown_fields() {
    use samples::{IDENTITY_PROVIDER_HIDDEN, IDENTITY_PROVIDER_SHOWN};
    check::<IdentityProviderStatusView, _, _>(
        samples::identity_providers(),
        IDENTITY_PROVIDER_SHOWN,
        IDENTITY_PROVIDER_HIDDEN,
    );
}

/// Directly under the organization is said, not left out: absent means not computed.
#[test]
fn no_ancestors_is_an_empty_list() {
    let mut folder = samples::folder();
    folder.status.ancestors = Some(vec![]);
    let mut project = samples::project();
    project.status.ancestors = Some(vec![]);
    for view in [
        to_json(&FolderView::from(folder)),
        to_json(&ProjectView::from(project)),
    ] {
        assert_eq!(view["status"].get("ancestors"), Some(&json!([])));
    }
}

/// A view reads what the stored object reads, with the same values for what is not there.
#[test]
fn a_view_reads_with_the_stored_defaults() {
    fn same<V, S, St>(spec: Value)
    where
        S: Debug + PartialEq + DeserializeOwned,
        St: Default + DeserializeOwned,
        V: From<St> + Debug + PartialEq + DeserializeOwned,
    {
        let least = json!({
            "metadata": {"name": "a", "scope": {"kind": "platform"}},
            "spec": spec,
            "status": {},
        });
        let stored: Object<S, St> = serde_json::from_value(least.clone()).unwrap();
        let view: View<S, V> = serde_json::from_value(least).unwrap();
        assert_eq!(view, stored.into());
    }
    same::<InstanceStatusView, InstanceSpec, InstanceStatus>(to_json(&samples::instance().spec));
    same::<VolumeStatusView, VolumeSpec, VolumeStatus>(to_json(&samples::volume().spec));
    same::<ImageStatusView, ImageSpec, ImageStatus>(to_json(&samples::image().spec));
    same::<NetworkStatusView, NetworkSpec, NetworkStatus>(to_json(&samples::network().spec));
    same::<OrganizationStatusView, OrganizationSpec, OrganizationStatus>(to_json(
        &samples::organization().spec,
    ));
    same::<FolderStatusView, FolderSpec, FolderStatus>(to_json(&samples::folder().spec));
    same::<ProjectStatusView, ProjectSpec, ProjectStatus>(to_json(&samples::project().spec));
    same::<IdentityProviderStatusView, IdentityProviderSpec, IdentityProviderStatus>(to_json(
        &samples::identity_provider().spec,
    ));
}

/// An operation is shown whole: a field added to it is shown once it is in the pinned list.
#[test]
fn operation_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let op = Operation::sample();
    is_shown(&op);
    let seen = paths(&to_json(&op));
    assert!(
        seen.iter().eq(samples::OPERATION_SHOWN),
        "{seen:?}, against the pinned list"
    );
}

/// The answers of an upload and of a delete are made for their readers, with no stored object
/// behind them.
#[test]
fn upload_and_deleted_shown_fields() {
    fn seen(v: &impl Shown) -> BTreeSet<String> {
        paths(&to_json(v))
    }
    let upload = samples::upload();
    let part = seen(&upload.parts[0]);
    assert!(part.iter().eq(samples::UPLOAD_PART_SHOWN), "{part:?}");
    let upload = seen(&upload);
    assert!(upload.iter().eq(samples::UPLOAD_SHOWN), "{upload:?}");
    let deleted = seen(&samples::deleted());
    assert!(deleted.iter().eq(samples::DELETED_SHOWN), "{deleted:?}");
}

/// Each marker is in a stored object: one that is in none would prove nothing of the views.
#[test]
fn every_marker_is_in_a_stored_object() {
    let stored = [
        to_json(&samples::instance()),
        to_json(&samples::volume()),
        to_json(&samples::image()),
        to_json(&samples::network()),
        to_json(&samples::organization()),
        to_json(&samples::folder()),
        to_json(&samples::project()),
    ];
    let stored = json!(stored).to_string();
    for m in MARKERS {
        assert!(stored.contains(m), "{m}");
    }
}

#[test]
fn a_page_and_an_empty_answer_on_the_wire() {
    fn answer(v: &impl Shown) -> Value {
        to_json(v)
    }
    let op = Operation::sample();
    let mut page = List {
        items: vec![op.clone()],
        next_page_token: Some("vm".to_owned()),
    };
    assert_eq!(
        answer(&page),
        json!({"items": [op], "next_page_token": "vm"})
    );
    page.next_page_token = None;
    assert_eq!(answer(&page), json!({"items": [op]}));
    assert_eq!(answer(&Empty {}), json!({}));
    assert_eq!(answer(&Deleted::default()), json!({}));
}

/// What makes a new field a decision is that it must be named where a view is made and where the
/// samples are: no rest pattern or struct update there, and no sample value that the JSON leaves
/// out. A check of the text, for the usual forms: a signal, not a proof. Not seen: another way to
/// write such a value (an empty text, a zero in a call), and a field that is never written
/// (`skip_serializing`, `skip`) or only under a condition of its own; the last two would be in
/// neither pinned list without a failure.
#[test]
fn a_new_field_must_be_named() {
    fn code(text: &str) -> String {
        text.lines()
            .filter(|l| !l.trim_start().starts_with("//"))
            .collect::<Vec<_>>()
            .join("\n")
    }
    let view = code(include_str!("../view.rs"));
    assert!(view.contains("let InstanceStatus {"));
    assert!(!view.contains(".."), "a rest pattern in view.rs");

    let operation = code(include_str!("../operation.rs"));
    let (_, sample) = operation.split_once("pub fn sample() -> Self {").unwrap();
    let (sample, _) = sample.split_once("\n    }").unwrap();
    assert!(sample.contains("done: true"));
    for text in [&code(include_str!("samples.rs")), sample] {
        for word in [
            "..",
            "None",
            "false",
            "default()",
            "::new()",
            "vec![]",
            ": 0",
        ] {
            assert!(!text.contains(word), "{word} in a sample");
        }
    }
}

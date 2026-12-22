#![allow(clippy::unwrap_used)]

use std::collections::BTreeSet;
use std::fmt::Debug;

use serde::de::DeserializeOwned;
use serde_json::{Value, json};

use super::samples::{self, Fields, MARKERS, paths};
use super::*;
use crate::image::Checksum;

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
fn check<V, S, St>(objects: Vec<Object<S, St>>, kind: Fields)
where
    S: Clone + Debug + PartialEq + Serialize + DeserializeOwned,
    St: Clone + Default + Serialize,
    V: From<St> + Debug + PartialEq + Serialize + DeserializeOwned,
    View<S, V>: Shown,
{
    let shown = [samples::META.shown, kind.shown].concat();
    let hidden = [samples::META.hidden, kind.hidden].concat();
    let (mut seen, mut stored) = (BTreeSet::new(), BTreeSet::new());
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
    check::<InstanceStatusView, _, _>(vec![samples::instance()], samples::INSTANCE);
}

#[test]
fn volume_view_shown_fields() {
    let boot = samples::volume();
    let mut of_image = boot.clone();
    of_image.status.owner = Some(VolumeOwner::Image {
        image: Uuid::from_u128(3),
    });
    check::<VolumeStatusView, _, _>(vec![boot, of_image], samples::VOLUME);
}

#[test]
fn image_view_shown_fields() {
    let sha256 = samples::image();
    let mut sha512 = sha256.clone();
    sha512.spec.source.checksum = Checksum::Sha512("0".repeat(128));
    check::<ImageStatusView, _, _>(vec![sha256, sha512], samples::IMAGE);
}

#[test]
fn network_view_shown_fields() {
    let private = samples::network();
    let mut provider = private.clone();
    provider.spec = NetworkSpec::Provider {
        network: Name::new("public").unwrap(),
    };
    check::<NetworkStatusView, _, _>(vec![private, provider], samples::NETWORK);
}

/// An operation is shown whole: a field added to it is shown once it is in the pinned list.
#[test]
fn operation_shown_fields() {
    fn is_shown(_: &impl Shown) {}
    let op = Operation::sample();
    is_shown(&op);
    let seen = paths(&to_json(&op));
    assert!(
        seen.iter().eq(samples::OPERATION),
        "{seen:?}, against the pinned list"
    );
}

/// Each marker is in a stored object: one that is in none would prove nothing of the views.
#[test]
fn every_marker_is_in_a_stored_object() {
    let stored = [
        to_json(&samples::instance()),
        to_json(&samples::volume()),
        to_json(&samples::image()),
        to_json(&samples::network()),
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
}

/// What makes a new field a decision is that it must be named where a view is made and where the
/// samples are: no rest pattern or struct update there, and no sample value that the JSON leaves
/// out. A check of the text: a signal, not a proof.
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
        for word in ["..", "None", "false", "default()", "::new()", "vec![]"] {
            assert!(!text.contains(word), "{word} in a sample");
        }
    }
}

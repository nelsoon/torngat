//! Tags: their stored form and its bounds, which of them a node has, and that no decision reads what
//! whoever may change an object writes on it.

use std::path::Path;

use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_api::iam::{MAX_PRINCIPAL_ID_LEN, Node};
use torngat_api::identity::Groups;
use torngat_api::tag::TagError;
use torngat_iam::{
    MAX_NODE_TAGS_RECORD_LEN, MAX_TAG_KEY_RECORD_LEN, Misread, StoredTagKey, StoredTagValue,
    TagDamage, Tags, Undecided, decode_tags, encode_tags,
};
use uuid::Uuid;

use crate::world::{World, active, folder, name, org, person, project, uid};

/// A tag key and the tags of a node as stored, version 1. Only ever added to.
const KNOWN_KEY: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","name":"env","description":"Where it runs","values":[{"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","name":"prod","description":""},{"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","name":"dev","description":"Anything goes"}],"create_time":"2026-12-23T10:00:00Z","created_by":"laptop"}"#;
const KNOWN_TAGS: &str = r#"{"v":1,"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a8b","tags":[{"key":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","value":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"},{"key":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a7b","value":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a7c"}],"update_time":"2026-12-23T10:00:00Z","updated_by":"laptop"}"#;
/// The node that has them.
const NODE: Uuid = Uuid::from_u128(0x0193b2a4_5c6d_7e8f_9a0b_1c2d3e4f5a8b);

/// 2026-12-23T10:00:00Z.
fn at() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_798_020_000).unwrap()
}

fn read_key(value: &Value) -> Result<StoredTagKey, TagDamage> {
    StoredTagKey::decode("env", value.to_string().as_bytes())
}

fn read_tags(value: &Value) -> Result<Tags, TagDamage> {
    decode_tags(NODE, value.to_string().as_bytes())
}

fn write_tags(tags: &Tags) -> Result<Vec<u8>, TagDamage> {
    encode_tags(NODE, tags, "laptop", at())
}

#[test]
fn the_stored_tags_known_answer() {
    let key = StoredTagKey::decode("env", KNOWN_KEY.as_bytes()).unwrap();
    assert_eq!(key.values[1].name, name("dev"));
    assert_eq!(key.encode().unwrap(), KNOWN_KEY.as_bytes());
    let tags = decode_tags(NODE, KNOWN_TAGS.as_bytes()).unwrap();
    assert_eq!(tags.get(&key.uid), Some(&key.values[0].uid));
    assert_eq!(write_tags(&tags).unwrap(), KNOWN_TAGS.as_bytes());
    let none = write_tags(&Tags::new()).unwrap();
    assert_eq!(decode_tags(NODE, &none), Ok(Tags::new()));
}

/// What was attached to an earlier object of the name is not attached to this one.
#[test]
fn the_tags_of_an_earlier_object_do_not_count() {
    let read = |node| decode_tags(node, KNOWN_TAGS.as_bytes()).unwrap();
    assert_eq!(read(NODE).len(), 2);
    assert_eq!(read(uid(1)), Tags::new());
}

/// A release can come to refuse a character that was accepted: the text is blank to who reads the
/// key, which stays with all of its values.
#[test]
fn a_description_never_damages_a_tag_key() {
    let known: Value = serde_json::from_str(KNOWN_KEY).unwrap();
    let intact = read_key(&known).unwrap();
    for bad in ["a\nb", "a\u{202E}b", &"a".repeat(257)] {
        let mut stored = known.clone();
        stored["description"] = json!(bad);
        stored["values"][1]["description"] = json!(bad);
        let mut blank = intact.clone();
        blank.description.clear();
        blank.values[1].description.clear();
        assert_eq!(read_key(&stored), Ok(blank), "{bad:?}");
    }
}

/// A record of tags is read whole or refused, never read as fewer tags: another version, a field
/// that is not known, a `null`, another form, a uid that is nil or there twice, one tag too many.
#[test]
fn a_record_of_tags_is_read_whole_or_refused() {
    let key: Value = serde_json::from_str(KNOWN_KEY).unwrap();
    let tags: Value = serde_json::from_str(KNOWN_TAGS).unwrap();
    let with = |known: &Value, at: &str, field: &str, value: Value| {
        let mut other = known.clone();
        other.pointer_mut(at).unwrap()[field] = value;
        other
    };
    let unreadable = Some(TagDamage::Misread(Misread::Unreadable));
    for (field, value) in [("v", json!(2)), ("v", json!(null)), ("until", json!("x"))] {
        let of_a_key = with(&key, "", field, value.clone());
        assert_eq!(read_key(&of_a_key).err(), unreadable, "{field}: {value}");
        let of_a_node = with(&tags, "", field, value.clone());
        assert_eq!(read_tags(&of_a_node).err(), unreadable, "{field}: {value}");
    }
    let note = with(&key, "/values/0", "note", json!(1));
    assert_eq!(read_key(&note).err(), unreadable);
    for (field, value) in [("note", json!(1)), ("value", json!(null))] {
        let other = with(&tags, "/tags/0", field, value);
        assert_eq!(read_tags(&other).err(), unreadable, "{field}");
    }
    // The fields in their order, without their names, as serde alone would read them.
    let in_order = json!([1, tags["tags"]]);
    for other in [
        in_order,
        json!({"v": 1, "tags": []}),
        json!({}),
        json!(null),
    ] {
        assert_eq!(read_tags(&other).err(), unreadable, "{other}");
    }

    let same_name = with(&key, "/values/1", "name", json!("prod"));
    let twice = TagDamage::OutOfBounds(TagError::ValueTwice);
    assert_eq!(read_key(&same_name), Err(twice));
    let elsewhere = StoredTagKey::decode("team", KNOWN_KEY.as_bytes());
    assert_eq!(elsewhere, Err(TagDamage::AnotherName));
    for bad in [json!(uid(0)), key["uid"].clone()] {
        let of_a_value = with(&key, "/values/1", "uid", bad.clone());
        assert_eq!(read_key(&of_a_value), Err(TagDamage::Uid), "{bad}");
        let of_a_tag = with(&tags, "/tags/1", "key", bad.clone());
        assert_eq!(read_tags(&of_a_tag), Err(TagDamage::Uid), "{bad}");
    }

    let many = |n: u128| -> Tags { (1..=n).map(|i| (uid(i), uid(1000 + i))).collect() };
    let list = many(17).into_iter();
    let list: Vec<_> = list
        .map(|(key, value)| json!({"key": key, "value": value}))
        .collect();
    let over = with(&tags, "", "tags", json!(list));
    assert_eq!(read_tags(&over), Err(TagDamage::TooMany));
    assert_eq!(write_tags(&many(17)), Err(TagDamage::TooMany));
    let of_no_node = with(&tags, "", "node_uid", json!(uid(0)));
    assert_eq!(read_tags(&of_no_node), Err(TagDamage::Uid));
    let value = |i| json!({"uid": uid(i), "name": format!("v{i}"), "description": ""});
    let of_values = |n: u128| with(&key, "", "values", (1..=n).map(value).collect());
    assert_eq!(read_key(&of_values(16)).unwrap().values.len(), 16);
    let too_many = TagDamage::OutOfBounds(TagError::ValueCount);
    assert_eq!(read_key(&of_values(17)), Err(too_many));

    // A record at its bound is read, and one byte more is not.
    let padded = |known: &str, len: usize| format!("{known:<len$}").into_bytes();
    let read = |len| StoredTagKey::decode("env", &padded(KNOWN_KEY, len));
    assert!(read(MAX_TAG_KEY_RECORD_LEN).is_ok());
    assert_eq!(
        read(MAX_TAG_KEY_RECORD_LEN + 1),
        Err(TagDamage::Misread(Misread::TooLong))
    );
    let read = |len| decode_tags(NODE, &padded(KNOWN_TAGS, len));
    assert!(read(MAX_NODE_TAGS_RECORD_LEN).is_ok());
    assert_eq!(
        read(MAX_NODE_TAGS_RECORD_LEN + 1),
        Err(TagDamage::Misread(Misread::TooLong))
    );
}

/// Every key that a request can ask for fits its record, and as many tags as a node can have theirs,
/// by whoever has the longest name.
#[test]
fn the_longest_tag_key_fits_its_record() {
    let mut key = StoredTagKey::decode("env", KNOWN_KEY.as_bytes()).unwrap();
    // The longest a character of a text can be in JSON: a quote, escaped.
    key.description = "\"".repeat(256);
    let values = (1..=16).map(|i| StoredTagValue {
        uid: uid(i),
        name: name(&format!("{}{i:02}", "n".repeat(61))),
        description: "\"".repeat(256),
    });
    key.values = values.collect();
    let who = person(1, &"\"".repeat(MAX_PRINCIPAL_ID_LEN), Groups::NotStated);
    // The names of the person's organization and provider longest too.
    key.created_by = who.author() + &"n".repeat(126);
    // The longest a time can be, too.
    key.create_time = at() + time::Duration::nanoseconds(123_456_789);
    let full: Tags = (1..=16).map(|i| (uid(i), uid(1000 + i))).collect();
    let value = encode_tags(NODE, &full, &key.created_by, key.create_time).unwrap();
    assert_eq!(decode_tags(NODE, &value), Ok(full));
    let value = key.encode().unwrap();
    assert_eq!(StoredTagKey::decode("env", &value), Ok(key.clone()));
    key.created_by += &"a".repeat(MAX_TAG_KEY_RECORD_LEN);
    assert_eq!(key.encode(), Err(TagDamage::Misread(Misread::TooLong)));
}

/// E5: a node has the tags of what it is in and its own; for a key that both have, its own value.
/// What a project says reaches neither its organization nor another project.
#[test]
fn the_project_s_value_wins_for_a_key() {
    let (web, db) = (project("acme", "web"), project("acme", "db"));
    let world = World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (folder("acme", "eng"), None, active(2)),
            (web.clone(), Some(name("eng")), active(3)),
            (db.clone(), None, active(4)),
        ],
        ..World::default()
    };
    let (env, team, prod, dev, red) = (uid(10), uid(20), uid(11), uid(12), uid(21));
    let tags = |on: &Node| {
        let mut facts = world.facts(on);
        for n in &mut facts.chain {
            n.tags = Some(match &n.node {
                Node::Organization { .. } => [(env, prod), (team, red)].into(),
                node if *node == web => [(env, dev)].into(),
                _ => Tags::new(),
            });
        }
        facts.tags().unwrap()
    };
    assert_eq!(tags(&org("acme")), [(env, prod), (team, red)].into());
    assert_eq!(tags(&web), [(env, dev), (team, red)].into());
    assert_eq!(tags(&db), [(env, prod), (team, red)].into());
}

/// Not read is not that there are none: who asks for the tags of a node gets an error where those of
/// one node of its chain are missing.
#[test]
fn tags_that_were_not_read_are_an_error() {
    let web = project("acme", "web");
    let world = World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (web.clone(), None, active(2)),
        ],
        ..World::default()
    };
    let mut facts = world.facts(&web);
    for unread in 0..2 {
        for (i, on) in facts.chain.iter_mut().enumerate() {
            on.tags = (i != unread).then(Tags::new);
        }
        let node = facts.chain[unread].node.clone();
        assert_eq!(facts.tags(), Err(Undecided::TagsNotRead(node)));
    }
    facts.chain[1].tags = Some(Tags::new());
    assert_eq!(facts.tags(), Ok(Tags::new()));
    // No node at all is no node without tags.
    facts.chain.clear();
    assert_eq!(facts.tags(), Err(Undecided::BrokenChain));
}

/// Q728 a: whoever may change an object writes its labels, so a decision that read one would let them
/// lift a rule on themselves. Nothing that decides, or reads what a decision is made from, names them.
#[test]
fn no_decision_reads_a_label() {
    let crates = Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
    let mut files = Vec::new();
    for of in ["iam/src", "iam/src/decide", "iam/src/deny"] {
        let ours = std::fs::read_dir(crates.join(of)).unwrap();
        files.extend(ours.map(|f| f.unwrap().path()));
    }
    files.retain(|f| !f.ends_with("iam/src/decide") && !f.ends_with("iam/src/deny"));
    for of in ["decide.rs", "decide/explain.rs"] {
        assert!(files.iter().any(|f| f.ends_with(of)), "{of}");
    }
    let gate = [
        "load.rs",
        "auth.rs",
        "auth/proof.rs",
        "role_bindings.rs",
        "custom_roles.rs",
        "identity_providers.rs",
        "platform/identity_providers.rs",
        "platform/state.rs",
    ];
    files.extend(gate.map(|f| crates.join("apiserver/src").join(f)));
    for file in files {
        // A directory fails here: the scan must then go into it.
        let source = std::fs::read_to_string(&file).unwrap();
        for (i, line) in source.lines().enumerate() {
            // A comment reads nothing.
            if line.trim_start().starts_with("//") {
                continue;
            }
            let mut words = line.split(|c: char| !c.is_ascii_alphanumeric() && c != '_');
            let named = words.any(|w| w == "labels");
            assert!(!named, "{}:{}", file.display(), i + 1);
        }
    }
}

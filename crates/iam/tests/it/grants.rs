//! A role binding as it is stored: its form, its bounds, and what is not read.

use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_api::iam::{
    AccountOwner, AccountRef, MAX_PRINCIPAL_ID_LEN, Node, NotApplied, Origin, Principal, RoleOwner,
};
use torngat_api::identity::Groups;
use torngat_iam::{
    Account, BindingRecord, Catalogue, Format, Principal as Caller, Provider, StoredBinding,
    standing,
};
use uuid::Uuid;

use crate::world::{World, active, name, org, person, principal, project, role, uid};

const ID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

/// Records as stored, version 1: of a predefined role to a group, of a custom role to a user, and to
/// a service account on the platform. Only ever added to.
const KNOWN: [&str; 3] = [
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"viewer","principal":{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ops"},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop","origin":"setup_code"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"billing","role_owner":"organization","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop","origin":"direct"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"platform"},"role":"platform.viewer","principal":{"kind":"service_account","owner":{"kind":"platform"},"account":"app","account_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f"},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop","origin":"recovery"}"#,
];

fn read(value: &[u8]) -> Option<BindingRecord> {
    StoredBinding::decode(ID, value).binding
}

fn encoded(record: &BindingRecord) -> Option<Vec<u8>> {
    record.encode().unwrap()
}

#[test]
fn the_role_binding_record_known_answer() {
    for known in KNOWN {
        let record = read(known.as_bytes()).unwrap();
        assert_eq!(record.uid.to_string(), ID);
        assert_eq!(encoded(&record).unwrap(), known.as_bytes());
    }
    let [group, user, account] = KNOWN.map(|k| read(k.as_bytes()).unwrap());
    assert_eq!((group.role_owner, group.role_uid), (None, None));
    assert_eq!(group.origin, Origin::SetupCode);
    assert_eq!(user.role_owner, Some(RoleOwner::Organization));
    assert_eq!((account.node, account.node_uid), (Node::Platform {}, None));
}

/// A field that is not known is refused, wherever it is: left out, a later release's condition
/// would read as a binding without one. So is a word that is not known, and a value that is null.
#[test]
fn a_role_binding_refuses_what_it_does_not_know() {
    let changed = |known: &Value, at: &str, field: &str, value: Value| {
        let mut other = known.clone();
        other.pointer_mut(at).unwrap()[field] = value;
        read(other.to_string().as_bytes())
    };
    for known in KNOWN {
        let known: Value = serde_json::from_str(known).unwrap();
        assert!(read(known.to_string().as_bytes()).is_some());
        for at in ["", "/node", "/principal"] {
            let until = json!("2027-01-01T00:00:00Z");
            assert_eq!(changed(&known, at, "until", until), None, "{at:?}");
        }
        let principal_uid = match known["principal"]["kind"].as_str() {
            Some("service_account") => "account_uid",
            _ => "provider_uid",
        };
        for (at, field) in [
            ("", "node_uid"),
            ("", "role_owner"),
            ("", "role_uid"),
            ("/principal", principal_uid),
        ] {
            let null = changed(&known, at, field, json!(null));
            assert_eq!(null, None, "{field}");
        }
        for (at, field, unknown) in [
            ("/principal", "kind", "robot"),
            ("", "role", "a.b"),
            ("", "origin", "elsewhere"),
            ("/node", "kind", "region"),
        ] {
            let other = changed(&known, at, field, json!(unknown));
            assert_eq!(other, None, "{field}");
        }
        for v in [json!(0), json!(2), json!("1"), json!(null)] {
            assert_eq!(changed(&known, "", "v", v.clone()), None, "{v}");
        }
        let mut without = known.clone();
        without.as_object_mut().unwrap().remove("v");
        assert_eq!(read(without.to_string().as_bytes()), None);
    }
    for damaged in ["", "[]", "{}", "null", "{"] {
        assert_eq!(read(damaged.as_bytes()), None, "{damaged:?}");
    }
    // The fields in their order, without their names, as serde alone would read them.
    let known: Value = serde_json::from_str(KNOWN[1]).unwrap();
    let in_order = [
        "v",
        "uid",
        "node",
        "node_uid",
        "role",
        "role_owner",
        "role_uid",
        "principal",
        "create_time",
        "created_by",
        "origin",
    ]
    .map(|f| known[f].clone());
    assert!(serde_json::from_value::<BindingRecord>(json!(in_order)).is_ok());
    assert_eq!(read(json!(in_order).to_string().as_bytes()), None);
    // So inside it, and a word written as serde's other form of an enum.
    for (field, other) in [
        ("node", json!(["project", "acme", "web"])),
        (
            "principal",
            json!(["user", "corp", known["principal"]["provider_uid"], "ann"]),
        ),
        ("origin", json!({"direct": null})),
    ] {
        assert_ne!(known[field], other);
        assert_eq!(changed(&known, "", field, other), None, "{field}");
    }
}

/// A record under another id than its own is damaged, whatever it says: else it would go on giving
/// once the id it states is revoked.
#[test]
fn a_role_binding_under_another_id_is_damaged() {
    let web = project("acme", "web");
    let mut w = World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (web.clone(), None, active(2)),
        ],
        bindings: Vec::new(),
        providers: vec![(
            org("acme"),
            Provider {
                uid: uid(10),
                disabled: false,
            },
        )],
        rules: Vec::new(),
    };
    w.grant(100, &web, "viewer", principal(10, "ann"));
    let value = encoded(&w.bindings[0]).unwrap();
    let facts = w.facts(&web);
    let why = |id: &str| {
        let stored = StoredBinding::decode(id, &value);
        assert_eq!(stored.id, id);
        let on = facts.chain.last().unwrap();
        standing(&Catalogue::predefined(), on, &facts.providers, &stored)
    };
    assert_eq!(why(&uid(100).to_string()), None);
    let upper = uid(0xabc).to_string().to_uppercase();
    for other in ["", "x", &uid(101).to_string(), &upper] {
        assert_eq!(why(other), Some(NotApplied::Unreadable), "{other:?}");
    }
}

/// A grant to `principal` by `by` with every other text at its longest.
fn longest(principal: Principal, by: &Caller) -> BindingRecord {
    let long = "n".repeat(63);
    BindingRecord {
        v: Format,
        uid: Uuid::max(),
        node: Node::Organization { org: name("acme") },
        node_uid: Some(Uuid::max()),
        role: role(&long),
        role_owner: Some(RoleOwner::Organization),
        role_uid: Some(Uuid::max()),
        principal,
        create_time: OffsetDateTime::from_unix_timestamp_nanos(1_798_000_000_123_456_789).unwrap(),
        // The names of a person's organization and provider longest too.
        created_by: by.author() + &long + &long,
        origin: Origin::SetupCode,
    }
}

/// The longest names and identifiers fit in a record, whoever made it and on the longest node, but
/// for identifiers full of characters that JSON escapes, which are not written.
#[test]
fn the_longest_role_binding_of_plain_text_fits_its_record() {
    let long = name(&"n".repeat(63));
    let node = Node::Project {
        org: long.clone(),
        project: long.clone(),
    };
    let owner = AccountOwner::Project {
        org: long.clone(),
        project: long.clone(),
    };
    let to_user = |id: &str| {
        let mut to = principal(1, id);
        if let Principal::User(who) = &mut to {
            who.provider = long.clone();
        }
        to
    };
    let account = AccountRef {
        owner: owner.clone(),
        account: long.clone(),
        account_uid: Some(Uuid::max()),
    };
    let by_account = Caller::ServiceAccount {
        account: Account {
            owner,
            owner_uid: Some(Uuid::max()),
            name: long.clone(),
            uid: Uuid::max(),
        },
        key: long.clone(),
    };
    let by_person = |id: &str| person(1, id, Groups::NotStated);
    let id = "u".repeat(MAX_PRINCIPAL_ID_LEN);
    let accented = "\u{e9}".repeat(MAX_PRINCIPAL_ID_LEN / 2);
    for (to, by) in [
        (to_user(&id), by_person(&id)),
        (to_user(&accented), by_person(&accented)),
        (to_user(&id), by_account),
        (Principal::ServiceAccount(account), by_person(&id)),
    ] {
        let mut record = longest(to, &by);
        record.node = node.clone();
        let value = encoded(&record).unwrap();
        assert_eq!(read(&value), Some(record));
    }
    let quoted = "\"".repeat(MAX_PRINCIPAL_ID_LEN);
    assert_eq!(
        encoded(&longest(to_user(&quoted), &by_person(&quoted))),
        None
    );
}

/// The bound of a record itself is written and read, one byte more is neither.
#[test]
fn a_role_binding_record_is_read_up_to_its_bound() {
    let mut record = read(KNOWN[0].as_bytes()).unwrap();
    let short = encoded(&record).unwrap().len();
    record.created_by += &"a".repeat(1536 - short);
    let value = encoded(&record).unwrap();
    assert_eq!(value.len(), 1536);
    assert_eq!(read(&value), Some(record.clone()));
    record.created_by.push('a');
    assert_eq!(encoded(&record), None);
    let over = serde_json::to_vec(&record).unwrap();
    assert_eq!((over.len(), read(&over)), (1537, None));
}

/// An owner this version does not know is read, so that the log can tell why the grant gives
/// nothing, and never written: its word would be lost.
#[test]
fn a_role_binding_of_an_unknown_owner_is_read_and_not_written() {
    let later = KNOWN[1].replace(
        r#""role_owner":"organization""#,
        r#""role_owner":"project""#,
    );
    let record = read(later.as_bytes()).unwrap();
    assert_eq!(record.role_owner, Some(RoleOwner::Other));
    assert_eq!(encoded(&record), None);
}

/// So with a word for how the role was given: read as `Other` it would be lost, so the record is
/// neither read nor written.
#[test]
fn a_role_binding_of_an_unknown_origin_is_neither_read_nor_written() {
    let later = KNOWN[0].replace(r#""origin":"setup_code""#, r#""origin":"other""#);
    assert_ne!(later, KNOWN[0]);
    assert_eq!(read(later.as_bytes()), None);
    let mut record = read(KNOWN[0].as_bytes()).unwrap();
    record.origin = Origin::Other;
    assert_eq!(encoded(&record), None);
}

/// Two give the same when all that a request says is equal: what the server sets of them, the node
/// too, does not tell them apart; the role, its owner, the kind of whom it is for, their identifier
/// and their provider do.
#[test]
fn what_gives_the_same_is_told() {
    let known: Value = serde_json::from_str(KNOWN[1]).unwrap();
    let one = read(KNOWN[1].as_bytes()).unwrap();
    let other = uid(77).to_string();
    let web = json!({"kind": "project", "org": "acme", "project": "db"});
    for (at, value, same) in [
        ("/uid", json!(other), true),
        ("/node_uid", json!(other), true),
        ("/node", web, true),
        ("/create_time", json!("2027-01-01T00:00:00Z"), true),
        ("/created_by", json!("ada"), true),
        ("/origin", json!("recovery"), true),
        ("/role", json!("ops"), false),
        ("/role_uid", json!(other), false),
        ("/principal/kind", json!("group"), false),
        ("/principal/id", json!("Ann"), false),
        ("/principal/provider_uid", json!(other), false),
    ] {
        let mut changed = known.clone();
        *changed.pointer_mut(at).unwrap() = value;
        let changed = read(changed.to_string().as_bytes()).unwrap();
        assert_eq!(one.gives_as(&changed), same, "{at}");
        assert_eq!(changed.gives_as(&one), same, "{at}");
    }
}

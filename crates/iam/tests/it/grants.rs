//! A role binding as it is stored: its form, its bounds, and what is not read.

use serde_json::{Value, json};
use time::OffsetDateTime;
use torngat_api::iam::{
    AccountOwner, AccountRef, MAX_PRINCIPAL_ID_LEN, Node, NotApplied, Origin, Principal, RoleOwner,
};
use torngat_api::identity::Groups;
use torngat_iam::{
    Account, ActingFor, BindingRecord, Catalogue, Condition, ConditionBound, Format, Formula,
    FormulaEnv, MAX_CONDITION_LEN, MAX_FORMULA_LEN, NamedTag, NamedValue, Principal as Caller,
    Provider, StoredBinding, room_for, standing,
};
use uuid::Uuid;

use crate::world::{World, active, condition, name, org, person, principal, project, role, uid};

const ID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

/// Records as stored, version 1: of a predefined role to a group, of a custom role to a user, to a
/// service account on the platform, and with a condition. Only ever added to.
const KNOWN: [&str; 4] = [
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"folder","org":"acme","folder":"eng"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"viewer","principal":{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ops"},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop","origin":"setup_code"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"billing","role_owner":"organization","role_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop","origin":"direct"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"platform"},"role":"platform.viewer","principal":{"kind":"service_account","owner":{"kind":"platform"},"account":"app","account_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f"},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop","origin":"recovery"}"#,
    r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"editor","principal":{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ops"},"create_time":"2026-12-24T10:00:00Z","created_by":"laptop","origin":"direct","condition":{"title":"Until March, not in production","formula":{"env":"condition/1","text":"resource.tags.env != 'prod' && request.time < timestamp('2027-03-01T00:00:00Z')","tags":[{"key":"env","key_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a70","values":[{"name":"prod","uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a71"}]}]}}}"#,
];

/// Of a role to a person of another organization. Only ever added to.
const KNOWN_OUTSIDE: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"viewer","principal":{"kind":"user","organization":"partner","organization_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"create_time":"2026-12-26T10:00:00Z","created_by":"laptop","origin":"direct"}"#;

/// Of a role for a time, by the approval of a request. Only ever added to.
const KNOWN_APPROVAL: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"admin","principal":{"kind":"user","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ann"},"create_time":"2026-12-28T10:05:00Z","created_by":"bob","origin":"approval","request":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a72","condition":{"title":"","formula":{"env":"condition/1","text":"request.time < timestamp('2026-12-28T10:35:00Z')","tags":[]}}}"#;

/// Of a role for the platform's support, by the approval of its request. Only ever added to.
const KNOWN_SUPPORT: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","node":{"kind":"project","org":"acme","project":"web"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","role":"viewer","principal":{"kind":"platform_support"},"create_time":"2026-12-29T10:05:00Z","created_by":"bob","origin":"approval","request":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a72","condition":{"title":"","formula":{"env":"condition/1","text":"request.time < timestamp('2026-12-29T10:35:00Z')","tags":[]}}}"#;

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
    let [group, user, account, conditional] = KNOWN.map(|k| read(k.as_bytes()).unwrap());
    assert_eq!((group.role_owner, group.role_uid), (None, None));
    assert_eq!(group.origin, Origin::SetupCode);
    assert_eq!(user.role_owner, Some(RoleOwner::Organization));
    assert_eq!((account.node, account.node_uid), (Node::Platform {}, None));
    assert_eq!((group.condition, user.condition), (None, None));
    let condition = conditional.condition.unwrap();
    assert_eq!(condition.title, "Until March, not in production");
    assert_eq!(condition.formula.env, FormulaEnv::Condition1);
    assert_eq!(condition.formula.tags[0].values[0].name, name("prod"));
}

/// One that names another organization by halves, or its own as another, gives nothing: read as if it
/// named none, it would be for the organization's own user of that identifier.
#[test]
fn a_role_binding_names_another_organization_whole_or_gives_nothing() {
    let known = read(KNOWN_OUTSIDE.as_bytes()).unwrap();
    assert_eq!(encoded(&known).unwrap(), KNOWN_OUTSIDE.as_bytes());
    let why = |known: &BindingRecord, change: fn(&mut torngat_api::iam::Identity)| {
        let mut record = known.clone();
        let Principal::User(who) = &mut record.principal else {
            unreachable!()
        };
        change(who);
        let provider = Provider {
            uid: who.provider_uid.unwrap(),
            disabled: false,
        };
        let on = torngat_iam::NodeFacts {
            node: record.node.clone(),
            parent: None,
            state: active(record.node_uid.map_or(0, |u| u.as_u128())),
            bindings: Vec::new(),
            tags: None,
        };
        let stored = StoredBinding::decode(ID, &encoded(&record).unwrap());
        let partner = torngat_iam::Outside {
            name: name("partner"),
            uid: Uuid::parse_str("0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6f").unwrap(),
            providers: vec![provider],
            suspended: torngat_iam::Suspended::No,
        };
        // The provider is there under the same uid here too, so that only the names tell them apart.
        let catalogue = Catalogue::predefined();
        standing(&catalogue, &on, &[provider], &[partner], &stored)
    };
    assert_eq!(why(&known, |_| {}), None);
    for change in [
        (|who| who.organization = None) as fn(&mut torngat_api::iam::Identity),
        |who| who.organization_uid = None,
        |who| who.organization_uid = Some(Uuid::nil()),
        |who| who.organization = Some(name("acme")),
    ] {
        assert_eq!(why(&known, change), Some(NotApplied::Unreadable));
    }
    let another = why(&known, |who| who.organization_uid = Some(uid(7)));
    assert_eq!(another, Some(NotApplied::ExternalNotAllowed));
    let mut on_the_platform = known.clone();
    on_the_platform.node = Node::Platform {};
    on_the_platform.node_uid = None;
    on_the_platform.role = role("platform.viewer");
    assert_eq!(why(&on_the_platform, |_| {}), Some(NotApplied::Unreadable));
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
        agreed: Vec::new(),
    };
    w.grant(100, &web, "viewer", principal(10, "ann"));
    let value = encoded(&w.bindings[0]).unwrap();
    let facts = w.facts(&web);
    let why = |id: &str| {
        let stored = StoredBinding::decode(id, &value);
        assert_eq!(stored.id, id);
        let on = facts.chain.last().unwrap();
        standing(&Catalogue::predefined(), on, &facts.providers, &[], &stored)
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
        request: None,
        condition: None,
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
    let account_of = |owner, acting_for| Caller::ServiceAccount {
        account: Account {
            owner,
            owner_uid: Some(Uuid::max()),
            name: long.clone(),
            uid: Uuid::max(),
            acting_for,
        },
        key: long.clone(),
    };
    let by_account = account_of(owner, None);
    // As which a service of another organization acts.
    let by_service = account_of(
        AccountOwner::Organization { org: long.clone() },
        Some(ActingFor {
            organization: long.clone(),
            organization_uid: Uuid::max(),
            account: long.clone(),
            account_uid: Uuid::max(),
        }),
    );
    let by_person = |id: &str| person(1, id, Groups::NotStated);
    let id = "u".repeat(MAX_PRINCIPAL_ID_LEN);
    let accented = "\u{e9}".repeat(MAX_PRINCIPAL_ID_LEN / 2);
    // Of another organization.
    let mut outside = to_user(&id);
    if let Principal::User(who) = &mut outside {
        who.organization = Some(name(&"o".repeat(63)));
        who.organization_uid = Some(Uuid::max());
    }
    for (to, by) in [
        (outside.clone(), by_person(&id)),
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
    // A service's author has its longest names already.
    let record = BindingRecord {
        node,
        created_by: by_service.author(),
        ..longest(outside, &by_service)
    };
    let value = encoded(&record).unwrap();
    assert_eq!(read(&value), Some(record));
    // Of an approval, whose request is in the record too.
    let mut record = longest(to_user(&id), &by_person(&id));
    record.origin = Origin::Approval;
    record.request = Some(Uuid::max());
    record.condition = Some(Condition {
        title: "t".repeat(64),
        formula: Formula::until(record.create_time + time::Duration::DAY).unwrap(),
    });
    let value = encoded(&record).unwrap();
    assert_eq!(read(&value), Some(record));
    let quoted = "\"".repeat(MAX_PRINCIPAL_ID_LEN);
    assert_eq!(
        encoded(&longest(to_user(&quoted), &by_person(&quoted))),
        None
    );
}

/// A condition is read whole or its role binding gives nothing: never as one without it, and none of
/// what it says is left out. Its title alone decides nothing, and is blank when no request could have it.
#[test]
fn a_damaged_condition_is_never_read_as_none() {
    let known: Value = serde_json::from_str(KNOWN[3]).unwrap();
    let with = |at: &str, value: Value| {
        let mut other = known.clone();
        *other.pointer_mut(at).unwrap() = value;
        read(other.to_string().as_bytes())
    };
    let (long, nil) = ("a".repeat(1025), uid(0));
    let tag = &known["condition"]["formula"]["tags"][0];
    let value = &tag["values"][0];
    for (at, damaged) in [
        ("/condition", json!(null)),
        ("/condition", json!({})),
        ("/condition", json!("true")),
        ("/condition", json!(["", known["condition"]["formula"]])),
        ("/condition/formula", json!(null)),
        ("/condition/formula/env", json!("condition/2")),
        ("/condition/formula/env", json!({"condition/1": null})),
        ("/condition/formula/text", json!("")),
        ("/condition/formula/text", json!("true\n")),
        ("/condition/formula/text", json!("true\u{202E}")),
        ("/condition/formula/text", json!(long)),
        ("/condition/formula/tags", json!(null)),
        ("/condition/formula/tags", json!([tag, tag])),
        ("/condition/formula/tags/0/key_uid", json!(nil)),
        ("/condition/formula/tags/0/values", json!([value, value])),
        ("/condition/formula/tags/0/values/0/uid", json!(nil)),
    ] {
        assert_eq!(with(at, damaged.clone()), None, "{at}: {damaged}");
    }
    for at in [
        "",
        "/formula",
        "/formula/tags/0",
        "/formula/tags/0/values/0",
    ] {
        let mut other = known.clone();
        let within = other.pointer_mut(&format!("/condition{at}")).unwrap();
        within["negate"] = json!(true);
        assert_eq!(read(other.to_string().as_bytes()), None, "{at:?}");
    }
    let mut blank = read(KNOWN[3].as_bytes()).unwrap();
    blank.condition.as_mut().unwrap().title.clear();
    // The last is longer than a condition may be: it is not what is measured.
    for bad in ["a\nb".to_owned(), "a".repeat(65), "a".repeat(9000)] {
        assert_eq!(with("/condition/title", json!(bad)), Some(blank.clone()));
        let mut asked = blank.clone();
        asked.condition.as_mut().unwrap().title = bad;
        assert_eq!(encoded(&asked), None);
    }
}

/// A condition takes nothing of the length that the rest of the record may have, nor gives it any, and
/// has a bound of its own. The longest formula of plain text fits, one byte more does not.
#[test]
fn a_condition_has_a_bound_of_its_own() {
    let mut record = read(KNOWN[0].as_bytes()).unwrap();
    record.created_by += &"a".repeat(1536 - KNOWN[0].len());
    record.condition = Some(condition(&"a".repeat(MAX_FORMULA_LEN)));
    assert_eq!(read(&encoded(&record).unwrap()), Some(record.clone()));
    let mut long = record.clone();
    long.created_by.push('a');
    assert_eq!(encoded(&long), None);
    assert_eq!(read(&serde_json::to_vec(&long).unwrap()), None);
    record.condition = Some(condition(&"a".repeat(MAX_FORMULA_LEN + 1)));
    assert_eq!(encoded(&record), None);

    // As many values named as fit, each at its longest: then one more.
    let value = |v: u128| NamedValue {
        name: name(&format!("a{v:062}")),
        uid: uid(1000 + v),
    };
    let with = |values: u128| {
        let mut record = read(KNOWN[0].as_bytes()).unwrap();
        let mut condition = condition("true");
        condition.formula.tags = (0..values.div_ceil(16))
            .map(|k| NamedTag {
                key: name(&format!("a{k:062}")),
                key_uid: uid(1 + k),
                values: (16 * k..values.min(16 * k + 16)).map(value).collect(),
            })
            .collect();
        record.condition = Some(condition);
        record
    };
    let most = (1..).take_while(|n| encoded(&with(*n)).is_some()).last();
    let most = most.unwrap();
    assert!(most > 40, "{most}");
    let len = |n| serde_json::to_vec(&with(n)).unwrap().len() - KNOWN[0].len();
    assert!(len(most) <= MAX_CONDITION_LEN && len(most + 1) > MAX_CONDITION_LEN);
    let over = serde_json::to_vec(&with(most + 1)).unwrap();
    assert_eq!(read(&over), None);
    // To the byte.
    let mut exact = with(most);
    let text = &mut exact.condition.as_mut().unwrap().formula.text;
    text.push_str(&"a".repeat(MAX_CONDITION_LEN - len(most)));
    let value = encoded(&exact).unwrap();
    assert_eq!(value.len(), KNOWN[0].len() + 8192);
    assert_eq!(read(&value), Some(exact.clone()));
    let text = &mut exact.condition.as_mut().unwrap().formula.text;
    text.push('a');
    assert_eq!(encoded(&exact), None);
    assert_eq!(read(&serde_json::to_vec(&exact).unwrap()), None);
}

/// A formula names at most 16 tag keys, and 16 values of each: one more is neither written nor read,
/// however short.
#[test]
fn a_condition_names_a_bounded_number_of_tags() {
    let with = |keys: u128, values: u128| {
        let mut record = read(KNOWN[0].as_bytes()).unwrap();
        let mut condition = condition("true");
        let value = |v| NamedValue {
            name: name(&format!("v{v}")),
            uid: uid(100 + v),
        };
        let tag = |k| NamedTag {
            key: name(&format!("k{k}")),
            key_uid: uid(1 + k),
            values: (0..values).map(value).collect(),
        };
        condition.formula.tags = (0..keys).map(tag).collect();
        record.condition = Some(condition);
        record
    };
    for (keys, values, is_fit) in [(16, 0, true), (17, 0, false), (1, 16, true), (1, 17, false)] {
        let record = with(keys, values);
        let value = serde_json::to_vec(&record).unwrap();
        assert!(value.len() < 4096, "{}", value.len());
        assert_eq!(encoded(&record).is_some(), is_fit, "{keys} of {values}");
        let kept = is_fit.then_some(record);
        assert_eq!(read(&value), kept, "{keys} of {values}");
    }
}

/// A node has room for 32 role bindings with a condition and for 16 KiB of conditions as stored; those
/// without one take none of it.
#[test]
fn the_conditions_of_a_node_are_bounded() {
    let known = read(KNOWN[0].as_bytes()).unwrap();
    let with = |condition: Option<Condition>| StoredBinding {
        id: ID.to_owned(),
        binding: Some(BindingRecord {
            condition,
            ..known.clone()
        }),
    };
    let short = condition("true");
    let mut there = vec![with(None); 200];
    there.extend(vec![with(Some(short.clone())); 31]);
    assert_eq!(room_for(&there, &short), Ok(()));
    there.push(with(Some(short.clone())));
    assert_eq!(room_for(&there, &short), Err(ConditionBound::Count));

    // What each adds to its record.
    let len = |c: &Condition| {
        let of = |c| encoded(with(c).binding.as_ref().unwrap()).unwrap().len();
        of(Some(c.clone())) - of(None)
    };
    let sized = |n: usize| condition(&"a".repeat(n - len(&short) + "true".len()));
    let of_1k = sized(1024);
    assert_eq!(len(&of_1k), 1024);
    let mut there = vec![with(Some(of_1k.clone())); 15];
    assert_eq!(room_for(&there, &of_1k), Ok(()));
    there[0] = with(Some(sized(1025)));
    assert_eq!(room_for(&there, &of_1k), Err(ConditionBound::Bytes));
    let unfit = Err(ConditionBound::Unfit);
    assert_eq!(room_for(&[], &condition("")), unfit);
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

#[test]
fn an_approval_s_role_binding_known_answer() {
    let record = read(KNOWN_APPROVAL.as_bytes()).unwrap();
    assert_eq!(encoded(&record).unwrap(), KNOWN_APPROVAL.as_bytes());
    assert_eq!(record.origin, Origin::Approval);
    assert_eq!(
        record.request,
        Some(ID[..34].to_owned() + "72").map(|u| u.parse().unwrap())
    );
    let end = record.create_time + time::Duration::minutes(30);
    assert_eq!(record.formula(), Formula::until(end).as_ref());
    assert_eq!(record.formula().unwrap().end(), Some(end));
}

/// The end of an approval, as the server writes it, is among the formulas that the real program is run on
/// (`formulas/internal/formula/testdata`), at 2027-03-01T00:00:00Z: a nanosecond before the end it is true,
/// at the end it is not.
#[test]
fn the_end_of_an_approval_is_a_formula_that_runs() {
    const VECTORS: &str = include_str!(
        "../../../../formulas/internal/formula/testdata/conditions/vectors/approval-end-1.json"
    );
    let vectors: Vec<Value> = serde_json::from_str(VECTORS).unwrap();
    let asked_at = time::OffsetDateTime::from_unix_timestamp(1_803_859_200).unwrap();
    for (nanoseconds, runs) in [(-1, false), (0, false), (1, true), (123_456_789, true)] {
        let until = Formula::until(asked_at + time::Duration::nanoseconds(nanoseconds)).unwrap();
        let mut said = vectors.iter().filter(|v| v["formula"] == *until.text);
        assert_eq!(said.next().unwrap()["answer"], runs, "{}", until.text);
    }
}

/// One that an approval made and that does not end, that names no request, or that is for others than one
/// person of the organization, is neither read nor written; nor is one with a request that nobody's
/// approval made.
#[test]
fn an_approval_s_role_binding_always_ends() {
    let known: Value = serde_json::from_str(KNOWN_APPROVAL).unwrap();
    let refused = |other: Value| {
        assert_eq!(read(other.to_string().as_bytes()), None, "{other}");
        // A record that this program could make, but for its form.
        if let Ok(record) = serde_json::from_value::<BindingRecord>(other) {
            assert_eq!(encoded(&record), None, "{record:?}");
        }
    };
    for field in ["condition", "request"] {
        let mut other = known.clone();
        other.as_object_mut().unwrap().remove(field);
        refused(other);
    }
    let until = |text: &str| json!(format!("request.time < timestamp('{text}')"));
    let of_other = json!(uid(18));
    for (at, value) in [
        ("/origin", json!("direct")),
        ("/origin", json!("recovery")),
        ("/request", json!(uid(0))),
        ("/request", json!(null)),
        ("/principal/kind", json!("group")),
        ("/condition/formula/text", json!("true")),
        ("/condition/formula/text", until("never")),
        // As it was made, and a second more than the longest time that can be asked for.
        ("/condition/formula/text", until("2026-12-28T10:05:00Z")),
        ("/condition/formula/text", until("2026-12-29T10:05:01Z")),
        (
            "/condition/formula/text",
            until("2026-12-28T10:35:00+00:00"),
        ),
        (
            "/condition/formula/text",
            until("2026-12-28T10:35:00Z') || (true"),
        ),
        (
            "/condition/formula/text",
            json!("request.time < timestamp('2026-12-28T10:35:00Z') || true"),
        ),
        (
            "/condition/formula/tags",
            json!([{"key": "env", "key_uid": of_other, "values": []}]),
        ),
    ] {
        let mut other = known.clone();
        *other.pointer_mut(at).unwrap() = value;
        refused(other);
    }
    let mut longest = known.clone();
    longest["condition"]["formula"]["text"] = until("2026-12-29T10:05:00Z");
    assert!(read(longest.to_string().as_bytes()).is_some());
    let mut guest = known.clone();
    guest["principal"]["organization"] = json!("partner");
    guest["principal"]["organization_uid"] = of_other;
    refused(guest);
    let mut account = known;
    account["principal"] = json!({
        "kind": "service_account",
        "owner": {"kind": "organization", "org": "acme"},
        "account": "ci",
        "account_uid": uid(18),
    });
    refused(account);
}

/// #552: support has a role by an approval alone, with an end, in an organization, and never one that gives
/// roles or that the organization makes. Any other record of one is neither read nor written.
#[test]
fn a_role_binding_for_support_is_an_approval_s_and_ends() {
    let record = read(KNOWN_SUPPORT.as_bytes()).unwrap();
    assert_eq!(encoded(&record).unwrap(), KNOWN_SUPPORT.as_bytes());
    assert_eq!(record.principal, Principal::PlatformSupport {});
    let known: Value = serde_json::from_str(KNOWN_SUPPORT).unwrap();
    let with = |changes: &[(&str, Value)]| {
        let mut other = known.clone();
        for (field, value) in changes {
            other[*field] = value.clone();
        }
        other
    };
    let without = |fields: &[&str]| {
        let mut other = known.clone();
        for field in fields {
            assert!(other.as_object_mut().unwrap().remove(*field).is_some());
        }
        other
    };
    let is_read = |other: &Value| {
        let written = serde_json::from_value::<BindingRecord>(other.clone());
        let written = written.is_ok_and(|record| encoded(&record).is_some());
        let is_read = read(other.to_string().as_bytes()).is_some();
        assert_eq!(is_read, written, "{other}");
        is_read
    };
    let platform = json!({"kind": "platform"});
    let mut on_platform = with(&[("node", platform), ("role", json!("platform.viewer"))]);
    on_platform.as_object_mut().unwrap().remove("node_uid");
    let mut direct = without(&["request"]);
    direct["origin"] = json!("direct");
    let mut always = without(&["request", "condition"]);
    always["origin"] = json!("direct");
    for refused in [
        with(&[("role", json!("admin"))]),
        with(&[("role", json!("auditor"))]),
        with(&[
            ("role_owner", json!("organization")),
            ("role_uid", json!(uid(9))),
        ]),
        with(&[(
            "principal",
            json!({"kind": "platform_support", "id": "alice"}),
        )]),
        without(&["condition"]),
        without(&["request"]),
        on_platform,
        direct,
        always,
    ] {
        assert!(!is_read(&refused), "{refused}");
    }
    let acme = json!({"kind": "organization", "org": "acme"});
    let eng = json!({"kind": "folder", "org": "acme", "folder": "eng"});
    for good in [
        with(&[("role", json!("editor"))]),
        with(&[("node", acme)]),
        with(&[("node", eng)]),
    ] {
        assert!(is_read(&good), "{good}");
    }
}

/// Two give the same when all that a request says is equal: what the server sets of them, the node
/// too, does not tell them apart; the role, its owner, the kind of whom it is for, their identifier
/// and their provider do. So do the formula of a condition and the tags it names, not its title.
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

    let known = read(KNOWN[3].as_bytes()).unwrap();
    let changed = |change: fn(&mut Condition)| {
        let mut other = known.clone();
        change(other.condition.as_mut().unwrap());
        (known.gives_as(&other), other.gives_as(&known))
    };
    assert_eq!(changed(|c| c.title.clear()), (true, true));
    let differs = (false, false);
    assert_eq!(changed(|c| c.formula.text = "true".into()), differs);
    assert_eq!(changed(|c| c.formula.tags[0].key_uid = uid(77)), differs);
    let always = BindingRecord {
        condition: None,
        ..known.clone()
    };
    assert!(!known.gives_as(&always) && !always.gives_as(&known));
}

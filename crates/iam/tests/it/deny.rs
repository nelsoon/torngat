//! Deny rules, case by case: their stored form, whom each is about, and what it does to a decision.

use std::collections::BTreeMap;

use serde_json::{Value, json};
use torngat_api::deny::{
    DenyPrincipal, DenyRuleError, MAX_DENY_RULES_PER_ORGANIZATION, NewDenyRuleSpec, PermissionSet,
};
use torngat_api::iam::{
    AccountOwner, AccountRef, Identity, MAX_PRINCIPAL_ID_LEN, Node, Origin, Principal as Grantee,
};
use torngat_api::identity::Groups;
use torngat_api::tenancy::MAX_FOLDER_DEPTH;
use torngat_iam::{
    Account, By, Catalogue, ConditionBound, DenyRuleDamage, DenyRuleRecord, Format, FormulaOf,
    Give, Gives, MAX_CONDITIONS_PER_NODE, MAX_DENY_RULE_RECORD_LEN, MAX_FORMULAS_ASKED, Misread,
    Outcome, Owner, Permission, Provider, Reach, StoredDenyRule, Undecided, User, Who, decide,
    first_lacking, formulas_asked, may_give, room_for, unusable_rules,
};
use uuid::Uuid;

use crate::world::{
    World, active, condition, folder, name, org, principal, project, role, scope, uid,
};

/// A rule as stored, version 1. Only ever added to.
const KNOWN: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","name":"no-prod-deletes","node":{"kind":"project","org":"acme","project":"prod"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"principals":[{"kind":"users"},{"kind":"group","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","id":"ops"}],"except":[{"kind":"service_account","owner":{"kind":"project","org":"acme","project":"prod"},"account":"deploy","account_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e"}],"permissions":["storage.volumes.delete"],"sets":["changes"]},"create_time":"2026-12-23T10:00:00Z","created_by":"laptop"}"#;

/// The same with a condition. Only ever added to.
const KNOWN_WITH_CONDITION: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","name":"no-prod-deletes","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"principals":[{"kind":"users"}],"except":[],"permissions":[],"sets":["changes"]},"create_time":"2026-12-24T10:00:00Z","created_by":"laptop","condition":{"title":"Production","formula":{"env":"condition/1","text":"resource.tags['env'] == 'prod'","tags":[{"key":"env","key_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","values":[{"name":"prod","uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e"}]}]}}}"#;

/// One about another organization, but for a person and a group of it. Only ever added to.
const KNOWN_OUTSIDE: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","name":"no-prod-deletes","node":{"kind":"organization","org":"acme"},"node_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c","spec":{"principals":[{"kind":"outside","organization":"partner","organization_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d"}],"except":[{"kind":"user","organization":"partner","organization_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","id":"ann"},{"kind":"group","organization":"partner","organization_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d","provider":"corp","provider_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","id":"ops"}],"permissions":[],"sets":["changes"]},"create_time":"2026-12-26T10:00:00Z","created_by":"laptop"}"#;

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;
const DELETE: Permission = Permission::StorageVolumesDelete;

const CORP: u128 = 10;
const OPERATORS: u128 = 30;

fn known() -> Value {
    serde_json::from_str(KNOWN).unwrap()
}

fn read(value: &Value) -> Result<(), DenyRuleDamage> {
    let stored = StoredDenyRule::decode("no-prod-deletes", value.to_string().as_bytes());
    stored.rule.map(|_| ())
}

#[test]
fn the_deny_rule_record_known_answer() {
    let stored = StoredDenyRule::decode("no-prod-deletes", KNOWN.as_bytes());
    let rule = stored.rule.unwrap();
    assert_eq!(rule.record().encode().unwrap(), KNOWN.as_bytes());
    assert_eq!(rule.record().node, project("acme", "prod"));
    assert!(rule.denies(DELETE) && rule.denies(WRITE) && !rule.denies(READ));
}

/// Read whole or not at all: whatever else is in it than what a rule can say, and is known here,
/// damages it. So does what a request could not ask for, and what the server sets.
#[test]
fn a_deny_rule_is_read_whole_or_refused() {
    let with = |at: &str, value: Value| {
        let mut v = known();
        *v.pointer_mut(at).unwrap() = value;
        v
    };
    let and = |at: &str, field: &str| {
        let mut v = known();
        v.pointer_mut(at).unwrap()[field] = json!("x");
        v
    };
    let unreadable = DenyRuleDamage::Misread(Misread::Unreadable);
    let nil = json!(Uuid::nil());
    for (value, damage) in [
        (with("/v", json!(2)), unreadable),
        (and("", "not_after"), unreadable),
        (and("/spec", "where_tag"), unreadable),
        (and("/spec/principals/0", "id"), unreadable),
        (with("/spec/principals/0/kind", json!("robots")), unreadable),
        (with("/spec/sets/0", json!("deletes")), unreadable),
        (with("/spec/except", json!(null)), unreadable),
        (json!([1, known()["uid"]]), unreadable),
        (json!({}), unreadable),
        (with("/uid", nil.clone()), DenyRuleDamage::Uid),
        (with("/node_uid", nil.clone()), DenyRuleDamage::Uid),
        (
            with("/spec/principals/1/provider_uid", nil.clone()),
            DenyRuleDamage::Uid,
        ),
        (with("/spec/except/0/account_uid", nil), DenyRuleDamage::Uid),
        (
            with("/spec/principals/1/id", json!("")),
            DenyRuleDamage::Uid,
        ),
        (with("/name", json!("other")), DenyRuleDamage::AnotherName),
        // Of a later release, and one that is asked on the platform alone.
        (
            with("/spec/permissions/0", json!("a.b.c")),
            DenyRuleDamage::Permission,
        ),
        (
            with("/spec/permissions/0", json!("platform.nodes.get")),
            DenyRuleDamage::Permission,
        ),
        (
            with("/spec/principals", json!([])),
            DenyRuleDamage::OutOfBounds(DenyRuleError::PrincipalCount),
        ),
        (
            with("/spec/except", json!([{"kind": "all"}])),
            DenyRuleDamage::OutOfBounds(DenyRuleError::ExceptAll),
        ),
        (
            with("/node", json!({"kind": "platform"})),
            DenyRuleDamage::OutOfBounds(DenyRuleError::Node),
        ),
    ] {
        assert_eq!(read(&value), Err(damage), "{value}");
    }
    let mut unset = known();
    let principal = unset.pointer_mut("/spec/principals/1").unwrap();
    principal.as_object_mut().unwrap().remove("provider_uid");
    assert_eq!(read(&unset), Err(DenyRuleDamage::Uid));
    let long = format!("{KNOWN}{}", " ".repeat(MAX_DENY_RULE_RECORD_LEN));
    let long = StoredDenyRule::decode("no-prod-deletes", long.as_bytes());
    assert_eq!(long.rule, Err(DenyRuleDamage::Misread(Misread::TooLong)));
}

/// Another organization is named with its uid and is never the rule's own; anything else is no rule,
/// which stops the organization: it is not known whom it is about.
#[test]
fn a_rule_that_half_names_another_organization_is_not_read() {
    let stored = StoredDenyRule::decode("no-prod-deletes", KNOWN_OUTSIDE.as_bytes());
    let rule = stored.rule.unwrap();
    assert_eq!(rule.record().encode().unwrap(), KNOWN_OUTSIDE.as_bytes());

    let known: Value = serde_json::from_str(KNOWN_OUTSIDE).unwrap();
    let unreadable = DenyRuleDamage::Misread(Misread::Unreadable);
    let own = DenyRuleDamage::OutOfBounds(DenyRuleError::OwnOrganization);
    for at in ["/spec/principals/0", "/spec/except/0", "/spec/except/1"] {
        let with = |field: &str, value: Option<Value>| {
            let mut v = known.clone();
            let who = v.pointer_mut(at).unwrap().as_object_mut().unwrap();
            match value {
                Some(value) => who.insert(field.to_owned(), value),
                None => who.remove(field),
            };
            read(&v)
        };
        for (field, value, damage) in [
            ("organization", Some(json!("acme")), own),
            ("organization", Some(json!(null)), unreadable),
            ("organization_uid", None, DenyRuleDamage::Uid),
            (
                "organization_uid",
                Some(json!(Uuid::nil())),
                DenyRuleDamage::Uid,
            ),
            ("organization_uid", Some(json!(null)), unreadable),
            ("until", Some(json!("x")), unreadable),
        ] {
            assert_eq!(with(field, value), Err(damage), "{field} at {at}");
        }
        // Of a person or a group: without its name, they would be the rule's own.
        let nameless = match at {
            "/spec/principals/0" => unreadable,
            _ => DenyRuleDamage::Uid,
        };
        assert_eq!(with("organization", None), Err(nameless), "{at}");
    }
}

/// The API says `external` of another organization, and the record says `outside`, as it always did.
#[test]
fn another_organization_is_stored_in_the_record_s_own_word() {
    let stored = StoredDenyRule::decode("no-prod-deletes", KNOWN_OUTSIDE.as_bytes());
    let spec = stored.rule.unwrap().record().spec.clone();
    let api = serde_json::to_value(&spec).unwrap();
    assert_eq!(api["principals"][0]["kind"], "external");

    let mut record: DenyRuleRecord = serde_json::from_str(KNOWN_OUTSIDE).unwrap();
    record.spec = serde_json::from_value(api).unwrap();
    assert_eq!(record.encode().unwrap(), KNOWN_OUTSIDE.as_bytes());

    let new_word = KNOWN_OUTSIDE.replace(r#""kind":"outside""#, r#""kind":"external""#);
    let value: Value = serde_json::from_str(&new_word).unwrap();
    assert_eq!(
        read(&value),
        Err(DenyRuleDamage::Misread(Misread::Unreadable))
    );
}

/// A condition that is damaged is never read as none, nor passed over: the rule is not read, which
/// stops what it could be about. Its title alone, which decides nothing, stops nobody. It takes its
/// part of the bound of the record.
#[test]
fn a_rule_with_a_damaged_condition_is_not_read() {
    let known: Value = serde_json::from_str(KNOWN_WITH_CONDITION).unwrap();
    let with = |at: &str, value: Value| {
        let mut v = known.clone();
        *v.pointer_mut(at).unwrap() = value;
        v
    };
    let decode =
        |v: &Value| StoredDenyRule::decode("no-prod-deletes", v.to_string().as_bytes()).rule;
    let rule = decode(&known).unwrap();
    let stored = rule.record().encode().unwrap();
    assert_eq!(stored, KNOWN_WITH_CONDITION.as_bytes());
    assert_eq!(rule.formula().unwrap().tags[0].key, name("env"));

    let unreadable = DenyRuleDamage::Misread(Misread::Unreadable);
    let tag = &known["condition"]["formula"]["tags"][0];
    for (at, value, damage) in [
        ("/condition", json!(null), unreadable),
        ("/condition", json!({}), unreadable),
        ("/condition/formula/env", json!("condition/2"), unreadable),
        (
            "/condition/formula/text",
            json!(""),
            DenyRuleDamage::Condition,
        ),
        (
            "/condition/formula/text",
            json!("a".repeat(1025)),
            DenyRuleDamage::Condition,
        ),
        (
            "/condition/formula/tags",
            json!([tag, tag]),
            DenyRuleDamage::Condition,
        ),
        (
            "/condition/title",
            json!("a".repeat(8192)),
            DenyRuleDamage::Misread(Misread::TooLong),
        ),
    ] {
        assert_eq!(decode(&with(at, value)), Err(damage), "{at}");
    }
    // Where a request has it, it says no tag's uid: that is no record's.
    let mut asked = known.clone();
    asked["spec"]["condition"] = json!({"title": "", "formula": "true"});
    assert_eq!(decode(&asked), Err(DenyRuleDamage::Condition));
    asked.as_object_mut().unwrap().remove("condition");
    assert_eq!(decode(&asked), Err(DenyRuleDamage::Condition));

    let mut blank = rule.record().clone();
    blank.condition.as_mut().unwrap().title.clear();
    let read = decode(&with("/condition/title", json!("a\nb"))).unwrap();
    assert_eq!(read.record(), &blank);
    blank.condition.as_mut().unwrap().title = "a\nb".to_owned();
    assert_eq!(blank.encode(), Err(DenyRuleDamage::Condition));
}

/// A condition that names so many tag values that it, or the rule with it, is over the bound is said to
/// be what is too long.
#[test]
fn too_many_tag_values_are_said_to_be_the_condition_s() {
    let decoded = StoredDenyRule::decode("no-prod-deletes", KNOWN_WITH_CONDITION.as_bytes());
    let mut record = decoded.rule.unwrap().record().clone();
    let known = record.condition.clone().unwrap();
    let with_values = |n: usize| {
        let mut condition = known.clone();
        let tag = condition.formula.tags[0].clone();
        let value = |i: usize| {
            let mut value = tag.values[0].clone();
            value.name = name(&format!("v{i}"));
            value.uid = Uuid::from_u128(1000 + i as u128);
            value
        };
        let ns: Vec<_> = (0..n).collect();
        let tags = ns.chunks(16).enumerate().map(|(k, of_key)| {
            let mut tag = tag.clone();
            tag.key = name(&format!("k{k}"));
            tag.key_uid = Uuid::from_u128(1 + k as u128);
            tag.values = of_key.iter().map(|i| value(*i)).collect();
            tag
        });
        condition.formula.tags = tags.collect();
        condition
    };
    record.condition = Some(with_values(100));
    assert!(record.encode().is_ok());
    let first = (100..256).find(|n| {
        record.condition = Some(with_values(*n));
        record.encode().is_err()
    });
    let first = first.unwrap();
    // The rule is over the bound before its condition alone is.
    assert_eq!(room_for(&[], &with_values(first)), Ok(()));
    assert_eq!(room_for(&[], &with_values(255)), Err(ConditionBound::Unfit));
    for n in [first, 255] {
        record.condition = Some(with_values(n));
        assert_eq!(record.encode(), Err(DenyRuleDamage::Condition), "{n}");
    }
    let said = [
        DenyRuleDamage::Condition.to_string(),
        ConditionBound::Unfit.to_string(),
    ];
    for said in said {
        assert!(said.contains("names too many tag values"), "{said}");
        assert!(said.contains("more than 8192 bytes"), "{said}");
    }
}

/// The longest rule that can be asked for is stored, whoever makes it, and read again.
#[test]
fn the_longest_deny_rule_fits_its_record() {
    let longest = "n".repeat(63);
    let node = project(&longest, &longest);
    // Every character is two in JSON.
    let id = "\"".repeat(MAX_PRINCIPAL_ID_LEN);
    // Of another organization, which is said beside the rest.
    let who = |n| {
        DenyPrincipal::User(Identity {
            organization: Some(name(&"o".repeat(63))),
            organization_uid: Some(uid(9)),
            provider: name(&longest),
            provider_uid: Some(uid(n)),
            id: id.clone(),
        })
    };
    let mut names: Vec<_> = Permission::ALL.iter().filter(|p| p.deniable()).collect();
    names.sort_by_key(|p| std::cmp::Reverse(p.name().len()));
    let record = DenyRuleRecord {
        v: Format,
        uid: uid(1),
        name: name(&longest),
        node,
        node_uid: uid(2),
        spec: NewDenyRuleSpec {
            principals: (1..=4).map(who).collect(),
            except: (5..=8).map(who).collect(),
            permissions: names[..16].iter().map(|p| p.name().to_owned()).collect(),
            sets: vec![PermissionSet::Changes],
            condition: None,
        },
        create_time: time::OffsetDateTime::UNIX_EPOCH,
        created_by: format!("user:orgs/{longest}/{longest}/{id} ({})", uid(1)),
        condition: None,
    };
    let stored = record.encode().unwrap();
    assert!(stored.len() < MAX_DENY_RULE_RECORD_LEN, "{}", stored.len());
    assert!(StoredDenyRule::decode(&longest, &stored).rule.is_ok());
}

/// `acme` with the project `prod` in the folder `eng`, and `dev`; Ann administers it, and so do its
/// account `robot` and the group `ops`.
fn world() -> World {
    let mut w = World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (folder("acme", "eng"), None, active(2)),
            (project("acme", "prod"), Some(name("eng")), active(3)),
            (project("acme", "dev"), None, active(4)),
            (org("umbrella"), None, active(5)),
        ],
        ..World::default()
    };
    for (of, id) in [(org("acme"), CORP), (Node::Platform {}, OPERATORS)] {
        let provider = Provider {
            uid: uid(id),
            disabled: false,
        };
        w.providers.push((of, provider));
    }
    w.grant(100, &org("acme"), "admin", principal(CORP, "ann"));
    w.grant(101, &org("acme"), "admin", principal(CORP, "group:ops"));
    let Who::Account(robot) = robot() else {
        unreachable!()
    };
    let to = Grantee::ServiceAccount(AccountRef {
        owner: robot.owner,
        account: robot.name,
        account_uid: Some(robot.uid),
    });
    w.grant(102, &org("acme"), "admin", to);
    w
}

fn user(id: &str, groups: Groups) -> Who {
    Who::User(User {
        owner: Owner::Organization(uid(1)),
        provider_uid: uid(CORP),
        id: id.to_owned(),
        groups,
        super_admin: false,
    })
}

fn ann() -> Who {
    user("ann", Groups::Stated(Vec::new()))
}

fn robot() -> Who {
    Who::Account(Account {
        owner: AccountOwner::Organization { org: name("acme") },
        owner_uid: Some(uid(1)),
        name: name("robot"),
        uid: uid(50),
        acting_for: None,
    })
}

fn users() -> DenyPrincipal {
    DenyPrincipal::Users {}
}

fn ann_only() -> DenyPrincipal {
    DenyPrincipal::User(Identity {
        organization: None,
        organization_uid: None,
        provider: name("corp"),
        provider_uid: Some(uid(CORP)),
        id: "ann".to_owned(),
    })
}

fn group(id: &str) -> DenyPrincipal {
    DenyPrincipal::Group(Identity {
        organization: None,
        organization_uid: None,
        provider: name("corp"),
        provider_uid: Some(uid(CORP)),
        id: id.to_owned(),
    })
}

/// The rule `named`, on `on` whose uid is `node_uid`, about `principals` but `except`, on what
/// changes something.
fn rule(
    named: &str,
    (on, node_uid): (Node, u128),
    principals: &[DenyPrincipal],
    except: &[DenyPrincipal],
) -> StoredDenyRule {
    let record = DenyRuleRecord {
        v: Format,
        uid: uid(900),
        name: name(named),
        node: on,
        node_uid: uid(node_uid),
        spec: NewDenyRuleSpec {
            principals: principals.to_vec(),
            except: except.to_vec(),
            permissions: Vec::new(),
            sets: vec![PermissionSet::Changes],
            condition: None,
        },
        create_time: time::OffsetDateTime::UNIX_EPOCH,
        created_by: "laptop".to_owned(),
        condition: None,
    };
    StoredDenyRule::decode(named, &record.encode().unwrap())
}

fn on_acme() -> (Node, u128) {
    (org("acme"), 1)
}

fn with(rules: Vec<StoredDenyRule>) -> World {
    World { rules, ..world() }
}

fn refused_by(rules: &[&str]) -> Result<Outcome, Undecided> {
    Ok(Outcome::Deny {
        held_by: Vec::new(),
        rules: rules.iter().map(|r| name(r)).collect(),
        missing_tags: Default::default(),
    })
}

/// I15: a rule refuses what a grant gives, the organization's administrator too, on its node and all
/// that is below it, and nothing else. A role given further down does not lift it.
#[test]
fn a_rule_reaches_what_is_below_it_and_nothing_else() {
    let (acme, eng) = (org("acme"), folder("acme", "eng"));
    let (prod, dev) = (project("acme", "prod"), project("acme", "dev"));
    let mut w = with(vec![rule("suspension", on_acme(), &[users()], &[])]);
    w.grant(110, &prod, "admin", principal(CORP, "ann"));
    for on in [&acme, &eng, &prod, &dev] {
        assert_eq!(
            w.ask(&ann(), WRITE, on),
            refused_by(&["suspension"]),
            "{on}"
        );
        assert!(w.allows(&ann(), READ, on), "{on}");
    }
    let w = with(vec![rule("prod-only", (prod.clone(), 3), &[users()], &[])]);
    assert_eq!(w.ask(&ann(), WRITE, &prod), refused_by(&["prod-only"]));
    for on in [&acme, &eng, &dev] {
        assert!(w.allows(&ann(), WRITE, on), "{on}");
    }
}

/// A project deleted and made again under its name is another one, which no rule was made on.
#[test]
fn a_rule_of_an_earlier_node_holds_nothing() {
    let prod = project("acme", "prod");
    let w = with(vec![rule("old", (prod.clone(), 33), &[users()], &[])]);
    assert!(w.allows(&ann(), WRITE, &prod));
}

#[test]
fn a_rule_names_a_kind_of_caller() {
    let mut elsewhere = ann_only();
    if let DenyPrincipal::User(who) = &mut elsewhere {
        who.provider_uid = Some(uid(11));
    }
    let account = |id| {
        DenyPrincipal::ServiceAccount(AccountRef {
            owner: AccountOwner::Organization { org: name("acme") },
            account: name("robot"),
            account_uid: Some(uid(id)),
        })
    };
    for (named, of_ann, of_robot) in [
        (DenyPrincipal::All {}, true, true),
        (users(), true, false),
        (DenyPrincipal::ServiceAccounts {}, false, true),
        (ann_only(), true, false),
        (elsewhere, false, false),
        (account(50), false, true),
        // Made again under the name.
        (account(51), false, false),
        // An account is in no group.
        (group("ops"), false, false),
    ] {
        let w = with(vec![rule(
            "r",
            on_acme(),
            std::slice::from_ref(&named),
            &[],
        )]);
        let dev = project("acme", "dev");
        assert_eq!(!w.allows(&ann(), WRITE, &dev), of_ann, "{named:?}");
        assert_eq!(!w.allows(&robot(), WRITE, &dev), of_robot, "{named:?}");
    }
}

/// Who is let through is not refused by that rule, and is by another.
#[test]
fn an_exception_lets_its_principal_through() {
    let acme = org("acme");
    let of_ops = user("bob", Groups::Stated(vec!["ops".to_owned()]));
    let but_ops = rule(
        "but-ops",
        on_acme(),
        &[DenyPrincipal::All {}],
        &[group("ops")],
    );
    let w = with(vec![but_ops.clone()]);
    assert!(w.allows(&of_ops, WRITE, &acme));
    assert_eq!(w.ask(&ann(), WRITE, &acme), refused_by(&["but-ops"]));
    let w = with(vec![but_ops, rule("all", on_acme(), &[users()], &[])]);
    assert_eq!(w.ask(&of_ops, WRITE, &acme), refused_by(&["all"]));
    assert_eq!(w.ask(&ann(), WRITE, &acme), refused_by(&["all", "but-ops"]));
}

/// An account is let through by its owner and its uid together. A rule about it needs the uid alone:
/// in doubt it applies.
#[test]
fn an_exception_for_an_account_needs_its_owner_too() {
    let of = |owner| {
        DenyPrincipal::ServiceAccount(AccountRef {
            owner,
            account: name("robot"),
            account_uid: Some(uid(50)),
        })
    };
    let own = of(AccountOwner::Organization { org: name("acme") });
    let of_dev = of(AccountOwner::Project {
        org: name("acme"),
        project: name("dev"),
    });
    for (about, but, refused) in [
        (DenyPrincipal::All {}, Some(own.clone()), false),
        (DenyPrincipal::All {}, Some(of_dev.clone()), true),
        (own, None, true),
        (of_dev, None, true),
    ] {
        let but: Vec<_> = but.into_iter().collect();
        let w = with(vec![rule("r", on_acme(), &[about], &but)]);
        assert_eq!(!w.allows(&robot(), WRITE, &org("acme")), refused, "{but:?}");
    }
}

/// Whoever does not state their groups is in every group that a rule is about, and in none that it
/// lets through. A rule on a group of another provider is not about them.
#[test]
fn a_token_that_states_no_groups_does_not_escape_a_group_rule() {
    let acme = org("acme");
    let unstated = user("ann", Groups::NotStated);
    let mut elsewhere = group("ops");
    if let DenyPrincipal::Group(who) = &mut elsewhere {
        who.provider_uid = Some(uid(11));
    }
    for (principals, except, refused) in [
        (group("ops"), None, true),
        (users(), Some(group("ops")), true),
        (elsewhere, None, false),
    ] {
        let except: Vec<_> = except.into_iter().collect();
        let w = with(vec![rule(
            "r",
            on_acme(),
            std::slice::from_ref(&principals),
            &except,
        )]);
        assert_eq!(
            !w.allows(&unstated, WRITE, &acme),
            refused,
            "{principals:?}"
        );
    }
    // Stated and in none: the rule is about others.
    let w = with(vec![rule("r", on_acme(), &[group("ops")], &[])]);
    assert!(w.allows(&ann(), WRITE, &acme));
}

/// What can be wrong with the rules of an organization, and what a decision says of it.
fn damaged() -> Vec<(Option<Vec<StoredDenyRule>>, Undecided)> {
    let sound = |n: usize| rule(&format!("r{n}"), on_acme(), &[group("nobody")], &[]);
    let mut unknown = known();
    unknown["spec"]["permissions"] = json!(["a.b.c"]);
    let read = |v: &Value| StoredDenyRule::decode("no-prod-deletes", v.to_string().as_bytes());
    let foreign = rule("theirs", (org("umbrella"), 5), &[group("nobody")], &[]);
    // The name of an organization is never used again, so no rule was made on another one.
    let another = rule("another", (org("acme"), 99), &[group("nobody")], &[]);
    let one_of = |r| Some(vec![sound(0), r, sound(1)]);
    vec![
        (None, Undecided::DenyRulesNotRead),
        (
            Some((0..33).map(sound).collect()),
            Undecided::TooManyDenyRules,
        ),
        (one_of(read(&json!({}))), Undecided::UnreadableDenyRule),
        (one_of(read(&unknown)), Undecided::UnreadableDenyRule),
        (one_of(foreign), Undecided::UnreadableDenyRule),
        (one_of(another), Undecided::UnreadableDenyRule),
    ]
}

/// A rule stored with an earlier name of a permission on an organization's identity providers
/// (`iam.providers.*`) is one that cannot be read: it is not passed over, so what it kept from people
/// is not let through. What such a rule does is in the test below.
#[test]
fn a_rule_with_an_earlier_name_of_the_providers_is_not_passed_over() {
    for verb in ["list", "create", "get", "update", "delete"] {
        let mut named = known();
        named["spec"]["permissions"] = json!([format!("iam.providers.{verb}")]);
        assert_eq!(read(&named), Err(DenyRuleDamage::Permission), "{verb}");
        named["spec"]["permissions"] = json!([format!("iam.identityProviders.{verb}")]);
        assert_eq!(read(&named), Ok(()), "{verb}");
    }
}

/// I12: a rule that cannot be read, that names a permission not known here, or one too many, stops
/// everyone of the organization, whomever and whatever it is about. The administrator's key still
/// decides, so that the rule can be deleted. Whoever does not belong there is refused as ever, and a
/// full set of 32 holds nobody up.
#[test]
fn rules_that_cannot_be_read_stop_the_organization_and_not_the_key() {
    let catalogue = Catalogue::predefined();
    let mut w = world();
    w.grant(
        120,
        &Node::Platform {},
        "platform.admin",
        principal(OPERATORS, "ann"),
    );
    let operator = Who::User(User {
        owner: Owner::Platform,
        provider_uid: uid(OPERATORS),
        id: "ann".to_owned(),
        groups: Groups::NotStated,
        super_admin: false,
    });
    let nodes = [org("acme"), folder("acme", "eng"), project("acme", "prod")];
    for (rules, why) in damaged() {
        for on in &nodes {
            let mut facts = w.facts(on);
            let before = decide(&catalogue, &facts, &operator, WRITE, scope(on));
            facts.rules.clone_from(&rules);
            // The log names the one at fault, and none when there are too many or none was read.
            let at_fault = unusable_rules(&facts);
            assert_eq!(
                at_fault.len(),
                usize::from(why == Undecided::UnreadableDenyRule)
            );
            assert!(
                !at_fault.iter().any(|r| ["r0", "r1"].contains(r)),
                "{at_fault:?}"
            );
            let ask = |who: &Who, p| decide(&catalogue, &facts, who, p, scope(on));
            let nobody = user("nobody", Groups::Stated(Vec::new()));
            for who in [ann(), robot(), nobody] {
                for p in [READ, WRITE] {
                    assert_eq!(ask(&who, p), Err(why.clone()), "{who:?}: {p} on {on}");
                }
                let gives = may_give(&catalogue, &facts, &who, &role("viewer"), scope(on));
                assert_eq!(gives, Err(why.clone()));
            }
            let by_key = Ok(Outcome::Allow { by: By::AdminKey });
            assert_eq!(ask(&Who::Key, WRITE), by_key);
            assert!(matches!(before, Ok(Outcome::Deny { .. })));
            assert_eq!(ask(&operator, WRITE), before);
        }
        // None of it is asked for on the platform.
        let on = Node::Platform {};
        let mut facts = w.facts(&on);
        facts.rules = rules;
        let asked = decide(
            &catalogue,
            &facts,
            &operator,
            Permission::PlatformNodesGet,
            scope(&on),
        );
        assert!(matches!(asked, Ok(Outcome::Allow { .. })), "{asked:?}");
    }
    let full = |n: usize| rule(&format!("r{n}"), on_acme(), &[group("nobody")], &[]);
    let w = with((0..32).map(full).collect());
    assert!(w.allows(&ann(), WRITE, &org("acme")));
}

/// An organization repairs its rules itself, whatever is stored of them: its administrator lists, reads
/// and deletes them where one denies everything there is to deny, and where they cannot be read. That
/// takes the role as ever, and makes no new rule.
#[test]
fn an_organization_s_administrator_can_always_repair_its_rules() {
    let repairs = [
        Permission::IamDenyRulesList,
        Permission::IamDenyRulesGet,
        Permission::IamDenyRulesDelete,
    ];
    let make = Permission::IamDenyRulesCreate;
    let (catalogue, acme) = (Catalogue::predefined(), org("acme"));
    let everyone = rule("all", on_acme(), &[DenyPrincipal::All {}], &[]);
    let refused = refused_by(&["all"]);
    let mut stored: Vec<_> = damaged().into_iter().map(|(r, e)| (r, Err(e))).collect();
    stored.push((Some(vec![everyone]), refused));
    for (rules, told) in stored {
        let mut facts = world().facts(&acme);
        facts.rules = rules;
        let ask = |who: &Who, p| decide(&catalogue, &facts, who, p, scope(&acme));
        for p in repairs {
            assert!(matches!(ask(&ann(), p), Ok(Outcome::Allow { .. })), "{p}");
            let nobody = user("nobody", Groups::NotStated);
            assert!(matches!(ask(&nobody, p), Ok(Outcome::Deny { .. })), "{p}");
        }
        assert_eq!(ask(&ann(), make), told);
    }
    // None can be named in a rule.
    for p in repairs {
        let mut named = known();
        named["spec"]["permissions"] = json!([p.name()]);
        assert_eq!(read(&named), Err(DenyRuleDamage::Permission), "{p}");
    }
}

/// Of a rule and a suspension that both refuse, the rule is told, as only someone whom the suspension alone
/// refuses is told of it. A suspension lets nobody past a rule, and adds nothing to a refusal.
#[test]
fn a_rule_is_told_before_a_suspension() {
    let (catalogue, acme) = (Catalogue::predefined(), org("acme"));
    let all = rule("all", on_acme(), &[DenyPrincipal::All {}], &[]);
    let refused = refused_by(&["all"]);
    for (rules, told) in [(vec![all], refused), (Vec::new(), Ok(Outcome::Suspended))] {
        let mut facts = with(rules).facts(&acme);
        facts.suspended = torngat_iam::Suspended::Whole;
        assert_eq!(
            decide(&catalogue, &facts, &ann(), WRITE, scope(&acme)),
            told
        );
    }
}

/// A condition is asked before a suspension too: without an answer that could make the difference, of a
/// rule's or of a role binding's, nothing is decided, and it is not told as a refusal by the suspension.
/// Whom the condition refuses is not told of the suspension.
#[test]
fn a_condition_is_asked_before_a_suspension() {
    let (catalogue, acme) = (Catalogue::predefined(), org("acme"));
    let mut under_one = rule("cond", on_acme(), &[users()], &[])
        .rule
        .unwrap()
        .record()
        .clone();
    under_one.condition = Some(condition("rule"));
    let ruled = with(vec![StoredDenyRule::decode(
        "cond",
        &under_one.encode().unwrap(),
    )]);
    let mut given = with(Vec::new());
    given.bindings.clear();
    given.grant(130, &acme, "admin", principal(CORP, "ann"));
    given.bindings[0].condition = Some(condition("grant"));
    let ask = |w: &World, text: &str, answer: Option<bool>, p| {
        let mut facts = w.facts(&acme);
        facts.suspended = torngat_iam::Suspended::Whole;
        let formula = condition(text).formula;
        facts.answers.extend(answer.map(|a| (formula, a.into())));
        decide(&catalogue, &facts, &ann(), p, scope(&acme))
    };
    let (none, suspended) = (Err(Undecided::NoAnswer), Ok(Outcome::Suspended));
    assert_eq!(ask(&ruled, "rule", None, WRITE), none);
    let refused = refused_by(&["cond"]);
    assert_eq!(ask(&ruled, "rule", Some(true), WRITE), refused);
    assert_eq!(ask(&ruled, "rule", Some(false), WRITE), suspended);
    assert_eq!(ask(&given, "grant", None, WRITE), none);
    assert_eq!(ask(&given, "grant", Some(true), WRITE), suspended);
    let without = ask(&given, "grant", Some(false), WRITE);
    assert!(matches!(without, Ok(Outcome::Deny { .. })), "{without:?}");
    // What a suspension leaves goes on.
    let read = ask(&given, "grant", Some(true), READ);
    assert!(matches!(read, Ok(Outcome::Allow { .. })), "{read:?}");
}

/// A rule of a customer is not about the administrator's key, whoever it names.
#[test]
fn a_customer_s_rule_does_not_name_the_key() {
    let everyone = [
        DenyPrincipal::All {},
        users(),
        DenyPrincipal::ServiceAccounts {},
        group("ops"),
    ];
    let w = with(vec![rule("all", on_acme(), &everyone, &[])]);
    for on in [org("acme"), project("acme", "prod"), Node::Platform {}] {
        for p in Permission::ALL {
            assert_eq!(
                w.ask(&Who::Key, *p, &on),
                Ok(Outcome::Allow { by: By::AdminKey })
            );
        }
    }
}

/// Whoever is refused without the rule gets the same refusal with it: they are not told that there
/// is one. So does whoever asks about the platform.
#[test]
fn a_rule_is_named_only_to_who_a_grant_would_allow() {
    let everyone = vec![rule("all", on_acme(), &[DenyPrincipal::All {}], &[])];
    let (without, w) = (world(), with(everyone));
    let mut stranger = ann();
    if let Who::User(user) = &mut stranger {
        user.owner = Owner::Organization(uid(5));
    }
    let nobody = user("nobody", Groups::Stated(Vec::new()));
    for on in [org("acme"), project("acme", "prod")] {
        for who in [&stranger, &nobody] {
            let told = w.ask(who, WRITE, &on);
            assert!(matches!(&told, Ok(Outcome::Deny { rules, .. }) if rules.is_empty()));
            assert_eq!(told, without.ask(who, WRITE, &on), "{who:?} on {on}");
        }
        assert_eq!(w.ask(&ann(), WRITE, &on), refused_by(&["all"]));
    }
    let asked = w.ask(&ann(), WRITE, &Node::Platform {});
    assert!(matches!(asked, Ok(Outcome::Deny { rules, .. }) if rules.is_empty()));
}

/// A rule with a condition refuses what it denies unless the condition is false: with no answer
/// nothing is decided, for the administrator neither, and no one gives it to others. Whoever is
/// refused without the rule is told nothing of it. What lists, reads and deletes the rules needs no
/// answer, so that a rule can always be taken away.
#[test]
fn a_rule_whose_condition_has_no_answer_is_not_passed_over() {
    let (catalogue, acme) = (Catalogue::predefined(), org("acme"));
    let formula = condition("true").formula;
    let mut record = rule("cond", on_acme(), &[users()], &[])
        .rule
        .unwrap()
        .record()
        .clone();
    record.condition = Some(condition("true"));
    let cond = StoredDenyRule::decode("cond", &record.encode().unwrap());
    let always = rule("always", on_acme(), &[users()], &[]);
    let nobody = user("nobody", Groups::Stated(Vec::new()));
    let ask = |rules: &[&StoredDenyRule], answer: Option<bool>, who: &Who, p| {
        let mut facts = with(rules.iter().map(|r| (*r).clone()).collect()).facts(&acme);
        let answer = answer.map(|a| (formula.clone(), a.into()));
        facts.answers.extend(answer);
        let asked = formulas_asked(&catalogue, &facts, who, p, None, scope(&acme));
        let gives = first_lacking(&catalogue, &facts, who, &[p].into(), scope(&acme));
        let got = decide(&catalogue, &facts, who, p, scope(&acme));
        (got, asked.unwrap().len(), gives)
    };
    let lacks = Ok(Some(WRITE));
    let (got, asked, gives) = ask(&[&cond], Some(true), &ann(), WRITE);
    assert_eq!(
        (got, asked, gives),
        (refused_by(&["cond"]), 1, lacks.clone())
    );
    let (got, asked, gives) = ask(&[&cond], Some(false), &ann(), WRITE);
    assert!(matches!(got, Ok(Outcome::Allow { .. })));
    assert_eq!((asked, gives), (1, Ok(None)));
    let none = Err(Undecided::NoAnswer);
    let got = ask(&[&cond], None, &ann(), WRITE);
    assert_eq!(got, (none, 1, Err(Undecided::NoAnswer)));

    // One without a condition is enough.
    for answer in [None, Some(false), Some(true)] {
        let got = ask(&[&cond, &always], answer, &ann(), WRITE);
        assert_eq!(got, (refused_by(&["always"]), 0, lacks.clone()));
    }
    for p in [
        READ,
        Permission::IamDenyRulesList,
        Permission::IamDenyRulesDelete,
    ] {
        let (got, asked, _) = ask(&[&cond], None, &ann(), p);
        assert!(matches!(got, Ok(Outcome::Allow { .. })), "{p}");
        assert_eq!(asked, 0, "{p}");
    }
    let (got, asked, _) = ask(&[&cond], None, &nobody, WRITE);
    assert_eq!((got, asked), (ask(&[], None, &nobody, WRITE).0, 0));
    let (got, asked, _) = ask(&[&cond], None, &Who::Key, WRITE);
    assert_eq!((got, asked), (Ok(Outcome::Allow { by: By::AdminKey }), 0));
}

/// What someone lacks in any case is told, also when a rule without an answer comes before it: they
/// would be told to try again for nothing.
#[test]
fn a_certain_lack_is_told_before_a_missing_answer() {
    let (catalogue, acme) = (Catalogue::predefined(), org("acme"));
    let mut record = rule("cond", on_acme(), &[users()], &[])
        .rule
        .unwrap()
        .record()
        .clone();
    record.condition = Some(condition("true"));
    let mut w = with(vec![StoredDenyRule::decode(
        "cond",
        &record.encode().unwrap(),
    )]);
    w.grant(130, &acme, "editor", principal(CORP, "bob"));
    let bob = user("bob", Groups::Stated(Vec::new()));
    let facts = w.facts(&acme);
    let lacks = |p: &[Permission]| {
        first_lacking(
            &catalogue,
            &facts,
            &bob,
            &p.iter().copied().collect(),
            scope(&acme),
        )
    };
    // The order in which they are asked.
    let never = Permission::IamRoleBindingsCreate;
    assert!(WRITE < never);
    assert_eq!(lacks(&[WRITE, never]), Ok(Some(never)));
    assert_eq!(lacks(&[READ, WRITE]), Err(Undecided::NoAnswer));
    let give = may_give(&catalogue, &facts, &bob, &role("admin"), scope(&acme));
    assert!(
        matches!(give, Ok(Give::NotHeld(Some(p))) if p != WRITE),
        "{give:?}"
    );
}

/// A formula is asked where it is first stored, the organization before its rules and those before the
/// project: what whoever administers a project writes there never moves one of the organization's
/// behind theirs. For who gives a role, the rules on whatever it has are asked too, and not the
/// others; a role that is not found has nothing.
#[test]
fn each_formula_is_asked_of_where_it_is_first_stored() {
    let (catalogue, acme, prod) = (
        Catalogue::predefined(),
        org("acme"),
        project("acme", "prod"),
    );
    let with_condition = |named: &str, text: &str, denied: Permission| {
        let rule = rule(named, (prod.clone(), 3), &[users()], &[])
            .rule
            .unwrap();
        let mut record = rule.record().clone();
        record.condition = Some(condition(text));
        record.spec.sets.clear();
        record.spec.permissions = vec![denied.name().to_owned()];
        StoredDenyRule::decode(named, &record.encode().unwrap())
    };
    let give = Permission::IamRoleBindingsCreate;
    let mut w = with(vec![
        with_condition("a", "all three", give),
        with_condition("b", "rule and project", give),
        with_condition("c", "rule on another", WRITE),
    ]);
    for (id, on, text) in [
        (130, &prod, "all three"),
        (131, &prod, "rule and project"),
        (132, &prod, "project"),
        (133, &acme, "all three"),
        (134, &acme, "organization"),
    ] {
        w.grant(id, on, "admin", principal(CORP, "bob"));
        w.bindings.last_mut().unwrap().condition = Some(condition(text));
    }
    let bob = user("bob", Groups::Stated(Vec::new()));
    let facts = w.facts(&prod);
    let asked = |gives: Option<&Gives>| {
        let asked = formulas_asked(&catalogue, &facts, &bob, give, gives, scope(&prod));
        let asked = asked.unwrap().into_iter();
        asked.map(|(f, of)| (f.text.clone(), of)).collect()
    };
    let always = [
        ("all three".to_owned(), FormulaOf::Root),
        ("organization".to_owned(), FormulaOf::Root),
        ("project".to_owned(), FormulaOf::Below),
        ("rule and project".to_owned(), FormulaOf::Rules),
    ];
    let mut with_c = BTreeMap::from(always.clone());
    with_c.insert("rule on another".to_owned(), FormulaOf::Rules);
    let always = BTreeMap::from(always);
    let of = |r: &str| Gives::Role(role(r), None, Reach::Others);
    for (gives, want) in [
        (None, &always),
        (Some(of("viewer")), &always),
        (Some(of("no-such-role")), &always),
        (Some(of("editor")), &with_c),
        (
            Some(Gives::Permissions([READ].into(), Reach::Others)),
            &always,
        ),
        (
            Some(Gives::Permissions([READ, WRITE].into(), Reach::Others)),
            &with_c,
        ),
    ] {
        let got: BTreeMap<_, _> = asked(gives.as_ref());
        assert_eq!(&got, want, "{gives:?}");
    }
}

/// Who gives a role is asked for the ends of the approvals that gave it to them too. With all of those that a
/// project in four folders can have above it, and every deny rule under a condition, that is no more than one
/// decision asks: each formula once, those of a folder at its level.
#[test]
fn who_gives_by_approvals_on_every_folder_asks_no_more_than_the_bound() {
    let (acme, web) = (org("acme"), project("acme", "web"));
    let folders: Vec<_> = (1..=MAX_FOLDER_DEPTH).map(|n| format!("f{n}")).collect();
    let mut w = with(Vec::new());
    w.nodes = vec![(acme.clone(), None, active(1))];
    let mut above = None;
    for (n, of) in (20..).zip(&folders) {
        w.nodes.push((folder("acme", of), above, active(n)));
        above = Some(name(of));
    }
    w.nodes.push((web.clone(), above, active(30)));
    let mut chain = vec![(FormulaOf::Root, acme)];
    let levels = (1..).zip(&folders);
    chain.extend(levels.map(|(n, of)| (FormulaOf::Folder(n), folder("acme", of))));
    chain.push((FormulaOf::Below, web.clone()));
    let mut want = BTreeMap::new();
    let mut next = |of| {
        let text = format!("{} == 0", want.len());
        want.insert(text.clone(), of);
        condition(&text)
    };
    for (of, on) in &chain {
        for n in 0..MAX_CONDITIONS_PER_NODE {
            let id = 1000 + n as u128;
            // An `editor` gives no role, so its end is asked only for what is given.
            let gave = if n % 2 == 0 { "admin" } else { "editor" };
            w.grant(id, on, gave, principal(CORP, "bob"));
            let binding = w.bindings.last_mut().unwrap();
            binding.origin = Origin::Approval;
            binding.condition = Some(next(*of));
        }
    }
    for n in 0..MAX_DENY_RULES_PER_ORGANIZATION {
        let named = format!("r{n}");
        let made = rule(&named, (web.clone(), 30), &[users()], &[]);
        let mut record = made.rule.unwrap().record().clone();
        record.condition = Some(next(FormulaOf::Rules));
        let stored = StoredDenyRule::decode(&named, &record.encode().unwrap());
        w.rules.push(stored);
    }
    let bob = user("bob", Groups::Stated(Vec::new()));
    let gives = Gives::Role(role("admin"), None, Reach::Others);
    let give = Permission::IamRoleBindingsCreate;
    let facts = w.facts(&web);
    let catalogue = Catalogue::predefined();
    let asked = formulas_asked(&catalogue, &facts, &bob, give, Some(&gives), scope(&web));
    let asked = asked.unwrap().into_iter();
    let asked: BTreeMap<_, _> = asked.map(|(f, of)| (f.text.clone(), of)).collect();
    assert_eq!(asked.len(), MAX_FORMULAS_ASKED);
    assert_eq!(asked, want);
}

/// A rule holds back giving a role as a missing permission does: nobody lets someone else in with
/// what they are refused themselves. The refusal of that permission says which rule it was. The account,
/// whom the rule is not about, lacks for `admin` what no account has (Q714 a), and no more.
#[test]
fn nobody_gives_what_a_rule_refuses_them() {
    let catalogue = Catalogue::predefined();
    let (prod, dev) = (project("acme", "prod"), project("acme", "dev"));
    let w = with(vec![rule("prod-only", (prod.clone(), 3), &[users()], &[])]);
    let give = |who: &Who, r: &str, on: &Node| {
        may_give(&catalogue, &w.facts(on), who, &role(r), scope(on)).unwrap()
    };
    for r in ["editor", "admin"] {
        let Give::NotHeld(Some(lacks)) = give(&ann(), r, &prod) else {
            panic!("{r} is given")
        };
        assert_eq!(w.ask(&ann(), lacks, &prod), refused_by(&["prod-only"]));
        assert_eq!(give(&ann(), r, &dev), Give::Yes);
        let by_robot = match r {
            "admin" => Give::NotHeld(Some(Permission::IamServiceAccountKeysCreate)),
            _ => Give::Yes,
        };
        assert_eq!(give(&robot(), r, &prod), by_robot);
        assert_eq!(give(&Who::Key, r, &prod), Give::Yes);
    }
    assert_eq!(give(&ann(), "viewer", &prod), Give::Yes);
}

/// The limit of the one above: a rule on a project is not asked for what is given over it. Ann, who is
/// refused deletes in `prod`, lets Bob make them there by a role on the organization, or by adding
/// them to a role of it that he has. A rule for everyone but some, or one on the organization, holds.
#[test]
fn a_rule_on_a_project_does_not_hold_what_is_given_above_it() {
    let catalogue = Catalogue::predefined();
    let (acme, prod) = (org("acme"), project("acme", "prod"));
    let bob = user("bob", Groups::Stated(Vec::new()));
    let gives = |w: &World| {
        let facts = w.facts(&acme);
        let role = may_give(&catalogue, &facts, &ann(), &role("editor"), scope(&acme));
        let more = first_lacking(&catalogue, &facts, &ann(), &[DELETE].into(), scope(&acme));
        (role.unwrap() == Give::Yes, more.unwrap().is_none())
    };
    let world = |on, about: &DenyPrincipal, except: &[DenyPrincipal]| {
        let about = std::slice::from_ref(about);
        let mut w = with(vec![rule("no-deletes", on, about, except)]);
        w.grant(130, &acme, "editor", principal(CORP, "bob"));
        w
    };
    let on_prod = || (prod.clone(), 3);

    let w = world(on_prod(), &ann_only(), &[]);
    assert_eq!(w.ask(&ann(), DELETE, &prod), refused_by(&["no-deletes"]));
    assert_eq!(gives(&w), (true, true));
    assert!(w.allows(&bob, DELETE, &prod));

    let w = world(on_prod(), &DenyPrincipal::All {}, &[group("ops")]);
    assert_eq!(w.ask(&bob, DELETE, &prod), refused_by(&["no-deletes"]));
    let w = world(on_acme(), &ann_only(), &[]);
    assert_eq!(gives(&w), (false, false));
}

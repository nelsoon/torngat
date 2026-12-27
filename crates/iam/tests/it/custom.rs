//! Custom roles: what one may hold, how it is stored, and what a grant of one gives.

use std::collections::BTreeSet;

use torngat_api::iam::{
    MAX_PRINCIPAL_ID_LEN, MAX_ROLE_DESCRIPTION_LEN, MAX_ROLE_PERMISSIONS, MAX_ROLE_RECORD_LEN,
    MAX_ROLE_TITLE_LEN, Node, NodeKind, NotApplied, Principal, RoleError, RoleOwner,
};
use torngat_api::identity::Groups;
use torngat_iam::{
    Catalogue, CatalogueError, Class, Custom, CustomOwner, Facts, Format, Give, Outcome, Owner,
    Permission, Provider, Role, RoleDamage, Scope, StoredRole, User, Who, custom_roles_for,
    damaged, decide, decode_roles, first_lacking, may_give, may_give_role, standing,
};

use crate::world::{
    World, active, folder, name, org, person, principal, project, role, scope, uid,
};

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;
const NODES: Permission = Permission::PlatformNodesGet;

/// The providers of `acme`, of `umbrella` and of the platform.
const CORP: u128 = 10;
const OTHER: u128 = 20;
const OPERATORS: u128 = 30;

/// The uid of the custom role that a test is about.
const ROLE: u128 = 70;

/// `acme` with the project `web` in the folder `eng`, and `umbrella` with a project `web`.
fn world() -> World {
    let provider = |of, id| {
        let provider = Provider {
            uid: uid(id),
            disabled: false,
        };
        (of, provider)
    };
    World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (folder("acme", "eng"), None, active(2)),
            (project("acme", "web"), Some(name("eng")), active(3)),
            (org("umbrella"), None, active(4)),
            (project("umbrella", "web"), None, active(5)),
        ],
        bindings: Vec::new(),
        providers: vec![
            provider(org("acme"), CORP),
            provider(org("umbrella"), OTHER),
            provider(Node::Platform {}, OPERATORS),
        ],
        rules: Vec::new(),
        agreed: Vec::new(),
    }
}

fn user(owner: Owner, provider: u128, id: &str) -> Who {
    Who::User(User {
        owner,
        provider_uid: uid(provider),
        id: id.to_owned(),
        groups: Groups::NotStated,
        emergency: false,
    })
}

fn of_acme(id: &str) -> Who {
    user(Owner::Organization(uid(1)), CORP, id)
}

fn operator() -> Who {
    user(Owner::Platform, OPERATORS, "ann")
}

fn acme() -> CustomOwner {
    CustomOwner::Organization(name("acme"))
}

fn custom(r: &str, owner: CustomOwner, id: u128, permissions: &[Permission]) -> Role {
    Role {
        name: role(r),
        title: String::new(),
        description: String::new(),
        permissions: permissions.iter().copied().collect(),
        custom: Some(Custom {
            owner,
            uid: uid(id),
            inactive: BTreeSet::new(),
        }),
    }
}

fn with(roles: impl IntoIterator<Item = Role>) -> Catalogue {
    Catalogue::predefined().with(roles).unwrap()
}

fn record(r: &str, id: u128, permissions: &[&str]) -> StoredRole {
    StoredRole {
        v: Format,
        uid: uid(id),
        name: role(r),
        title: "Billing".to_owned(),
        description: String::new(),
        permissions: permissions.iter().map(ToString::to_string).collect(),
        create_time: time::OffsetDateTime::UNIX_EPOCH,
        created_by: "laptop".to_owned(),
        update_time: time::OffsetDateTime::UNIX_EPOCH,
        updated_by: "laptop".to_owned(),
    }
}

/// The predefined roles and those of `acme` stored so, each under its name.
fn read(rows: &[(&str, &[u8])]) -> Catalogue {
    let stored = decode_roles(&acme(), rows.iter().copied());
    Catalogue::predefined().with_stored(stored).unwrap()
}

/// Grants a custom role, as the server stores it.
fn grant(w: &mut World, id: u128, on: &Node, r: (&str, RoleOwner, u128), to: Principal) {
    w.grant(id, on, r.0, to);
    let granted = w.bindings.last_mut().unwrap();
    (granted.role_owner, granted.role_uid) = (Some(r.1), Some(uid(r.2)));
}

fn ask(w: &World, c: &Catalogue, who: &Who, p: Permission, on: &Node) -> Outcome {
    decide(c, &w.facts(on), who, p, scope(on)).unwrap()
}

fn allows(w: &World, c: &Catalogue, who: &Who, p: Permission, on: &Node) -> bool {
    matches!(ask(w, c, who, p, on), Outcome::Allow { .. })
}

/// Why the first grant on `on` gives nothing.
fn why(w: &World, c: &Catalogue, on: &Node) -> Option<NotApplied> {
    let facts = w.facts(on);
    let node = facts.chain.last().unwrap();
    standing(c, node, &facts.providers, &[], &node.bindings[0])
}

fn told(c: &Catalogue, facts: &Facts) -> Vec<NotApplied> {
    damaged(c, facts).map(|(_, _, why)| why).collect()
}

/// X4: an open permission of its owner's side, and no other.
#[test]
fn a_custom_role_takes_only_what_it_may_hold() {
    for p in Permission::ALL {
        for owner in [acme(), CustomOwner::Platform] {
            let on_platform = owner == CustomOwner::Platform;
            let got = Catalogue::predefined().with([custom("mine", owner, ROLE, &[*p])]);
            let may = p.class() == Class::Open && p.is_platform() == on_platform;
            assert_eq!(got.is_ok(), may, "{p}, on the platform: {on_platform}");
        }
    }
    let refused = |r: Role| Catalogue::predefined().with([r]).unwrap_err();
    assert_eq!(
        refused(custom("mine", acme(), ROLE, &[NODES])),
        CatalogueError::Misplaced(role("mine"), NODES)
    );
    let token = Permission::PlatformJoinTokensCreate;
    assert_eq!(
        refused(custom("mine", CustomOwner::Platform, ROLE, &[token])),
        CatalogueError::PredefinedOnly(role("mine"), token)
    );
    let dotted = custom("platform.mine", CustomOwner::Platform, ROLE, &[NODES]);
    let named = CatalogueError::CustomName(role("platform.mine"));
    assert_eq!(refused(dotted), named);
    let mine = || custom("mine", acme(), ROLE, &[READ]);
    let twice = Catalogue::predefined().with([mine(), mine()]);
    assert_eq!(twice, Err(CatalogueError::Twice(role("mine"))));
}

/// X30: a role stored with what is the key's alone, or of the other side, is passed over whole, and
/// gives nothing of the rest of its list either.
#[test]
fn no_custom_role_reaches_what_is_closed() {
    let mut seen = 0;
    for p in Permission::ALL {
        for (owner, beside) in [(acme(), READ), (CustomOwner::Platform, NODES)] {
            let ours = p.is_platform() == (owner == CustomOwner::Platform);
            if ours && p.class() != Class::KeyOnly {
                continue;
            }
            let value = record("mine", ROLE, &[beside.name(), p.name()]).encode();
            let read = decode_roles(&owner, [("mine", value.unwrap().unwrap().as_slice())]);
            assert!(read.roles.is_empty(), "{p}");
            let why = &read.damaged[0].why;
            assert!(matches!(why, RoleDamage::Refused(_)), "{p}: {why:?}");
            seen += 1;
        }
    }
    // Each is closed to the other side, at least.
    assert!(seen >= Permission::ALL.len(), "{seen}");
}

/// A permission that only predefined roles hold is set aside in a stored role of its side, as one
/// that is not known: a later release can close one that was open, and must not take the rest of
/// every role that has it. It gives nothing, and the key alone gives the role.
#[test]
fn a_permission_closed_since_is_set_aside_alone() {
    let (platform, acme_org) = (Node::Platform {}, org("acme"));
    let mut w = world();
    let mut both = |on: &Node, id, owner, provider, admin| {
        let ops = ("ops", owner, ROLE);
        grant(&mut w, id, on, ops, principal(provider, "ann"));
        w.grant(id + 1, on, admin, principal(provider, "bob"));
    };
    let (of_platform, of_org) = (RoleOwner::Platform, RoleOwner::Organization);
    both(&platform, 100, of_platform, OPERATORS, "platform.admin");
    both(&acme_org, 200, of_org, CORP, "admin");
    let bob = user(Owner::Platform, OPERATORS, "bob");
    let on_platform = (&platform, CustomOwner::Platform, NODES, operator(), bob);
    let on_acme = (&acme_org, acme(), READ, of_acme("ann"), of_acme("bob"));
    let mut seen = 0;
    let closed = |p: &&Permission| p.class() == Class::PredefinedOnly;
    for p in Permission::ALL.iter().filter(closed) {
        let of_platform = p.name().starts_with("platform.");
        let side = if of_platform { &on_platform } else { &on_acme };
        let (on, whose, open, ann, bob) = side;
        let stored = record("ops", ROLE, &[open.name(), p.name()]);
        let value = stored.encode().unwrap().unwrap();
        let read = decode_roles(whose, [("ops", value.as_slice())]);
        assert_eq!(read.damaged, [], "{p}");
        let catalogue = Catalogue::predefined().with_stored(read).unwrap();
        let (name, owner) = (role("ops"), Some(whose.kind()));
        let ops = catalogue.find(&name, owner).unwrap();
        assert_eq!(ops.permissions, [*open].into());
        let aside = &ops.custom.as_ref().unwrap().inactive;
        assert_eq!(aside, &[p.name().to_owned()].into());

        assert!(allows(&w, &catalogue, ann, *open, on), "{p}");
        assert!(!allows(&w, &catalogue, ann, *p, on), "{p}");
        let facts = w.facts(on);
        let named = custom_roles_for(&catalogue, &facts, ann, *p, scope(on));
        assert_eq!(named, [], "{p}");
        let give = |who| may_give_role(&catalogue, &facts, who, &name, owner, scope(on)).unwrap();
        assert_eq!(give(bob), Give::InactivePermission, "{p}");
        assert_eq!(give(&Who::Key), Give::Yes, "{p}");
        seen += 1;
    }
    assert!(seen >= 21, "{seen}");
}

/// A stored role keeps its holders whatever its title and description are: a release can come to
/// refuse a character that was accepted. A text out of its bounds is blank to who reads the role,
/// and stays as it is in the record.
#[test]
fn a_text_never_damages_a_stored_role() {
    for (max, is_title) in [
        (MAX_ROLE_TITLE_LEN, true),
        (MAX_ROLE_DESCRIPTION_LEN, false),
    ] {
        let (longest, over) = ("a".repeat(max), "a".repeat(max + 1));
        for (text, shown) in [
            (longest.as_str(), longest.as_str()),
            (&over, ""),
            ("a\nb", ""),
            ("a\u{202E}b", ""),
        ] {
            let mut stored = record("ops", ROLE, &[READ.name()]);
            stored.description = "Reads.".to_owned();
            let one = if is_title {
                &mut stored.title
            } else {
                &mut stored.description
            };
            text.clone_into(one);
            let value = stored.encode().unwrap().unwrap();
            let read = decode_roles(&acme(), [("ops", value.as_slice())]);
            assert_eq!(read.damaged, [], "{text:?}");
            let role = &read.roles[0];
            assert_eq!(role.permissions, [READ].into());
            let texts = (role.title.as_str(), role.description.as_str());
            let want = if is_title {
                (shown, "Reads.")
            } else {
                ("Billing", shown)
            };
            assert_eq!(texts, want, "{text:?}");
            assert_eq!(StoredRole::decode("ops", &value), Ok(stored));
        }
    }
}

/// X16: a stored role has as many permissions as a request may name, or is damaged. A name that is
/// there twice is there once.
#[test]
fn a_stored_role_keeps_to_the_bounds_of_a_request() {
    let is_read = |permissions| {
        let mut stored = record("ops", ROLE, &[]);
        stored.permissions = permissions;
        let value = stored.encode().unwrap().unwrap();
        StoredRole::decode("ops", &value).is_ok()
    };
    let named = |n: usize| (0..n).map(|i| format!("a.b.c{i}")).collect();
    assert!(!is_read(named(0)));
    assert!(is_read(named(MAX_ROLE_PERMISSIONS)));
    assert!(!is_read(named(MAX_ROLE_PERMISSIONS + 1)));
    assert!(!is_read(["a.b.c\u{200B}".to_owned()].into()));

    let value = record("ops", ROLE, &[READ.name()]).encode().unwrap();
    let text = String::from_utf8(value.unwrap()).unwrap();
    let (once, twice) = (format!("[\"{READ}\"]"), format!("[\"{READ}\",\"{READ}\"]"));
    assert!(text.contains(&once));
    let read = StoredRole::decode("ops", text.replace(&once, &twice).as_bytes());
    assert_eq!(read, Ok(record("ops", ROLE, &[READ.name()])));
}

/// The bound of a record itself is written and read, one byte more is neither.
#[test]
fn a_role_record_is_read_up_to_its_bound() {
    let mut stored = record("ops", ROLE, &[READ.name()]);
    let short = stored.encode().unwrap().unwrap().len();
    stored.updated_by += &"a".repeat(8192 - short);
    let value = stored.encode().unwrap().unwrap();
    assert_eq!(value.len(), 8192);
    assert_eq!(StoredRole::decode("ops", &value), Ok(stored.clone()));
    stored.updated_by.push('a');
    assert_eq!(stored.encode().unwrap(), None);
    let over = serde_json::to_vec(&stored).unwrap();
    assert_eq!(over.len(), 8193);
    let read = StoredRole::decode("ops", &over);
    assert_eq!(read, Err(RoleDamage::TooLong));
}

/// A list of every open permission of a side fits in a role, and the longest role in a record.
#[test]
fn a_custom_role_can_hold_every_open_permission() {
    for platform in [false, true] {
        let open = |p: &&Permission| p.class() == Class::Open && p.is_platform() == platform;
        let names: Vec<_> = Permission::ALL
            .iter()
            .filter(open)
            .map(|p| p.name())
            .collect();
        assert!(names.len() <= MAX_ROLE_PERMISSIONS, "{}", names.len());
        let mut longest = record(&"a".repeat(63), ROLE, &names);
        // A quote takes two bytes.
        longest.title = "\"".repeat(MAX_ROLE_TITLE_LEN);
        longest.description = "\"".repeat(MAX_ROLE_DESCRIPTION_LEN);
        // A person as author, the names of their provider and its organization longest too.
        let subject = "\"".repeat(MAX_PRINCIPAL_ID_LEN);
        let label = person(CORP, &subject, Groups::NotStated).author() + &"a".repeat(2 * 63);
        longest.created_by.clone_from(&label);
        longest.updated_by = label;
        assert!(longest.encode().unwrap().is_some());
    }
}

/// X36: the record as stored, version 1. Only ever added to.
#[test]
fn the_role_record_known_answer() {
    const KNOWN: &str = r#"{"v":1,"uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e","name":"net-ops","title":"Network operator","description":"Networks.","permissions":["network.networks.create","network.networks.get"],"create_time":"2026-12-22T10:00:00Z","created_by":"laptop","update_time":"2026-12-22T11:00:00Z","updated_by":"desktop"}"#;
    let read = StoredRole::decode("net-ops", KNOWN.as_bytes()).unwrap();
    assert_eq!(read.uid.to_string(), "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6e");
    assert_eq!(read.title, "Network operator");
    assert_eq!(read.updated_by, "desktop");
    assert_eq!(read.encode().unwrap().unwrap(), KNOWN.as_bytes());

    let roles = decode_roles(&acme(), [("net-ops", KNOWN.as_bytes())]).roles;
    let networks = [
        Permission::NetworkNetworksCreate,
        Permission::NetworkNetworksGet,
    ];
    assert_eq!(roles[0].permissions, networks.into());
}

/// X6.
#[test]
fn a_stored_permission_this_version_does_not_know_is_passed_over_alone() {
    let stored = record("ops", ROLE, &[READ.name(), "compute.instances.dance"]);
    // Kept as text, so that a change of the title does not lose it.
    let value = stored.encode().unwrap().unwrap();
    assert_eq!(StoredRole::decode("ops", &value), Ok(stored));

    let catalogue = read(&[("ops", &value)]);
    let ops = catalogue.find(&role("ops"), Some(RoleOwner::Organization));
    let unknown = &ops.unwrap().custom.as_ref().unwrap().inactive;
    assert_eq!(unknown, &["compute.instances.dance".to_owned()].into());
    let web = project("acme", "web");
    let mut w = world();
    let ops = ("ops", RoleOwner::Organization, ROLE);
    grant(&mut w, 100, &org("acme"), ops, principal(CORP, "ann"));
    assert!(allows(&w, &catalogue, &of_acme("ann"), READ, &web));
    assert!(!allows(&w, &catalogue, &of_acme("ann"), WRITE, &web));
    assert_eq!(told(&catalogue, &w.facts(&web)), []);
}

/// The permissions on an organization's identity providers had other names (`iam.providers.*`), and a
/// role stored then keeps them as text: they give nothing, also not what they gave, do not stop its
/// administrator from giving the role, and the rest of it and the organization's other roles go on.
#[test]
fn a_stored_role_with_the_earlier_names_of_the_providers_gives_none_of_them() {
    let earlier =
        ["list", "create", "get", "update", "delete"].map(|v| format!("iam.providers.{v}"));
    let now: Vec<_> = (Permission::ALL.iter())
        .filter(|p| p.name().starts_with("iam.identityProviders."))
        .collect();
    assert_eq!(now.len(), earlier.len());
    let mut names: Vec<_> = earlier.iter().map(String::as_str).collect();
    let only = record("only", ROLE + 1, &names).encode().unwrap().unwrap();
    names.push(READ.name());
    let ops = record("ops", ROLE, &names).encode().unwrap().unwrap();
    let whole = record("whole", ROLE + 2, &[WRITE.name()]);
    let whole = whole.encode().unwrap().unwrap();
    let catalogue = read(&[("only", &only), ("ops", &ops), ("whole", &whole)]);

    let acme = org("acme");
    let mut w = world();
    for (id, r, who) in [
        (100, "ops", "ann"),
        (101, "only", "bob"),
        (102, "whole", "cat"),
    ] {
        let uid = ROLE + (id - 100);
        let r = (r, RoleOwner::Organization, uid);
        grant(&mut w, id, &acme, r, principal(CORP, who));
    }
    let [ann, bob, cat, dan] = ["ann", "bob", "cat", "dan"].map(of_acme);
    for p in now {
        for who in [&ann, &bob, &cat] {
            assert!(!allows(&w, &catalogue, who, *p, &acme), "{p}");
        }
    }
    for (name, holds) in [("ops", vec![READ]), ("only", vec![])] {
        let r = catalogue.find(&role(name), Some(RoleOwner::Organization));
        let r = r.unwrap();
        assert_eq!(r.permissions, holds.into_iter().collect());
        assert_eq!(r.custom.as_ref().unwrap().inactive, BTreeSet::new());
    }
    w.grant(110, &acme, "admin", principal(CORP, "dan"));
    let owner = Some(RoleOwner::Organization);
    let (facts, ops) = (w.facts(&acme), role("ops"));
    let give = |who| may_give_role(&catalogue, &facts, who, &ops, owner, scope(&acme)).unwrap();
    assert_eq!(give(&dan), Give::Yes);
    assert_eq!(give(&bob), Give::NotHeld(Some(READ)));
    assert!(allows(&w, &catalogue, &ann, READ, &acme));
    assert!(allows(&w, &catalogue, &cat, WRITE, &acme));
    assert_eq!(told(&catalogue, &w.facts(&acme)), []);
}

/// X7: whatever is wrong with a stored role, its grants give nothing and say why, and every other
/// role and grant goes on.
#[test]
fn a_damaged_role_gives_nothing_and_stops_no_other() {
    let good = record("ops", ROLE, &[READ.name()]);
    let good = good.encode().unwrap().unwrap();
    let text = String::from_utf8(good.clone()).unwrap();
    let change = |from: &str, to: &str| {
        assert!(text.contains(from), "{from}");
        text.replacen(from, to, 1).into_bytes()
    };
    let at = r#""1970-01-01T00:00:00Z","laptop""#;
    let id = uid(ROLE);
    let in_order = format!(r#"[1,"{id}","ops","Billing","",["compute.instances.get"],{at},{at}]"#);
    let unreadable = RoleDamage::Unreadable;
    let damages = [
        (Vec::new(), unreadable.clone()),
        (b"[]".to_vec(), unreadable.clone()),
        // The fields in their order, without their names.
        (in_order.into_bytes(), unreadable.clone()),
        (change("\"v\":1", "\"v\":2"), unreadable.clone()),
        (change("\"v\":1,", ""), unreadable.clone()),
        (change("\"v\":1", "\"v\":1,\"v\":1"), unreadable.clone()),
        (change("\"v\":1", "\"v\":1,\"deny\":[]"), unreadable.clone()),
        (change("\"title\":\"Billing\",", ""), unreadable),
        (
            change(&uid(ROLE).to_string(), &uid(0).to_string()),
            RoleDamage::NoUid,
        ),
        (
            change("\"name\":\"ops\"", "\"name\":\"op\""),
            RoleDamage::AnotherName,
        ),
        (
            change("[\"compute.instances.get\"]", "[]"),
            RoleDamage::OutOfBounds(RoleError::PermissionCount),
        ),
        (
            change("Billing", &"a".repeat(MAX_ROLE_RECORD_LEN)),
            RoleDamage::TooLong,
        ),
    ];
    let web = project("acme", "web");
    let fine = record("fine", 71, &[READ.name()]);
    let fine = fine.encode().unwrap().unwrap();
    let mut w = world();
    for (id, r, to) in [(100, ("ops", ROLE), "ann"), (101, ("fine", 71), "bob")] {
        let r = (r.0, RoleOwner::Organization, r.1);
        grant(&mut w, id, &web, r, principal(CORP, to));
    }
    w.grant(102, &web, "viewer", principal(CORP, "carol"));
    let intact = read(&[("fine", &fine), ("ops", &good)]);
    assert!(allows(&w, &intact, &of_acme("ann"), READ, &web));
    for (value, damage) in damages {
        let stored = decode_roles(&acme(), [("ops", value.as_slice())]);
        assert!(stored.roles.is_empty(), "{damage}");
        assert_eq!(stored.damaged[0].name, "ops");
        assert_eq!(stored.damaged[0].why, damage);

        let catalogue = read(&[("ops", &value), ("fine", &fine)]);
        assert!(!allows(&w, &catalogue, &of_acme("ann"), READ, &web));
        assert_eq!(
            why(&w, &catalogue, &web),
            Some(NotApplied::RoleUnreadable),
            "{damage}"
        );
        assert_eq!(
            told(&catalogue, &w.facts(&web)),
            [NotApplied::RoleUnreadable]
        );
        for other in ["bob", "carol"] {
            assert!(allows(&w, &catalogue, &of_acme(other), READ, &web));
        }
        // W2: nobody gives it, the key neither.
        let owner = Some(RoleOwner::Organization);
        let facts = w.facts(&web);
        let give = |who| may_give_role(&catalogue, &facts, who, &role("ops"), owner, scope(&web));
        assert_eq!(give(&Who::Key), Ok(Give::NoSuchRole));
        assert_eq!(give(&of_acme("ann")), Ok(Give::NoSuchRole));
    }
}

/// X13: a role made again under its name is another role, whatever it holds.
#[test]
fn a_role_made_again_inherits_no_grant() {
    let web = project("acme", "web");
    let mut w = world();
    let ops = ("ops", RoleOwner::Organization, ROLE);
    grant(&mut w, 100, &web, ops, principal(CORP, "ann"));
    let first = with([custom("ops", acme(), ROLE, &[READ])]);
    assert!(allows(&w, &first, &of_acme("ann"), READ, &web));
    let again = with([custom("ops", acme(), 71, &[READ, WRITE])]);
    assert!(!allows(&w, &again, &of_acme("ann"), READ, &web));
    assert_eq!(why(&w, &again, &web), Some(NotApplied::RoleReplaced));
    // Deleted, and not made again.
    let gone = Catalogue::predefined();
    assert_eq!(why(&w, &gone, &web), Some(NotApplied::UnknownRole));
    // Both in the ordinary course of things, so not for the log.
    for catalogue in [&again, &gone] {
        assert_eq!(told(catalogue, &w.facts(&web)), []);
    }
}

/// X18: a catalogue made for one organization gives nothing in another, where nobody gives its
/// roles, and an operator's roles are none of an organization's.
#[test]
fn a_role_of_another_organization_is_no_role_here() {
    let theirs = user(Owner::Organization(uid(4)), OTHER, "ann");
    let owner = RoleOwner::Organization;
    let ops = ("ops", owner, ROLE);
    let catalogue = with([custom("ops", acme(), ROLE, &[READ])]);
    let mut w = world();
    for (id, on) in [(100, org("umbrella")), (101, project("umbrella", "web"))] {
        grant(&mut w, id, &on, ops, principal(OTHER, "ann"));
        assert!(!allows(&w, &catalogue, &theirs, READ, &on), "{on}");
        assert_eq!(why(&w, &catalogue, &on), Some(NotApplied::MisplacedRole));
        // Nor is one of `acme` that cannot be read.
        let damaged = read(&[("ops", b"{}")]);
        assert_eq!(why(&w, &damaged, &on), Some(NotApplied::UnknownRole));
        let facts = w.facts(&on);
        let give = may_give_role(
            &catalogue,
            &facts,
            &Who::Key,
            &role("ops"),
            Some(owner),
            scope(&on),
        );
        assert_eq!(give, Ok(Give::NoSuchRole), "{on}");
        let named = custom_roles_for(&catalogue, &facts, &theirs, READ, scope(&on));
        assert_eq!(named, [], "{on}");
    }
}

/// X19: who is not of the organization is told of none of its roles, nor the key; who is, is told
/// the same whether the project exists or not.
#[test]
fn a_refusal_names_no_custom_role_to_a_stranger() {
    let catalogue = with([
        custom("ops", acme(), ROLE, &[WRITE]),
        custom("reads", acme(), 71, &[READ]),
    ]);
    let mut w = world();
    let named = |w: &World, who: &Who, on: &Node| {
        let refused = ask(w, &catalogue, who, WRITE, on);
        let Outcome::Deny { held_by, .. } = refused else {
            panic!("{refused:?}");
        };
        assert_eq!(held_by, [role("editor"), role("admin")]);
        custom_roles_for(&catalogue, &w.facts(on), who, WRITE, scope(on))
    };
    let none = project("acme", "none");
    let there = [
        org("acme"),
        folder("acme", "eng"),
        project("acme", "web"),
        none,
    ];
    let strangers = [
        operator(),
        user(Owner::Organization(uid(4)), OTHER, "ann"),
        // Of an earlier organization, whose uid it was.
        user(Owner::Organization(uid(9)), CORP, "ann"),
    ];
    for on in &there {
        assert_eq!(named(&w, &of_acme("ann"), on), [role("ops")], "{on}");
        for who in &strangers {
            assert_eq!(named(&w, who, on), [], "{who:?} on {on}");
        }
        let facts = w.facts(on);
        let key = custom_roles_for(&catalogue, &facts, &Who::Key, WRITE, scope(on));
        assert_eq!(key, []);
    }
    // What was read for another node tells nothing, nor does an operation.
    let facts = w.facts(&org("acme"));
    for elsewhere in [scope(&there[2]), Scope::Operation { id: "7" }] {
        let told = custom_roles_for(&catalogue, &facts, &of_acme("ann"), WRITE, elsewhere);
        assert_eq!(told, []);
    }
    // Nor an organization that is not there.
    w.nodes.remove(0);
    assert_eq!(named(&w, &of_acme("ann"), &org("acme")), []);
}

/// X39 (W1): a role that holds a permission this version does not know is not given: on another
/// controller, that knows it, it would give what its giver never held. The key gives it.
#[test]
fn a_role_with_an_unknown_permission_is_not_given() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &org("acme"), "admin", principal(CORP, "ann"));
    let give = |permissions: &[&str], who: &Who| {
        let value = record("ops", ROLE, permissions).encode().unwrap().unwrap();
        let catalogue = read(&[("ops", &value)]);
        let owner = Some(RoleOwner::Organization);
        let facts = w.facts(&web);
        may_give_role(&catalogue, &facts, who, &role("ops"), owner, scope(&web)).unwrap()
    };
    let unknown = "compute.instances.dance";
    assert_eq!(give(&[READ.name()], &of_acme("ann")), Give::Yes);
    for permissions in [&[READ.name(), unknown][..], &[unknown]] {
        let got = give(permissions, &of_acme("ann"));
        assert_eq!(got, Give::InactivePermission);
        assert_eq!(give(permissions, &Who::Key), Give::Yes);
    }
}

/// X42: a role is its name and its owner together. A predefined `billing`, and the organization's.
#[test]
fn two_roles_of_one_name_are_never_mixed() {
    let predefined = Role {
        custom: None,
        ..custom("billing", acme(), ROLE, &[READ])
    };
    let catalogue = with([predefined, custom("billing", acme(), ROLE, &[WRITE])]);
    let web = project("acme", "web");
    let owner = RoleOwner::Organization;
    let mut w = world();
    w.grant(100, &web, "billing", principal(CORP, "ann"));
    let theirs = ("billing", owner, ROLE);
    grant(&mut w, 101, &web, theirs, principal(CORP, "bob"));
    let (ann, bob) = (of_acme("ann"), of_acme("bob"));
    for (who, holds, lacks) in [(&ann, READ, WRITE), (&bob, WRITE, READ)] {
        assert!(allows(&w, &catalogue, who, holds, &web));
        assert!(!allows(&w, &catalogue, who, lacks, &web));
    }
    let (facts, billing) = (w.facts(&web), role("billing"));
    let by_name = |who| may_give(&catalogue, &facts, who, &billing, scope(&web)).unwrap();
    let by_owner = |who| {
        let owner = Some(owner);
        may_give_role(&catalogue, &facts, who, &billing, owner, scope(&web)).unwrap()
    };
    assert_eq!(by_name(&ann), Give::Yes);
    assert_eq!(by_owner(&ann), Give::NotHeld(Some(WRITE)));
    assert_eq!(by_name(&bob), Give::NotHeld(Some(READ)));
    assert_eq!(by_owner(&bob), Give::Yes);

    // Each is named in its own list.
    let named = |p| {
        (
            catalogue.holding(p, NodeKind::Project).contains(&billing),
            catalogue.holding_custom(p, scope(&web)).contains(&billing),
        )
    };
    assert_eq!((named(READ), named(WRITE)), ((true, false), (false, true)));

    // The owner without the uid, and the reverse, are neither role.
    for (role_owner, role_uid) in [(Some(owner), None), (None, Some(uid(ROLE)))] {
        let mut w = world();
        w.grant(100, &web, "billing", principal(CORP, "ann"));
        let granted = &mut w.bindings[0];
        (granted.role_owner, granted.role_uid) = (role_owner, role_uid);
        assert_eq!(why(&w, &catalogue, &web), Some(NotApplied::Unreadable));
        for p in [READ, WRITE] {
            assert!(!allows(&w, &catalogue, &ann, p, &web));
        }
    }
}

/// X44, as stored: an owner counts only on its own side, whether or not there is such a role.
#[test]
fn a_stored_role_s_owner_counts_only_where_it_is() {
    let (web, platform) = (project("acme", "web"), Node::Platform {});
    let of = |catalogue: &Catalogue, on: &Node, r: &str, owner, id| {
        let mut w = world();
        let provider = if *on == platform { OPERATORS } else { CORP };
        grant(&mut w, 100, on, (r, owner, id), principal(provider, "ann"));
        for p in Permission::ALL {
            for who in [of_acme("ann"), operator()] {
                assert!(!allows(&w, catalogue, &who, *p, on), "{p} on {on}");
            }
        }
        why(&w, catalogue, on)
    };
    let organization = with([custom("ops", acme(), ROLE, &[READ])]);
    let operators = with([custom("ops", CustomOwner::Platform, ROLE, &[NODES])]);
    for catalogue in [&organization, &operators, &Catalogue::predefined()] {
        for (on, r, owner) in [
            (&platform, "ops", RoleOwner::Organization),
            (&web, "ops", RoleOwner::Platform),
            (&web, "platform.viewer", RoleOwner::Organization),
            (&platform, "platform.viewer", RoleOwner::Platform),
        ] {
            let got = of(catalogue, on, r, owner, ROLE);
            assert_eq!(got, Some(NotApplied::MisplacedRole), "{r} on {on}");
        }
        let no_uid = of(catalogue, &web, "ops", RoleOwner::Organization, 0);
        assert_eq!(no_uid, Some(NotApplied::Unreadable));
    }
}

/// X45 (W16): an owner of a later release is never read as none, which would make the grant one of
/// the predefined role of that name.
#[test]
fn an_owner_this_version_does_not_know_gives_nothing() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "admin", principal(CORP, "ann"));
    assert!(allows(
        &w,
        &Catalogue::predefined(),
        &of_acme("ann"),
        READ,
        &web
    ));
    let mut stored = serde_json::to_value(&w.bindings[0]).unwrap();
    stored["role_owner"] = "project".into();
    stored["role_uid"] = uid(ROLE).to_string().into();
    w.bindings[0] = serde_json::from_value(stored).unwrap();
    let catalogue = with([custom("admin", acme(), ROLE, &[READ])]);
    assert_eq!(why(&w, &catalogue, &web), Some(NotApplied::UnknownRole));
    assert_eq!(told(&catalogue, &w.facts(&web)), [NotApplied::UnknownRole]);
    for p in Permission::ALL {
        assert!(!allows(&w, &catalogue, &of_acme("ann"), *p, &web), "{p}");
    }
    let (facts, other) = (w.facts(&web), Some(RoleOwner::Other));
    let give = may_give_role(
        &catalogue,
        &facts,
        &Who::Key,
        &role("admin"),
        other,
        scope(&web),
    );
    assert_eq!(give, Ok(Give::NoSuchRole));
}

/// X46: the platform's `node-reader` has no `platform.` in its name, and is a platform role.
#[test]
fn a_custom_role_s_side_is_its_owner_s() {
    let r = custom("node-reader", CustomOwner::Platform, ROLE, &[NODES]);
    assert!(r.is_for(NodeKind::Platform));
    for kind in [NodeKind::Organization, NodeKind::Folder, NodeKind::Project] {
        assert!(!r.is_for(kind), "{kind:?}");
    }
    let catalogue = with([r]);
    let platform = Node::Platform {};
    let mut w = world();
    let r = ("node-reader", RoleOwner::Platform, ROLE);
    grant(&mut w, 100, &platform, r, principal(OPERATORS, "ann"));
    assert!(allows(&w, &catalogue, &operator(), NODES, &platform));
    let facts = w.facts(&platform);
    let named = custom_roles_for(&catalogue, &facts, &operator(), NODES, Scope::Platform);
    assert_eq!(named, [role("node-reader")]);
    let give = |on: &Node| {
        let (name, owner) = (role("node-reader"), Some(RoleOwner::Platform));
        may_give_role(&catalogue, &w.facts(on), &Who::Key, &name, owner, scope(on)).unwrap()
    };
    assert_eq!(give(&platform), Give::Yes);
    assert_eq!(give(&org("acme")), Give::NoSuchRole);
}

/// X47: no owner means a predefined role, and is never completed by a guess.
#[test]
fn the_name_alone_never_finds_a_custom_role() {
    let catalogue = with([custom("ops", acme(), ROLE, &[READ])]);
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "ops", principal(CORP, "ann"));
    assert_eq!(catalogue.role(&role("ops")), None);
    assert_eq!(catalogue.find(&role("ops"), None), None);
    assert_eq!(
        catalogue.find(&role("ops"), Some(RoleOwner::Platform)),
        None
    );
    assert_eq!(why(&w, &catalogue, &web), Some(NotApplied::UnknownRole));
    assert!(!allows(&w, &catalogue, &of_acme("ann"), READ, &web));
    let give = may_give(
        &catalogue,
        &w.facts(&web),
        &Who::Key,
        &role("ops"),
        scope(&web),
    );
    assert_eq!(give, Ok(Give::NoSuchRole));
    assert_eq!(catalogue.roles(), Catalogue::predefined().roles());
}

/// X48: a later release adds a predefined role with the name of a custom one.
#[test]
fn a_predefined_role_added_later_leaves_a_custom_one_alone() {
    let ours = || custom("billing", acme(), ROLE, &[READ]);
    let added = Role {
        custom: None,
        ..custom("billing", acme(), ROLE, &[READ, WRITE])
    };
    let web = project("acme", "web");
    let mut w = world();
    let billing = ("billing", RoleOwner::Organization, ROLE);
    grant(&mut w, 100, &web, billing, principal(CORP, "ann"));
    let ann = of_acme("ann");
    let give = |catalogue: &Catalogue| {
        may_give(
            catalogue,
            &w.facts(&web),
            &ann,
            &role("billing"),
            scope(&web),
        )
    };
    let before = with([ours()]);
    assert_eq!(give(&before), Ok(Give::NoSuchRole));
    for after in [with([added.clone(), ours()]), with([ours(), added.clone()])] {
        for p in Permission::ALL {
            let was = allows(&w, &before, &ann, *p, &web);
            assert_eq!(allows(&w, &after, &ann, *p, &web), was, "{p}");
        }
        // Bounded as any role is: the giver holds all of it.
        assert_eq!(give(&after), Ok(Give::NotHeld(Some(WRITE))));
    }
}

/// What a role is made of, or changed by: nobody adds more than they hold where its owner is.
#[test]
fn what_a_role_s_maker_lacks_is_named() {
    let (acme_org, web) = (org("acme"), project("acme", "web"));
    let mut w = world();
    w.grant(100, &acme_org, "viewer", principal(CORP, "ann"));
    w.grant(101, &web, "admin", principal(CORP, "ann"));
    let catalogue = Catalogue::predefined();
    let lacks = |who: &Who, permissions: &[Permission], on: &Node| {
        let permissions = permissions.iter().copied().collect();
        first_lacking(&catalogue, &w.facts(on), who, &permissions, scope(on)).unwrap()
    };
    let ann = of_acme("ann");
    assert_eq!(lacks(&ann, &[READ], &acme_org), None);
    assert_eq!(lacks(&ann, &[], &acme_org), None);
    assert_eq!(lacks(&ann, &[READ, WRITE], &acme_org), Some(WRITE));
    assert_eq!(lacks(&ann, &[READ, WRITE], &web), None);
    assert_eq!(lacks(&Who::Key, Permission::ALL, &acme_org), None);
}

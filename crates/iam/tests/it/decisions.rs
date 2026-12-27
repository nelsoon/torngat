//! Decisions, case by case.

use torngat_api::iam::{ACCOUNT_KEY_ROLE, MAX_ROLE_BINDINGS_PER_NODE, Node, NodeKind, NotApplied};
use torngat_api::identity::Groups;
use torngat_api::tenancy::{State, StateKey};
use torngat_iam::{
    By, Catalogue, Evaluator, Facts, Frozen, Give, Outcome, Owner, Permission, PersonOwner,
    Principal, Provider, Roles, Scope, Undecided, User, Who, belongs, damaged, decide,
    formulas_asked, may_give, standing,
};
use torngat_pki::admin::AdminFingerprint;

use crate::roles::{TENANT_ROLES, net_ops};
use crate::world::{
    DAMAGES, World, active, folder, name, of_org, org, person, person_of, principal, project, role,
    scope, uid,
};

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;

/// The providers of `acme`, of `umbrella` and of the platform.
const CORP: u128 = 10;
const OTHER: u128 = 20;
const OPERATORS: u128 = 30;

/// `acme` with the folders `eng` and, in it, `core`; the project `web` in `core`, `db` at the top.
/// `umbrella` with a project `web` of its own.
fn world() -> World {
    let node = |n, parent: Option<&str>, id| (n, parent.map(name), active(id));
    let provider = |of, id| {
        let provider = Provider {
            uid: uid(id),
            disabled: false,
        };
        (of, provider)
    };
    World {
        nodes: vec![
            node(org("acme"), None, 1),
            node(folder("acme", "eng"), None, 2),
            node(folder("acme", "core"), Some("eng"), 3),
            node(project("acme", "web"), Some("core"), 4),
            node(project("acme", "db"), None, 5),
            node(org("umbrella"), None, 6),
            node(project("umbrella", "web"), None, 7),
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

fn user(owner: Owner, provider: u128) -> Who {
    Who::User(User {
        owner,
        provider_uid: uid(provider),
        id: "ann".to_owned(),
        groups: Groups::Stated(vec!["staff".to_owned(), "ops".to_owned()]),
        emergency: false,
    })
}

/// Ann of `acme`.
fn ann() -> Who {
    user(Owner::Organization(uid(1)), CORP)
}

fn everywhere() -> Vec<Node> {
    let mut nodes: Vec<_> = world().nodes.into_iter().map(|n| n.0).collect();
    nodes.push(Node::Platform {});
    nodes
}

fn deny(held_by: &[&str]) -> Outcome {
    Outcome::Deny {
        held_by: held_by.iter().map(|r| role(r)).collect(),
        rules: Vec::new(),
        missing_tags: Default::default(),
    }
}

/// N18: with no grant a user has nothing anywhere, and the key everything, an operation and a
/// node nothing was read of included.
#[test]
fn nothing_is_allowed_without_a_grant_but_to_the_key() {
    let key = Who::from(&Principal::AdminKey {
        name: name("laptop"),
        fingerprint: AdminFingerprint([7; 32]),
    });
    let w = world();
    let catalogue = Catalogue::predefined();
    let operation = Scope::Operation { id: "7" };
    for p in Permission::ALL {
        for on in everywhere() {
            assert!(!w.allows(&ann(), *p, &on), "{p} on {on}");
            let unread = decide(&catalogue, &Facts::default(), &key, *p, scope(&on));
            assert_eq!(unread, Ok(Outcome::Allow { by: By::AdminKey }), "{p}");
        }
        let ask = |who: &Who| decide(&catalogue, &Facts::default(), who, *p, operation);
        assert_eq!(ask(&key), Ok(Outcome::Allow { by: By::AdminKey }));
        assert_eq!(ask(&ann()), Ok(deny(&[])));
    }
}

/// The same through the gate's evaluator, for a person as who makes a request: whoever they are and
/// whatever their token says of groups, a grant to someone else gives them nothing.
#[test]
fn a_user_without_a_grant_is_refused() {
    let mut w = world();
    for to in ["bob", "group:dev"] {
        w.grant(100, &org("acme"), "admin", principal(CORP, to));
    }
    let roles = Roles::default();
    let staff = Groups::Stated(vec!["staff".to_owned()]);
    for groups in [Groups::NotStated, Groups::Stated(Vec::new()), staff] {
        let who = roles.who(&person(CORP, "ann", groups));
        for p in Permission::ALL {
            for on in everywhere() {
                let told = roles.decide(&w.facts(&on), &who, *p, scope(&on));
                assert!(matches!(told, Ok(Outcome::Deny { .. })), "{p} on {on}");
            }
        }
    }
}

/// I3: every role, granted on every node, gives each permission it holds on that node and on what
/// is below it, and nothing anywhere else.
#[test]
fn a_grant_reaches_what_is_below_it_and_nothing_else() {
    let below: [(Node, &[Node]); 7] = [
        (
            org("acme"),
            &[
                org("acme"),
                folder("acme", "eng"),
                folder("acme", "core"),
                project("acme", "web"),
                project("acme", "db"),
            ],
        ),
        (
            folder("acme", "eng"),
            &[
                folder("acme", "eng"),
                folder("acme", "core"),
                project("acme", "web"),
            ],
        ),
        (
            folder("acme", "core"),
            &[folder("acme", "core"), project("acme", "web")],
        ),
        (project("acme", "web"), &[project("acme", "web")]),
        (project("acme", "db"), &[project("acme", "db")]),
        (org("umbrella"), &[]),
        (Node::Platform {}, &[]),
    ];
    let catalogue = Catalogue::predefined();
    for (at, reached) in below {
        for r in catalogue.roles() {
            let mut w = world();
            w.grant(100, &at, r.name.as_str(), principal(CORP, "ann"));
            for on in everywhere() {
                for p in Permission::ALL {
                    // The role for service accounts' keys is given on an organization alone.
                    let is_given =
                        r.name.as_str() != ACCOUNT_KEY_ROLE || at.kind() == NodeKind::Organization;
                    let want = !r.name.is_platform()
                        && is_given
                        && reached.contains(&on)
                        && r.permissions.contains(p);
                    let got = w.allows(&ann(), *p, &on);
                    assert_eq!(got, want, "{} on {at}: {p} on {on}", r.name);
                }
            }
        }
    }
}

/// I3 (N3).
#[test]
fn a_role_in_one_project_gives_nothing_in_another() {
    let mut w = world();
    w.grant(
        100,
        &project("acme", "web"),
        "admin",
        principal(CORP, "ann"),
    );
    assert!(w.allows(&ann(), WRITE, &project("acme", "web")));
    let refused = w.ask(&ann(), READ, &project("acme", "db"));
    assert_eq!(refused, Ok(deny(&["viewer", "editor", "admin"])));
}

/// I3: whoever has the same identifier, the same groups, and even a provider of the same uid, in
/// another organization or on the platform is someone else.
#[test]
fn a_user_of_one_organization_gets_nothing_in_another() {
    let mut w = world();
    for to in ["ann", "group:ops"] {
        w.grant(100, &org("umbrella"), "admin", principal(OTHER, to));
        w.grant(101, &org("umbrella"), "admin", principal(CORP, to));
        w.grant(
            102,
            &Node::Platform {},
            "platform.admin",
            principal(CORP, to),
        );
    }
    let corp = w.providers[0].1;
    w.providers.push((org("umbrella"), corp));
    w.providers.push((Node::Platform {}, corp));
    // The same from the principal of a request.
    let groups = Groups::Stated(vec!["staff".to_owned(), "ops".to_owned()]);
    let caller = Who::from(&person(CORP, "ann", groups));
    assert_eq!(caller, ann());
    for p in Permission::ALL {
        for on in [
            org("umbrella"),
            project("umbrella", "web"),
            Node::Platform {},
        ] {
            assert!(!w.allows(&ann(), *p, &on), "{p} on {on}");
            assert!(!w.allows(&caller, *p, &on), "{p} on {on}");
        }
    }
    // In their own organization the same person has what they and their group are given.
    for to in ["ann", "group:ops"] {
        let mut w = world();
        w.grant(100, &org("acme"), "admin", principal(CORP, to));
        assert!(w.allows(&caller, WRITE, &project("acme", "web")), "{to}");
    }
    // Umbrella's own Ann has the role.
    let theirs = user(Owner::Organization(uid(6)), OTHER);
    assert!(w.allows(&theirs, WRITE, &project("umbrella", "web")));
}

/// I4 (Q493): an operator is nobody in an organization, whatever is stored there.
#[test]
fn no_platform_role_reaches_into_an_organization() {
    let mut w = world();
    let operator = user(Owner::Platform, OPERATORS);
    let to = || principal(OPERATORS, "ann");
    w.grant(100, &Node::Platform {}, "platform.admin", to());
    w.grant(101, &org("acme"), "admin", to());
    w.grant(102, &org("acme"), "platform.admin", to());
    let operators = w.providers[2].1;
    w.providers.push((org("acme"), operators));
    assert!(w.allows(
        &operator,
        Permission::PlatformNodesUpdate,
        &Node::Platform {}
    ));
    for p in Permission::ALL {
        for on in everywhere().iter().filter(|n| **n != Node::Platform {}) {
            assert!(!w.allows(&operator, *p, on), "{p} on {on}");
        }
    }
}

/// Ann with one identifier and one set of groups, as a person of `owner`.
fn ann_of(owner: PersonOwner, provider: u128) -> Who {
    let groups = Groups::Stated(vec!["staff".to_owned(), "ops".to_owned()]);
    Who::from(&person_of(owner, provider, "ann", groups))
}

/// I4 (Q493 a, Q652 a), from the principal of a request: an operator who signed in has on the
/// platform what is granted there, and nothing in any organization, whatever is stored in it, to
/// them or to their group, and although their provider is also recorded there.
#[test]
fn an_operator_holds_nothing_in_an_organization() {
    let operator = ann_of(PersonOwner::Platform, OPERATORS);
    let catalogue = Catalogue::predefined();
    for to in ["ann", "group:ops"] {
        for r in catalogue.roles() {
            let mut w = world();
            for (i, on) in everywhere().iter().enumerate() {
                let to = principal(OPERATORS, to);
                w.grant(100 + i as u128, on, r.name.as_str(), to);
            }
            let operators = w.providers[2].1;
            for o in ["acme", "umbrella"] {
                w.providers.push((org(o), operators));
            }
            for p in Permission::ALL {
                for on in everywhere() {
                    let on_platform = on == Node::Platform {};
                    let want = on_platform && r.name.is_platform() && r.permissions.contains(p);
                    assert_eq!(
                        w.allows(&operator, *p, &on),
                        want,
                        "{}: {p} on {on}",
                        r.name
                    );
                }
            }
        }
    }
}

/// I3: a person of the platform and one of an organization are two, with one provider uid, one
/// identifier and the same groups: what one is given, the other has not.
#[test]
fn a_platform_person_is_not_an_organization_s() {
    let customer = ann_of(of_org("acme", 1), CORP);
    let operator = ann_of(PersonOwner::Platform, CORP);
    assert_ne!(customer, operator);
    let mut w = world();
    let corp = w.providers[0].1;
    w.providers.push((Node::Platform {}, corp));
    let to = || principal(CORP, "ann");
    w.grant(100, &org("acme"), "admin", to());
    w.grant(101, &Node::Platform {}, "platform.admin", to());
    assert!(w.allows(&customer, WRITE, &project("acme", "web")));
    let node = Permission::PlatformNodesUpdate;
    assert!(w.allows(&operator, node, &Node::Platform {}));
    for p in Permission::ALL {
        for on in everywhere() {
            let on_platform = on == Node::Platform {};
            let other = if on_platform { &customer } else { &operator };
            assert!(!w.allows(other, *p, &on), "{p} on {on}");
        }
    }
}

/// Somebody is signed in where their provider is recorded and not disabled, and nowhere else: what
/// is granted has no part in it.
#[test]
fn a_person_is_signed_in_only_where_their_provider_is() {
    let signed_in =
        |w: &World, who: &Who, on: &Node| belongs(&w.facts(on), who, scope(on)).unwrap();
    let customer = ann_of(of_org("acme", 1), CORP);
    let operator = ann_of(PersonOwner::Platform, OPERATORS);
    let w = world();
    for on in everywhere() {
        let in_acme = matches!(
            scope(&on),
            Scope::Organization { org: "acme" }
                | Scope::Folder { org: "acme", .. }
                | Scope::Project { org: "acme", .. }
        );
        assert_eq!(signed_in(&w, &customer, &on), in_acme, "{on}");
        let on_platform = on == Node::Platform {};
        assert_eq!(signed_in(&w, &operator, &on), on_platform, "{on}");
    }
    // Another organization that has the name now, a provider that is not there, one disabled.
    let acme = org("acme");
    for nobody in [
        ann_of(of_org("acme", 9), CORP),
        ann_of(of_org("acme", 1), OTHER),
    ] {
        assert!(!signed_in(&w, &nobody, &acme));
    }
    let mut w = world();
    w.grant(100, &acme, "admin", principal(CORP, "ann"));
    w.providers[0].1.disabled = true;
    assert!(!signed_in(&w, &customer, &acme));
}

/// I4: a role stored where it is not granted is passed over.
#[test]
fn a_misplaced_role_in_the_store_gives_nothing() {
    let mut w = world();
    w.grant(100, &org("acme"), "platform.admin", principal(CORP, "ann"));
    w.grant(
        101,
        &Node::Platform {},
        "admin",
        principal(OPERATORS, "ann"),
    );
    let operator = user(Owner::Platform, OPERATORS);
    for p in Permission::ALL {
        assert!(!w.allows(&ann(), *p, &org("acme")), "{p}");
        assert!(!w.allows(&operator, *p, &Node::Platform {}), "{p}");
    }
}

/// A grant to a user is not one to a group of the same identifier, nor the reverse; a user has
/// what any of their groups has.
#[test]
fn a_grant_names_a_user_or_a_group() {
    let web = project("acme", "web");
    for (to, want) in [
        ("ann", true),
        ("group:staff", true),
        ("group:ops", true),
        ("group:ann", false),
        ("ops", false),
        ("Ann", false),
        ("group:op", false),
    ] {
        let mut w = world();
        w.grant(100, &web, "viewer", principal(CORP, to));
        assert_eq!(w.allows(&ann(), READ, &web), want, "{to}");
    }
}

/// I9: a grant of another object of the name counts for nothing, whether the name is taken again,
/// free, or an organization's that is gone. On one being deleted grants still count.
#[test]
fn a_grant_of_an_earlier_project_of_the_name_gives_nothing() {
    let (acme, web) = (org("acme"), project("acme", "web"));
    let mut w = world();
    w.grant(100, &web, "admin", principal(CORP, "ann"));
    let at = time::OffsetDateTime::UNIX_EPOCH;
    let state = |id, state| {
        Some(StateKey {
            uid: uid(id),
            state,
        })
    };

    w.nodes[3].2 = state(4, State::Deleting(at));
    assert!(w.allows(&ann(), READ, &web));
    w.nodes[3].2 = active(40);
    assert!(!w.allows(&ann(), READ, &web));
    // Deleted: only what is granted on the organization reaches it, and says nothing of it.
    w.nodes.remove(3);
    assert!(!w.allows(&ann(), READ, &web));
    w.grant(101, &acme, "viewer", principal(CORP, "ann"));
    assert!(w.allows(&ann(), READ, &web));

    w.nodes[0].2 = state(1, State::Deleting(at));
    assert!(w.allows(&ann(), READ, &acme));
    for gone in [state(1, State::Gone(at)), None] {
        w.nodes[0].2 = gone;
        assert!(!w.allows(&ann(), READ, &acme), "{gone:?}");
        assert!(!w.allows(&ann(), READ, &web), "{gone:?}");
    }
}

/// I9: a provider that is disabled, deleted, or made again under its name.
#[test]
fn a_provider_made_again_inherits_no_grant() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "admin", principal(CORP, "ann"));
    assert!(w.allows(&ann(), READ, &web));
    w.providers[0].1.disabled = true;
    assert!(!w.allows(&ann(), READ, &web));
    // Read twice, the two apart: disabled.
    let enabled = Provider {
        uid: uid(CORP),
        disabled: false,
    };
    w.providers.insert(0, (org("acme"), enabled));
    assert!(!w.allows(&ann(), READ, &web));
    w.providers.drain(..2);
    assert!(!w.allows(&ann(), READ, &web));
    w.providers.push((
        org("acme"),
        Provider {
            uid: uid(11),
            disabled: false,
        },
    ));
    assert!(!w.allows(&ann(), READ, &web));
    assert!(!w.allows(&user(Owner::Organization(uid(1)), 11), READ, &web));
}

/// Who belongs somewhere, with no role: a user of that organization through a provider that is there
/// and is not disabled, and the administrator's key. Of the nodes above only the first counts.
#[test]
fn who_belongs_to_an_organization() {
    let mut w = world();
    let web = project("acme", "web");
    let is = |w: &World, who: &Who, on: &Node| belongs(&w.facts(on), who, scope(on)).unwrap();
    for on in [org("acme"), web.clone()] {
        assert!(is(&w, &ann(), &on), "{on}");
        assert!(is(&w, &Who::Key, &on), "{on}");
    }
    for on in [
        org("umbrella"),
        project("umbrella", "web"),
        Node::Platform {},
    ] {
        assert!(!is(&w, &ann(), &on), "{on}");
        assert!(is(&w, &Who::Key, &on), "{on}");
    }
    let of_platform = user(Owner::Platform, CORP);
    assert!(!is(&w, &of_platform, &org("acme")));
    assert!(!is(
        &w,
        &user(Owner::Organization(uid(1)), 11),
        &org("acme")
    ));
    w.providers[0].1.disabled = true;
    assert!(!is(&w, &ann(), &web));
    let enabled = Provider {
        uid: uid(CORP),
        disabled: false,
    };
    w.providers.insert(0, (org("acme"), enabled));
    assert!(!is(&w, &ann(), &web), "read twice, disabled once");
    w.providers.drain(..2);
    assert!(!is(&w, &ann(), &web));
    // Nothing is said from a chain that was not read whole.
    let mut facts = w.facts(&web);
    facts.chain.pop();
    assert!(belongs(&facts, &ann(), scope(&web)).is_err());
    facts.chain.clear();
    assert!(belongs(&facts, &ann(), scope(&web)).is_err());
}

/// Why a stored grant gives nothing, as a list of them says it.
#[test]
fn a_grant_that_gives_nothing_says_why() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "viewer", principal(CORP, "ann"));
    let facts = w.facts(&web);
    let on = facts.chain.last().unwrap();
    let catalogue = Catalogue::predefined();
    let of = |change: fn(&mut torngat_iam::BindingRecord), providers: &[Provider]| {
        let mut b = on.bindings[0].clone();
        change(b.binding.as_mut().unwrap());
        standing(&catalogue, on, providers, &[], &b)
    };
    let disabled = [Provider {
        uid: uid(CORP),
        disabled: true,
    }];
    let known = facts.providers.as_slice();
    assert_eq!(of(|_| {}, known), None);
    assert_eq!(of(|_| {}, &[]), Some(NotApplied::ProviderGone));
    assert_eq!(of(|_| {}, &disabled), Some(NotApplied::ProviderDisabled));
    assert_eq!(
        of(|b| b.node_uid = Some(uid(9)), known),
        Some(NotApplied::AnotherIncarnation)
    );
    assert_eq!(
        of(|b| b.role = role("robot"), known),
        Some(NotApplied::UnknownRole)
    );
    assert_eq!(
        of(|b| b.role = role("platform.viewer"), known),
        Some(NotApplied::MisplacedRole)
    );
    // One that gives nothing in the ordinary course is not damaged.
    w.providers[0].1.disabled = true;
    let facts = w.facts(&web);
    let on = facts.chain.last().unwrap();
    let why = standing(&catalogue, on, &facts.providers, &[], &on.bindings[0]);
    assert_eq!(why, Some(NotApplied::ProviderDisabled));
    assert_eq!(damaged(&catalogue, &facts).count(), 0);
}

/// I6: a refusal is the same whatever is stored: whether the project exists, is being deleted or
/// was made again, and whoever holds what on it.
#[test]
fn a_refusal_names_no_one() {
    let web = project("acme", "web");
    let mut worlds = vec![world(); 5];
    worlds[1].nodes.remove(3);
    worlds[2].nodes[3].2 = active(40);
    worlds[3].nodes[3].2 = Some(StateKey {
        uid: uid(4),
        state: State::Deleting(time::OffsetDateTime::UNIX_EPOCH),
    });
    worlds[4].grant(100, &web, "admin", principal(CORP, "bob"));
    worlds[4].grant(101, &org("acme"), "admin", principal(CORP, "group:board"));
    for w in worlds {
        assert_eq!(w.ask(&ann(), WRITE, &web), Ok(deny(&["editor", "admin"])));
        let key_only = Permission::PlatformBackupDownload;
        assert_eq!(w.ask(&ann(), key_only, &web), Ok(deny(&[])));
    }
}

/// What the log is told: the grant nearest the organization, and there the lowest id.
#[test]
fn the_grant_that_allowed_is_named_for_the_log() {
    let (acme, web) = (org("acme"), project("acme", "web"));
    let mut w = world();
    w.grant(100, &web, "admin", principal(CORP, "ann"));
    for id in [103, 102, 104] {
        w.grant(id, &acme, "editor", principal(CORP, "group:ops"));
    }
    w.grant(101, &acme, "viewer", principal(CORP, "ann"));
    let by = Ok(Outcome::Allow {
        by: By::Binding {
            id: uid(102),
            node: acme,
            role: role("editor"),
        },
    });
    assert_eq!(w.ask(&ann(), WRITE, &web), by);
}

/// I12: a grant that does not decode, or that says what this server does not write or know, gives
/// nothing and is told to the log, for whatever is wrong with it. Everyone's other grants go on.
#[test]
fn a_damaged_grant_gives_nothing_and_stops_no_other() {
    let catalogue = Catalogue::predefined();
    let (acme, web, platform) = (org("acme"), project("acme", "web"), Node::Platform {});
    let on_platform = Permission::PlatformNodesGet;
    let operator = user(Owner::Platform, OPERATORS);
    for (on, asked, who, provider, r, p) in [
        (&acme, &web, ann(), CORP, "admin", READ),
        (&web, &web, ann(), CORP, "admin", READ),
        (
            &platform,
            &platform,
            operator,
            OPERATORS,
            "platform.admin",
            on_platform,
        ),
    ] {
        let who = |id: &str| {
            let mut who = who.clone();
            if let Who::User(user) = &mut who {
                user.id = id.to_owned();
            }
            who
        };
        for (n, (damage, why)) in DAMAGES.into_iter().enumerate() {
            let mut w = world();
            w.grant(200, on, r, principal(provider, "ann"));
            w.grant(300, on, r, principal(provider, "bob"));
            let ask = |w: &World, id: &str, is_damaged: bool| {
                let mut facts = w.facts(asked);
                let node = facts.chain.iter_mut().find(|n| n.node == *on).unwrap();
                let grant = node
                    .bindings
                    .iter_mut()
                    .find(|b| b.id == uid(200).to_string());
                let grant = grant.unwrap();
                if is_damaged {
                    damage(grant);
                }
                let key = grant.id.clone();
                let told: Vec<_> = damaged(&catalogue, &facts)
                    .map(|(node, id, why)| (node.clone(), id.to_owned(), why))
                    .collect();
                let want = is_damaged.then(|| (on.clone(), key, why));
                assert_eq!(told, Vec::from_iter(want), "damage {n} on {on}");
                let got = decide(&catalogue, &facts, &who(id), p, scope(asked)).unwrap();
                matches!(got, Outcome::Allow { .. })
            };
            assert!(ask(&w, "ann", false), "damage {n} on {on}");
            assert!(!ask(&w, "ann", true), "damage {n} on {on}");
            assert!(ask(&w, "bob", true), "damage {n} on {on}");
            w.grant(400, on, r, principal(provider, "ann"));
            assert!(ask(&w, "ann", true), "damage {n} on {on}");
        }
    }
}

/// I12: the bound itself is served, one more is not.
#[test]
fn a_read_over_its_bound_refuses() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "admin", principal(CORP, "ann"));
    for id in 1..MAX_ROLE_BINDINGS_PER_NODE as u128 {
        w.grant(1000 + id, &web, "viewer", principal(CORP, "bob"));
    }
    assert!(w.allows(&ann(), READ, &web));
    w.grant(5000, &web, "viewer", principal(CORP, "bob"));
    assert_eq!(
        w.ask(&ann(), READ, &web),
        Err(Undecided::TooManyBindings(web.clone()))
    );
    // A damaged one is passed over, and counts all the same.
    let mut facts = w.facts(&web);
    facts.chain.last_mut().unwrap().bindings[0].binding = None;
    let got = decide(&Catalogue::predefined(), &facts, &ann(), READ, scope(&web));
    assert_eq!(got, Err(Undecided::TooManyBindings(web)));
}

/// What can lock everybody else out: more role bindings than are read, rules that were not read, no
/// provider at all. A freeze holds it as it holds everybody, and a broken chain is an error.
#[test]
fn nothing_locks_the_emergency_account_out() {
    let who = |emergency| {
        let Who::User(user) = user(Owner::Organization(uid(1)), 50) else {
            unreachable!()
        };
        Who::User(User { emergency, ..user })
    };
    let mut w = world();
    let (acme, web) = (org("acme"), project("acme", "web"));
    for id in 0..=MAX_ROLE_BINDINGS_PER_NODE as u128 {
        w.grant(1000 + id, &acme, "viewer", principal(CORP, "bob"));
    }
    w.providers.clear();
    let mut facts = w.facts(&web);
    facts.rules = None;
    let catalogue = Catalogue::predefined();
    let ask = |facts: &Facts, who: &Who, p| decide(&catalogue, facts, who, p, scope(&web));
    let allowed = Ok(Outcome::Allow { by: By::Emergency });
    assert_eq!(ask(&facts, &who(true), WRITE), allowed);
    assert_eq!(belongs(&facts, &who(true), scope(&web)), Ok(true));
    let asked = formulas_asked(&catalogue, &facts, &who(true), WRITE, None, scope(&web));
    assert_eq!(asked, Ok(Default::default()));
    assert!(ask(&facts, &who(false), WRITE).is_err());
    assert_eq!(belongs(&facts, &who(false), scope(&web)), Ok(false));

    facts.frozen = Frozen::Whole;
    assert_eq!(ask(&facts, &who(true), WRITE), Ok(Outcome::Frozen));
    assert_eq!(ask(&facts, &who(true), READ), allowed);
    facts.chain.remove(0);
    let broken = Err(Undecided::BrokenChain);
    assert_eq!(ask(&facts, &who(true), READ), broken);
}

/// I12: nodes that are not the whole chain of the one asked about decide nothing, whoever holds a
/// role on them.
#[test]
fn a_chain_that_does_not_hold_together_refuses() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &org("acme"), "admin", principal(CORP, "ann"));
    let whole = w.facts(&web);
    type Break = fn(&mut Facts);
    let breaks: [(&str, Break); 18] = [
        ("nothing read", |f| f.chain.clear()),
        ("the organization left out", |f| {
            f.chain.remove(0);
        }),
        ("a folder left out", |f| {
            f.chain.remove(1);
        }),
        ("the inner folder left out", |f| {
            f.chain.remove(2);
        }),
        ("the project left out", |f| {
            f.chain.pop();
        }),
        ("another project", |f| {
            f.chain[3].node = project("acme", "db");
        }),
        ("the project of another organization", |f| {
            f.chain[3].node = project("umbrella", "web");
        }),
        ("a folder of another organization", |f| {
            f.chain[1].node = folder("umbrella", "eng");
        }),
        ("folders in another order", |f| f.chain.swap(1, 2)),
        ("a folder that says another parent", |f| {
            f.chain[2].parent = Some(name("core"));
        }),
        ("a folder twice", |f| {
            let mut again = f.chain[1].clone();
            again.parent = Some(name("core"));
            f.chain.insert(3, again);
            f.chain[4].parent = Some(name("eng"));
        }),
        ("a project above the project", |f| {
            f.chain.drain(1..3);
            f.chain[1].parent = None;
            let mut above = f.chain[1].clone();
            above.node = project("acme", "db");
            f.chain.insert(1, above);
        }),
        ("an organization in a folder", |f| {
            f.chain[0].parent = Some(name("eng"));
        }),
        ("an organization below another", |f| {
            let again = f.chain[0].clone();
            f.chain.insert(1, again);
        }),
        ("a folder above that is not there", |f| {
            f.chain[1].state = None;
        }),
        ("a project with a parent and no state", |f| {
            f.chain[3].state = None;
        }),
        ("a project that is gone, which none is", |f| {
            let at = time::OffsetDateTime::UNIX_EPOCH;
            f.chain[3].state = Some(StateKey {
                uid: uid(4),
                state: State::Gone(at),
            });
        }),
        ("a state with no uid", |f| f.chain[3].state = active(0)),
    ];
    let ask = |f: &Facts| decide(&Catalogue::predefined(), f, &ann(), READ, scope(&web));
    assert!(matches!(ask(&whole), Ok(Outcome::Allow { .. })));
    for (what, broken) in breaks {
        let mut facts = whole.clone();
        broken(&mut facts);
        assert_eq!(ask(&facts), Err(Undecided::BrokenChain), "{what}");
    }

    // The platform is alone in its chain, and has no state.
    let operator = user(Owner::Platform, OPERATORS);
    let ask = |f: &Facts| {
        let p = Permission::PlatformNodesGet;
        decide(&Catalogue::predefined(), f, &operator, p, Scope::Platform)
    };
    let platform = w.facts(&Node::Platform {});
    assert_eq!(
        ask(&platform),
        Ok(deny(&["platform.viewer", "platform.admin"]))
    );
    let mut facts = platform.clone();
    facts.chain[0].state = active(1);
    assert_eq!(ask(&facts), Err(Undecided::BrokenChain));
    let mut facts = platform;
    facts.chain.insert(0, whole.chain[0].clone());
    assert_eq!(ask(&facts), Err(Undecided::BrokenChain));
}

/// I12: what was read for one node decides nothing on another, of the same name in another
/// organization included.
#[test]
fn what_was_read_for_another_node_refuses() {
    let mut w = world();
    w.grant(100, &org("acme"), "admin", principal(CORP, "ann"));
    let catalogue = Catalogue::predefined();
    for read in everywhere() {
        for asked in everywhere().iter().filter(|n| **n != read) {
            let got = decide(&catalogue, &w.facts(&read), &ann(), READ, scope(asked));
            assert_eq!(got, Err(Undecided::BrokenChain), "{read} for {asked}");
        }
    }
}

/// Four folders between an organization and a project, and not one more.
#[test]
fn a_chain_deeper_than_folders_go_refuses() {
    let mut w = world();
    w.grant(100, &org("acme"), "viewer", principal(CORP, "ann"));
    let mut last = "core".to_owned();
    for (i, allowed) in [(3, true), (4, true), (5, false)] {
        let next = format!("f{i}");
        let id = 50 + i;
        w.nodes
            .push((folder("acme", &next), Some(name(&last)), active(id)));
        let leaf = project("acme", &format!("p{i}"));
        w.nodes
            .push((leaf.clone(), Some(name(&next)), active(id + 10)));
        for on in [folder("acme", &next), leaf] {
            match w.ask(&ann(), READ, &on) {
                Ok(Outcome::Allow { .. }) => assert!(allowed, "{on}"),
                other => {
                    assert!(!allowed, "{on}");
                    assert_eq!(other, Err(Undecided::BrokenChain), "{on}");
                }
            }
        }
        last = next;
    }
}

fn give(w: &World, catalogue: &Catalogue, who: &Who, r: &str, on: &Node) -> Give {
    may_give(catalogue, &w.facts(on), who, &role(r), scope(on)).unwrap()
}

/// I10: a role is given only by who has all of it on that node: in one grant, in several, or from
/// above.
#[test]
fn no_one_grants_a_role_they_do_not_hold() {
    let catalogue = Catalogue::predefined().with([net_ops()]).unwrap();
    let web = project("acme", "web");
    let mut w = world();
    let refused = |g| matches!(g, Give::NotHeld(Some(_)));
    let ask = |w: &World, r: &str, on: &Node| give(w, &catalogue, &ann(), r, on);
    assert!(refused(ask(&w, "viewer", &web)));
    w.grant(100, &org("acme"), "viewer", principal(CORP, "ann"));
    assert_eq!(ask(&w, "viewer", &web), Give::Yes);
    assert!(refused(ask(&w, "net-ops", &web)));
    assert!(refused(ask(&w, "editor", &web)));
    // The first permission of the role that is lacking is the one named.
    let lacking = Give::NotHeld(Some(Permission::NetworkNetworksCreate));
    assert_eq!(ask(&w, "net-ops", &web), lacking);
    let mut one = net_ops();
    one.name = role("one-network");
    one.permissions
        .retain(|p| p.name() == "network.networks.create");
    let catalogue = catalogue.clone().with([one]).unwrap();
    let ask = |w: &World, r: &str, on: &Node| give(w, &catalogue, &ann(), r, on);
    w.grant(101, &web, "net-ops", principal(CORP, "group:ops"));
    assert_eq!(ask(&w, "one-network", &web), Give::Yes);
    assert_eq!(ask(&w, "net-ops", &web), Give::Yes);
    // Held on `web` is not held above it, nor beside it.
    for elsewhere in [org("acme"), folder("acme", "core"), project("acme", "db")] {
        assert!(refused(ask(&w, "net-ops", &elsewhere)), "{elsewhere}");
    }
}

/// I10: an administrator gives the tenant roles, and no platform role; the one for service accounts'
/// keys on the organization alone.
#[test]
fn an_admin_grants_the_four_tenant_roles() {
    let catalogue = Catalogue::predefined();
    let mut w = world();
    w.grant(100, &org("acme"), "admin", principal(CORP, "ann"));
    w.grant(
        101,
        &Node::Platform {},
        "platform.admin",
        principal(OPERATORS, "ann"),
    );
    let operator = user(Owner::Platform, OPERATORS);
    for on in everywhere() {
        let of_acme = on.kind() != NodeKind::Platform && on.to_string().starts_with("orgs/acme");
        for r in catalogue.roles() {
            let ask = |who: &Who| give(&w, &catalogue, who, r.name.as_str(), &on);
            let what = format!("{} on {on}", r.name);
            let for_the_organization = r.name.as_str() == ACCOUNT_KEY_ROLE;
            let below = matches!(on.kind(), NodeKind::Folder | NodeKind::Project);
            if r.name.is_platform() != (on == Node::Platform {}) || (for_the_organization && below)
            {
                assert_eq!(ask(&Who::Key), Give::NoSuchRole, "{what}");
                assert_eq!(ask(&ann()), Give::NoSuchRole, "{what}");
                continue;
            }
            assert_eq!(ask(&Who::Key), Give::Yes, "{what}");
            assert_eq!(ask(&ann()) == Give::Yes, of_acme, "{what}");
            let platform = on == Node::Platform {};
            assert_eq!(ask(&operator) == Give::Yes, platform, "{what}");
        }
        assert_eq!(
            give(&w, &catalogue, &Who::Key, "robot", &on),
            Give::NoSuchRole
        );
    }
    assert!(
        TENANT_ROLES
            .iter()
            .all(|r| catalogue.role(&role(r)).is_some())
    );
}

/// I10: a role that holds nothing yet is given by the key alone: whoever had it would have what it
/// comes to hold.
#[test]
fn a_role_that_holds_nothing_is_the_key_s_to_give() {
    let mut empty = net_ops();
    empty.permissions.clear();
    let catalogue = Catalogue::predefined().with([empty]).unwrap();
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "admin", principal(CORP, "ann"));
    let ask = |who: &Who| give(&w, &catalogue, who, "net-ops", &web);
    assert_eq!(ask(&ann()), Give::NotHeld(None));
    assert_eq!(ask(&Who::Key), Give::Yes);
}

/// I10, I12: what cannot be decided is not given, and on an operation nothing is.
#[test]
fn a_role_is_not_given_when_nothing_can_be_decided() {
    let catalogue = Catalogue::predefined();
    let web = project("acme", "web");
    let (viewer, facts) = (role("viewer"), Facts::default());
    let got = may_give(&catalogue, &facts, &ann(), &viewer, scope(&web));
    assert_eq!(got, Err(Undecided::BrokenChain));
    let operation = Scope::Operation { id: "7" };
    let got = may_give(&catalogue, &facts, &Who::Key, &viewer, operation);
    assert_eq!(got, Ok(Give::NoSuchRole));
}

/// Q728 a: tags are the organization's administrator's. An editor of the organization makes,
/// attaches and removes none, nor does the administrator of a project where the routes ask it, on
/// the organization, also for a tag of their own project.
#[test]
fn an_editor_cannot_tag() {
    let writes = [
        Permission::IamTagKeysCreate,
        Permission::IamTagKeysDelete,
        Permission::IamTagBindingsCreate,
        Permission::IamTagBindingsDelete,
    ];
    let acme = org("acme");
    for (on, r, may) in [
        (acme.clone(), "admin", true),
        (acme.clone(), "editor", false),
        (acme.clone(), "viewer", false),
        (acme.clone(), "auditor", false),
        (project("acme", "web"), "admin", false),
    ] {
        let mut w = world();
        w.grant(100, &on, r, principal(CORP, "ann"));
        for p in writes {
            assert_eq!(w.allows(&ann(), p, &acme), may, "{p}: {r} on {on}");
        }
        let reads = w.allows(&ann(), Permission::IamTagKeysList, &acme);
        assert_eq!(reads, on == acme, "{r} on {on}");
    }
}

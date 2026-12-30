//! Service accounts: what an account's key can do, and what never makes one account another.

use time::OffsetDateTime;
use torngat_api::iam::{
    ACCOUNT_KEY_ROLE, AccountOwner, AccountRef, MAX_ROLE_BINDINGS_PER_NODE, Node, NotApplied,
    Principal, RoleOwner,
};
use torngat_api::identity::Groups;
use torngat_api::tenancy::{State, StateKey};
use torngat_iam::{
    Account, Catalogue, Custom, CustomOwner, Facts, Suspended, Give, KEY_ONLY, Outcome, Owner,
    Permission, Provider, Role, Undecided, UnderSuspension, User, Who, belongs, custom_roles_for,
    damaged, decide, is_last_administrator, may_give, standing,
};
use uuid::Uuid;

use crate::world::{World, active, folder, name, org, principal, project, role, scope, uid};

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;
const CORP: u128 = 10;

/// `acme` with the project `dev` in the folder `eng`, and `prod` at the top; `umbrella` with a
/// project `dev` of its own.
fn world() -> World {
    let node = |n, parent: Option<&str>, id| (n, parent.map(name), active(id));
    let corp = Provider {
        uid: uid(CORP),
        disabled: false,
    };
    World {
        nodes: vec![
            node(org("acme"), None, 1),
            node(folder("acme", "eng"), None, 2),
            node(project("acme", "dev"), Some("eng"), 3),
            node(project("acme", "prod"), None, 4),
            node(org("umbrella"), None, 5),
            node(project("umbrella", "dev"), None, 6),
        ],
        bindings: Vec::new(),
        providers: vec![(org("acme"), corp)],
        agreed: Vec::new(),
        rules: Vec::new(),
    }
}

fn everywhere() -> Vec<Node> {
    let mut nodes: Vec<_> = world().nodes.into_iter().map(|n| n.0).collect();
    nodes.push(Node::Platform {});
    nodes
}

/// The account `app` of this uid that the platform, an organization or a project owns.
fn account(owner: &Node, id: u128) -> Account {
    let object = world().nodes.into_iter().find(|n| n.0 == *owner);
    Account {
        owner: match owner.clone() {
            Node::Platform {} => AccountOwner::Platform {},
            Node::Organization { org } => AccountOwner::Organization { org },
            Node::Project { org, project } => AccountOwner::Project { org, project },
            Node::Folder { .. } => unreachable!(),
        },
        owner_uid: object.and_then(|n| n.2).map(|s| s.uid),
        name: name("app"),
        uid: uid(id),
        acting_for: None,
    }
}

/// A grant's account, as the server writes it.
fn to(account: &Account) -> Principal {
    Principal::ServiceAccount(AccountRef {
        owner: account.owner.clone(),
        account: account.name.clone(),
        account_uid: Some(account.uid),
    })
}

fn who(account: &Account) -> Who {
    Who::Account(account.clone())
}

fn ann() -> Who {
    Who::User(User {
        owner: Owner::Organization(uid(1)),
        provider_uid: uid(CORP),
        id: "ann".to_owned(),
        groups: Groups::NotStated,
        super_admin: false,
    })
}

/// The custom role of uid 70 that holds `permission` alone.
fn custom(r: &str, owner: CustomOwner, permission: Permission) -> Role {
    Role {
        name: role(r),
        title: String::new(),
        description: String::new(),
        permissions: [permission].into(),
        custom: Some(Custom {
            owner,
            uid: uid(70),
            inactive: Default::default(),
        }),
    }
}

/// The role that holds the most on a node.
fn most(on: &Node) -> &'static str {
    match on {
        Node::Platform {} => "platform.admin",
        _ => "admin",
    }
}

/// An account belongs where it can act, without any role: not in another organization, nor in one made
/// again under the name of its own, or gone.
#[test]
fn an_account_belongs_where_its_owner_is() {
    let is = |w: &World, a: &Account, on: &Node| belongs(&w.facts(on), &who(a), scope(on)).unwrap();
    let mut w = world();
    let (acme, dev) = (org("acme"), project("acme", "dev"));
    let cases: [(Node, &[Node]); 3] = [
        (Node::Platform {}, &[Node::Platform {}]),
        (
            acme.clone(),
            &[acme.clone(), dev.clone(), project("acme", "prod")],
        ),
        (dev.clone(), std::slice::from_ref(&dev)),
    ];
    for (owner, at) in cases {
        let app = account(&owner, 30);
        for on in everywhere()
            .iter()
            .filter(|n| !matches!(n, Node::Folder { .. }))
        {
            assert_eq!(is(&w, &app, on), at.contains(on), "{owner} on {on}");
        }
    }
    let app = account(&acme, 30);
    w.nodes[0].2 = active(9);
    assert!(!is(&w, &app, &acme) && !is(&w, &app, &dev), "made again");
    w.nodes[0].2 = Some(StateKey {
        uid: uid(1),
        state: State::Gone(OffsetDateTime::UNIX_EPOCH),
    });
    assert!(!is(&w, &app, &acme) && !is(&w, &app, &dev), "gone");
}

/// S-R7, S-R22: with every account granted the most on every node, each acts where its owner
/// reaches and nowhere else: the platform's on the platform, an organization's in it, a project's
/// in that project. And nowhere one of the two permissions that no account has (Q714 a, #559).
#[test]
fn an_account_never_acts_beyond_its_owner() {
    let acme = [
        org("acme"),
        folder("acme", "eng"),
        project("acme", "dev"),
        project("acme", "prod"),
    ];
    let reach: [(Node, &[Node]); 5] = [
        (Node::Platform {}, &[Node::Platform {}]),
        (org("acme"), &acme),
        (project("acme", "dev"), &acme[2..3]),
        (project("acme", "prod"), &acme[3..]),
        (project("umbrella", "dev"), &[project("umbrella", "dev")]),
    ];
    let catalogue = Catalogue::predefined();
    let owners = reach.iter().map(|r| &r.0);
    let accounts: Vec<_> = owners.zip(50..).map(|(o, id)| account(o, id)).collect();
    let mut w = world();
    for on in everywhere() {
        for a in &accounts {
            w.grant(100 + w.bindings.len() as u128, &on, most(&on), to(a));
        }
    }
    for (a, (_, reached)) in accounts.iter().zip(reach) {
        for on in everywhere() {
            let held = catalogue.role(&role(most(&on))).unwrap();
            for p in Permission::ALL {
                let withheld = [
                    Permission::IamServiceAccountKeysCreate,
                    Permission::IamServiceAccountsTrust,
                ]
                .contains(p);
                let want = reached.contains(&on) && held.permissions.contains(p) && !withheld;
                assert_eq!(w.allows(&who(a), *p, &on), want, "{a:?}: {p} on {on}");
            }
        }
    }
}

/// An organization that is gone, or not there, takes the accounts of its projects with it, as it does
/// its people: that the project is still there is not enough. One being deleted is there, and gives
/// what it gave.
#[test]
fn an_account_holds_nothing_where_its_organization_is_not_there() {
    let dev = project("acme", "dev");
    let (app, corp) = (account(&dev, 50), Owner::Organization(uid(1)));
    let ann = Who::User(User {
        owner: corp,
        provider_uid: uid(CORP),
        id: "ann".to_owned(),
        groups: Groups::NotStated,
        super_admin: false,
    });
    let mut w = world();
    w.grant(100, &dev, "viewer", to(&app));
    w.grant(101, &dev, "viewer", principal(CORP, "ann"));
    let at = OffsetDateTime::UNIX_EPOCH;
    let state = |state| Some(StateKey { uid: uid(1), state });
    for (organization, there) in [
        (state(State::Active), true),
        (state(State::Deleting(at)), true),
        (state(State::Gone(at)), false),
        (None, false),
    ] {
        w.nodes[0].2 = organization;
        for who in [who(&app), ann.clone()] {
            let allowed = w.allows(&who, READ, &dev);
            assert_eq!(allowed, there, "{who:?}, {organization:?}");
            let give = may_give(
                &Catalogue::predefined(),
                &w.facts(&dev),
                &who,
                &role("viewer"),
                scope(&dev),
            );
            assert_eq!(give == Ok(Give::Yes), there, "{who:?}, {organization:?}");
        }
        assert!(w.allows(&Who::Key, READ, &dev), "{organization:?}");
    }
}

/// S-R22 (Q677 a): a stored grant that names an account where none of its owner is granted roles
/// gives nothing, also where the account's own project is below, and is told to the log.
#[test]
fn a_misplaced_account_grant_gives_nothing() {
    let catalogue = Catalogue::predefined();
    let dev = account(&project("acme", "dev"), 50);
    let acme = account(&org("acme"), 51);
    let theirs = project("umbrella", "dev");
    for (a, on, asked) in [
        (&dev, org("acme"), project("acme", "dev")),
        (&dev, folder("acme", "eng"), project("acme", "dev")),
        (&dev, project("acme", "prod"), project("acme", "prod")),
        (&dev, theirs.clone(), theirs.clone()),
        (&acme, theirs.clone(), theirs),
        (&acme, Node::Platform {}, Node::Platform {}),
    ] {
        let mut w = world();
        w.grant(100, &on, most(&on), to(a));
        for p in Permission::ALL {
            assert!(!w.allows(&who(a), *p, &asked), "{p} on {asked}");
        }
        let facts = w.facts(&asked);
        let told = damaged(&catalogue, &facts).map(|(on, _, why)| (on, why));
        let told: Vec<_> = told.collect();
        assert_eq!(told, [(&on, NotApplied::MisplacedAccount)]);
    }
}

/// S-R7: an account made again under its name has another uid, and none of the first one's roles.
/// One whose owner was made again has none either, whatever a grant says.
#[test]
fn a_grant_to_an_account_made_again_does_not_apply() {
    let dev = project("acme", "dev");
    for owner in [org("acme"), dev.clone()] {
        let (first, again) = (account(&owner, 50), account(&owner, 51));
        let mut w = world();
        w.grant(100, &owner, "editor", to(&first));
        assert!(w.allows(&who(&first), WRITE, &dev));
        assert!(!w.allows(&who(&again), WRITE, &dev));

        let mut left_over = first.clone();
        for owner_uid in [None, Some(uid(9))] {
            left_over.owner_uid = owner_uid;
            assert!(!w.allows(&who(&left_over), WRITE, &dev), "{owner_uid:?}");
        }
        let object = w.nodes.iter_mut().find(|n| n.0 == owner).unwrap();
        object.2 = active(30);
        w.grant(101, &owner, "editor", to(&first));
        assert!(!w.allows(&who(&first), WRITE, &dev));
    }
}

/// S-R23: accounts of one name have each their own grants; not even the same uid makes one another.
/// Nor is an account ever a user or a group whose identifier is the account's name or uid.
#[test]
fn a_grant_to_one_account_gives_another_of_its_name_nothing() {
    let dev = project("acme", "dev");
    let owners = [Node::Platform {}, org("acme"), dev.clone()];
    for ids in [[50, 51, 52], [50, 50, 50]] {
        let accounts = owners.iter().zip(ids).map(|(o, id)| account(o, id));
        let accounts: Vec<_> = accounts.collect();
        for granted in &accounts[1..] {
            let mut w = world();
            w.grant(100, &dev, "editor", to(granted));
            for a in &accounts {
                assert_eq!(w.allows(&who(a), WRITE, &dev), a == granted, "{a:?}");
            }
            assert!(!w.allows(&ann(), WRITE, &dev));
        }
    }
    let app = account(&dev, CORP);
    let mut w = world();
    for (n, id) in [(100, "app".to_owned()), (102, app.uid.to_string())] {
        w.grant(n, &dev, "admin", principal(CORP, &id));
        w.grant(
            n + 1,
            &dev,
            "admin",
            principal(CORP, &format!("group:{id}")),
        );
    }
    assert!(!w.allows(&who(&app), READ, &dev));
}

/// Q658 a: a grant to a kind of principal that this version does not know, or whose account is not
/// as the server writes it, gives nobody anything, is told to the log, and stops no other grant.
#[test]
fn a_damaged_account_grant_is_passed_over_alone() {
    let catalogue = Catalogue::predefined();
    let (acme, dev) = (org("acme"), project("acme", "dev"));
    let (app, other) = (account(&acme, 50), account(&acme, 51));
    let mut w = world();
    w.grant(100, &acme, "admin", to(&app));
    w.grant(101, &acme, "editor", to(&other));
    w.grant(102, &acme, "viewer", principal(CORP, "ann"));
    let good = serde_json::to_value(&w.bindings[0]).unwrap();
    let nil = Uuid::nil().to_string();
    for (at, value) in [
        ("/kind", Some("workload")),
        ("/kind", None),
        ("/owner", None),
        ("/owner/kind", Some("folder")),
        ("/owner/org", None),
        ("/account", None),
        ("/account", Some("App")),
        ("/account_uid", None),
        ("/account_uid", Some(nil.as_str())),
        ("/until", Some("2027-01-01")),
    ] {
        let mut stored = good.clone();
        let (inside, field) = at.rsplit_once('/').unwrap();
        let to = stored.pointer_mut(&format!("/principal{inside}"));
        let to = to.unwrap().as_object_mut().unwrap();
        match value {
            Some(v) => to.insert(field.to_owned(), v.into()),
            None => to.remove(field),
        };
        let mut facts = w.facts(&dev);
        facts.chain[0].bindings[0].binding =
            serde_json::from_value::<torngat_iam::BindingRecord>(stored).ok();
        let allows = |who: &Who, p| {
            let got = decide(&catalogue, &facts, who, p, scope(&dev)).unwrap();
            matches!(got, Outcome::Allow { .. })
        };
        assert!(!allows(&who(&app), READ), "{at}: {value:?}");
        assert!(allows(&who(&other), WRITE), "{at}: {value:?}");
        assert!(allows(&ann(), READ), "{at}: {value:?}");
        let told = damaged(&catalogue, &facts).map(|(_, id, why)| (id.to_owned(), why));
        let told: Vec<_> = told.collect();
        assert_eq!(told, [(uid(100).to_string(), NotApplied::Unreadable)]);
    }
}

/// S-R8: the last grant of `admin` to a person or a group is the last administrator, however many
/// accounts hold `admin`. What makes nobody an administrator now does not count.
#[test]
fn an_account_is_not_the_last_administrator() {
    let catalogue = Catalogue::predefined();
    let (acme, dev) = (org("acme"), project("acme", "dev"));
    let last = |w: &World, on: &Node, id: u128| {
        let facts = w.facts(on);
        let on = facts.chain.last().unwrap();
        is_last_administrator(
            &catalogue,
            on,
            &facts.providers,
            |_| false,
            &uid(id).to_string(),
        )
    };
    let mut w = world();
    w.grant(100, &acme, "admin", to(&account(&acme, 50)));
    assert!(!last(&w, &acme, 100), "nobody administers it");
    w.grant(101, &acme, "admin", principal(CORP, "ann"));
    w.grant(102, &acme, "editor", principal(CORP, "bob"));
    // Of a provider that is gone, on an earlier object, and of a custom role of the name.
    w.grant(103, &acme, "admin", principal(11, "bob"));
    w.grant(104, &acme, "admin", principal(CORP, "bob"));
    w.bindings[4].node_uid = Some(uid(9));
    w.grant(105, &acme, "admin", principal(CORP, "bob"));
    w.bindings[5].role_owner = Some(torngat_api::iam::RoleOwner::Organization);
    w.bindings[5].role_uid = Some(uid(8));
    w.grant(106, &dev, "admin", principal(CORP, "bob"));
    for id in 100..107 {
        assert_eq!(last(&w, &acme, id), id == 101, "{id}");
    }
    assert!(!last(&w, &dev, 106), "a project has no such rule");
    w.grant(107, &acme, "admin", principal(CORP, "group:board"));
    assert!(!last(&w, &acme, 101) && !last(&w, &acme, 107));
    w.bindings.remove(1);
    assert!(last(&w, &acme, 107), "a group of people counts");
    w.providers[0].1.disabled = true;
    assert!(!last(&w, &acme, 107));
}

/// S-R22: who gives an account a role holds all of it there, a person or an account alike.
#[test]
fn a_project_admin_gives_an_account_no_more_than_they_hold() {
    let catalogue = Catalogue::predefined();
    let dev = project("acme", "dev");
    let app = account(&dev, 50);
    let mut w = world();
    w.grant(100, &dev, "admin", principal(CORP, "ann"));
    w.grant(101, &dev, "viewer", to(&app));
    let give = |who: &Who, r: &str, on: &Node| {
        may_give(&catalogue, &w.facts(on), who, &role(r), scope(on)).unwrap()
    };
    let refused = |g| matches!(g, Give::NotHeld(Some(_)));
    for r in ["viewer", "editor", "admin"] {
        assert_eq!(give(&ann(), r, &dev), Give::Yes, "{r}");
        for elsewhere in [org("acme"), project("acme", "prod")] {
            assert!(refused(give(&ann(), r, &elsewhere)), "{r}");
        }
    }
    assert_eq!(give(&who(&app), "viewer", &dev), Give::Yes);
    assert!(refused(give(&who(&app), "editor", &dev)));
}

/// Q714 a: an account that is `admin` adds no key to an account, and no role would let it. So it gives
/// `admin` to nobody, and any role without that permission as before. A person is not held to it.
#[test]
fn an_account_adds_no_key_and_gives_no_role_that_does() {
    let catalogue = Catalogue::predefined();
    let acme = org("acme");
    let app = who(&account(&acme, 50));
    let mut w = world();
    w.grant(100, &acme, "admin", to(&account(&acme, 50)));
    w.grant(101, &acme, "admin", principal(CORP, "ann"));
    let add_key = Permission::IamServiceAccountKeysCreate;
    for on in [&acme, &project("acme", "dev")] {
        let ask = |who| w.ask(who, add_key, on).unwrap();
        assert_eq!(
            ask(&app),
            Outcome::Deny {
                held_by: vec![],
                rules: vec![],
                missing_tags: Default::default(),
            },
            "{on}"
        );
        assert!(matches!(ask(&ann()), Outcome::Allow { .. }), "{on}");
        assert!(w.allows(&app, Permission::IamServiceAccountsCreate, on));
        let give = |who: &Who, r: &str| {
            may_give(&catalogue, &w.facts(on), who, &role(r), scope(on)).unwrap()
        };
        assert_eq!(give(&app, "admin"), Give::NotHeld(Some(add_key)), "{on}");
        assert_eq!(give(&ann(), "admin"), Give::Yes, "{on}");
        for r in ["viewer", "editor", "auditor"] {
            assert_eq!(give(&app, r), Give::Yes, "{r} on {on}");
        }
    }
}

/// S-R25: a stored grant of the key role to an account gives nothing, neither the keys nor the read of
/// the accounts, and is told to the log. A person has the role on the organization. On a project it
/// gives nothing: no project has accounts of its own yet. An account that is `admin` gives the role
/// to nobody, as it lacks a permission of it; a person who is `admin` does.
#[test]
fn a_key_role_grant_to_an_account_gives_nothing() {
    let catalogue = Catalogue::predefined();
    let (acme, dev) = (org("acme"), project("acme", "dev"));
    let (app, boss) = (account(&acme, 50), account(&acme, 51));
    let of_role = &catalogue.role(&role(ACCOUNT_KEY_ROLE)).unwrap().permissions;
    let mut w = world();
    w.grant(100, &acme, ACCOUNT_KEY_ROLE, to(&app));
    w.grant(101, &acme, ACCOUNT_KEY_ROLE, principal(CORP, "ann"));
    w.grant(102, &dev, ACCOUNT_KEY_ROLE, principal(CORP, "bob"));
    w.grant(103, &acme, "admin", to(&boss));
    w.grant(104, &acme, "admin", principal(CORP, "ada"));
    let person = |id: &str| {
        Who::User(User {
            owner: Owner::Organization(uid(1)),
            provider_uid: uid(CORP),
            id: id.to_owned(),
            groups: Groups::NotStated,
            super_admin: false,
        })
    };
    for p in Permission::ALL {
        assert!(!w.allows(&who(&app), *p, &acme), "{p}");
        assert!(!w.allows(&person("bob"), *p, &dev), "{p}");
        let held = of_role.contains(p);
        assert_eq!(w.allows(&person("ann"), *p, &acme), held, "{p}");
    }
    let facts = w.facts(&dev);
    let told: Vec<_> = damaged(&catalogue, &facts)
        .map(|(on, _, why)| (on, why))
        .collect();
    assert_eq!(told, [(&acme, NotApplied::MisplacedAccount)]);
    let give = |who: &Who| {
        let key_role = role(ACCOUNT_KEY_ROLE);
        may_give(&catalogue, &w.facts(&acme), who, &key_role, scope(&acme)).unwrap()
    };
    let add_key = Permission::IamServiceAccountKeysCreate;
    assert_eq!(give(&who(&boss)), Give::NotHeld(Some(add_key)));
    assert_eq!(give(&person("ada")), Give::Yes);
}

/// An account that is refused is told of no role that it can never hold; a person is told of it.
#[test]
fn a_refused_account_is_not_told_of_the_key_role() {
    let (w, acme) = (world(), org("acme"));
    let app = who(&account(&acme, 50));
    let told = |who: &Who, p| match w.ask(who, p, &acme) {
        Ok(Outcome::Deny { held_by, .. }) => held_by,
        other => panic!("{other:?}"),
    };
    let key_role = role(ACCOUNT_KEY_ROLE);
    for p in [
        Permission::IamServiceAccountsList,
        Permission::IamServiceAccountsGet,
        Permission::IamServiceAccountKeysDelete,
    ] {
        let mut to_ann = told(&ann(), p);
        assert!(to_ann.contains(&key_role), "{p}: {to_ann:?}");
        to_ann.retain(|r| *r != key_role);
        assert_eq!(told(&app, p), to_ann, "{p}");
        assert!(to_ann.contains(&role("admin")), "{p}");
    }
}

/// A refusal is the same for each account of a name, for a person and whatever is granted, and
/// names custom roles to a person of the organization only.
#[test]
fn a_refusal_tells_an_account_nothing_of_another() {
    let maker = custom("maker", CustomOwner::Organization(name("acme")), WRITE);
    let catalogue = Catalogue::predefined().with([maker]).unwrap();
    let dev = project("acme", "dev");
    let mut w = world();
    let refusal = w.ask(&ann(), WRITE, &dev);
    assert!(matches!(refusal, Ok(Outcome::Deny { .. })));
    w.grant(100, &dev, "admin", to(&account(&dev, 60)));
    let facts = w.facts(&dev);
    let named = |who: &Who| custom_roles_for(&catalogue, &facts, who, WRITE, scope(&dev));
    assert_eq!(named(&ann()), [role("maker")]);
    for owner in [Node::Platform {}, org("acme"), dev.clone(), org("umbrella")] {
        let app = who(&account(&owner, 50));
        assert_eq!(w.ask(&app, WRITE, &dev), refusal, "{owner}");
        assert_eq!(named(&app), [], "{owner}");
    }
}

/// An account is given a custom role as a person is: what the role holds, and none of what is an
/// administrator key's alone.
#[test]
fn an_account_holds_what_its_custom_role_does_and_nothing_of_the_key_s() {
    let nodes = Permission::PlatformNodesGet;
    let reader = custom("node-reader", CustomOwner::Platform, nodes);
    let catalogue = Catalogue::predefined().with([reader]).unwrap();
    let on = Node::Platform {};
    let app = account(&on, 50);
    let mut w = world();
    w.grant(100, &on, "node-reader", to(&app));
    let granted = &mut w.bindings[0];
    (granted.role_owner, granted.role_uid) = (Some(RoleOwner::Platform), Some(uid(70)));
    let ask = |p| decide(&catalogue, &w.facts(&on), &who(&app), p, scope(&on)).unwrap();
    assert!(matches!(ask(nodes), Outcome::Allow { .. }));
    for p in KEY_ONLY {
        assert!(matches!(ask(p), Outcome::Deny { .. }), "{p}");
    }
}

/// What is stored on a node where an account is nobody is not looked at for it: a refusal, as for
/// anyone else who is nobody there, and not an error that tells of too many grants.
#[test]
fn an_account_is_refused_before_another_s_grants_are_counted() {
    let theirs = project("umbrella", "dev");
    let mut w = world();
    for id in 0..=MAX_ROLE_BINDINGS_PER_NODE as u128 {
        w.grant(100 + id, &theirs, "viewer", principal(CORP, "bob"));
    }
    let acme = account(&org("acme"), 50);
    let refused = w.ask(&who(&acme), READ, &theirs);
    assert!(matches!(refused, Ok(Outcome::Deny { .. })), "{refused:?}");
    let own = account(&theirs, 51);
    let too_many = Err(Undecided::TooManyBindings(theirs.clone()));
    assert_eq!(w.ask(&who(&own), READ, &theirs), too_many);
}

/// An account has no provider: its grant stands whatever the organization's are.
#[test]
fn an_account_s_grant_needs_no_provider() {
    let acme = org("acme");
    let mut w = world();
    w.grant(100, &acme, "viewer", to(&account(&acme, 50)));
    let on = &w.facts(&acme).chain[0];
    let why = standing(&Catalogue::predefined(), on, &[], &[], &on.bindings[0]);
    assert_eq!(why, None);
}

/// F7, F11, F12: a suspension refuses each change to whoever may make it, the administrator's key and a
/// service account too, and nothing that only reads. Only they are told of it: for anyone else,
/// and for a caller of another organization, every answer is what it was before.
#[test]
fn a_suspension_holds_for_every_caller() {
    let (acme, dev) = (org("acme"), project("acme", "dev"));
    let app = account(&dev, 50);
    let mut w = world();
    w.grant(100, &acme, "admin", principal(CORP, "ann"));
    w.grant(101, &acme, "viewer", principal(CORP, "bob"));
    w.grant(102, &dev, "admin", to(&app));
    let person = |id: &str, home| {
        Who::User(User {
            owner: Owner::Organization(uid(home)),
            provider_uid: uid(CORP),
            id: id.to_owned(),
            groups: Groups::Stated(Vec::new()),
            super_admin: false,
        })
    };
    // Of `umbrella`, with the identifier that `acme` has as its administrator.
    let stranger = person("ann", 5);
    let callers = [Who::Key, ann(), person("bob", 1), who(&app), stranger];
    let mut told = [0; 5];
    for (i, caller) in callers.iter().enumerate() {
        for (p, on) in Permission::ALL.iter().flat_map(|p| [(p, &acme), (p, &dev)]) {
            let mut facts = w.facts(on);
            let ask =
                |facts: &Facts| decide(&Catalogue::predefined(), facts, caller, *p, scope(on));
            let before = ask(&facts).unwrap();
            facts.suspended = Suspended::Whole;
            let after = ask(&facts).unwrap();
            let may = matches!(before, Outcome::Allow { .. });
            if may && p.under_a_suspension() != UnderSuspension::Stays {
                assert_eq!(after, Outcome::Suspended, "{caller:?} {p} on {on}");
                told[i] += 1;
            } else {
                assert_eq!(after, before, "{caller:?} {p} on {on}");
            }
            // One that allows deletes lets those through, to whom may make them, and nothing else.
            facts.suspended = Suspended::ExceptDeletes;
            let a_delete = p.under_a_suspension() == UnderSuspension::RefusedUnlessDeletes;
            let but_deletes = ask(&facts).unwrap();
            let want = if a_delete { &before } else { &after };
            assert_eq!(&but_deletes, want, "{caller:?} {p} on {on}");
        }
    }
    let [key, admin, viewer, account, stranger] = told;
    assert!(key > admin && admin > account && account > 5, "{told:?}");
    assert_eq!((viewer, stranger), (0, 0));
}

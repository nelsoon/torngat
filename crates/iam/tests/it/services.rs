//! A service account of one organization that acts as one of another, case by case: one vendor,
//! `partner`, whose one program works for two customers. What it has in every case of a small world is in
//! `small_world.rs`.

use torngat_api::deny::{DenyPrincipal, ExternalOrganization, NewDenyRuleSpec, PermissionSet};
use torngat_api::iam::{AccountOwner, AccountRef, Node, Principal as Grantee};
use torngat_iam::{
    Account, ActingFor, Catalogue, DenyRuleRecord, Format, Give, Outcome, Permission, Provider,
    StoredDenyRule, Suspended, WITHHELD_FROM_ACCOUNTS, Who, belongs, decide, is_guest,
    is_last_administrator, may_give,
};

use crate::world::{World, active, name, org, outsider, principal, project, role, scope, uid};

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;
const DELETE: Permission = Permission::ComputeInstancesDelete;

const PARTNER: (&str, u128) = ("partner", 2);
/// The provider of `acme`, and that of `partner`.
const CORP: u128 = 10;
const THEIRS: u128 = 20;
/// The vendor's program, and the account that each customer has it act as.
const PROG: u128 = 40;
const APP: u128 = 41;
const ROBOT: u128 = 42;

/// `acme` with the project `web`, and `other`, the customers of `partner`.
fn world() -> World {
    let provider = |of: &str, id| {
        let provider = Provider {
            uid: uid(id),
            disabled: false,
        };
        (org(of), provider)
    };
    World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (org("partner"), None, active(2)),
            (org("other"), None, active(3)),
            (project("acme", "web"), None, active(4)),
        ],
        providers: vec![provider("acme", CORP), provider("partner", THEIRS)],
        agreed: ["acme", "other"].map(|to| (org("partner"), org(to))).into(),
        ..World::default()
    }
}

/// The service account of `owner`, an organization or a project whose uid is `owner_uid`.
fn account(owner: &Node, owner_uid: u128, id: u128) -> Account {
    let owner = match owner.clone() {
        Node::Organization { org } => AccountOwner::Organization { org },
        Node::Project { org, project } => AccountOwner::Project { org, project },
        Node::Platform {} | Node::Folder { .. } => unreachable!(),
    };
    Account {
        owner,
        owner_uid: Some(uid(owner_uid)),
        name: name("app"),
        uid: uid(id),
        acting_for: None,
    }
}

fn app() -> Account {
    account(&org("acme"), 1, APP)
}

fn robot() -> Account {
    account(&org("other"), 3, ROBOT)
}

/// The vendor's program as `account`.
fn prog_as(account: Account) -> Who {
    let by = ActingFor {
        organization: name("partner"),
        organization_uid: uid(2),
        account: name("prog"),
        account_uid: uid(PROG),
    };
    Who::Account(Account {
        acting_for: Some(by),
        ..account
    })
}

fn reference(account: &Account) -> AccountRef {
    AccountRef {
        owner: account.owner.clone(),
        account: account.name.clone(),
        account_uid: Some(account.uid),
    }
}

fn to(account: &Account) -> Grantee {
    Grantee::ServiceAccount(reference(account))
}

fn everywhere() -> Vec<Node> {
    let nodes = world().nodes.into_iter().map(|n| n.0);
    nodes.chain([Node::Platform {}]).collect()
}

/// It has what the account has as which it acts, whatever the role, and nothing anywhere else: not in the
/// other customer's organization, where it acts as another account, nor in its own.
#[test]
fn a_service_has_what_the_account_has_that_it_acts_as() {
    let catalogue = Catalogue::predefined();
    for r in ["viewer", "editor", "admin", "auditor"] {
        let mut w = world();
        w.grant(100, &org("acme"), r, to(&app()));
        w.grant(101, &org("other"), "viewer", to(&robot()));
        let of = |r| &catalogue.role(&role(r)).unwrap().permissions;
        for p in Permission::ALL {
            let is_held = |r| of(r).contains(p) && !WITHHELD_FROM_ACCOUNTS.contains(p);
            for asked in everywhere() {
                let in_acme = [org("acme"), project("acme", "web")].contains(&asked);
                let for_acme = w.allows(&prog_as(app()), *p, &asked);
                assert_eq!(for_acme, in_acme && is_held(r), "{r}: {p} on {asked}");
                assert_eq!(for_acme, w.allows(&Who::Account(app()), *p, &asked));
                let for_other = w.allows(&prog_as(robot()), *p, &asked);
                assert_eq!(for_other, asked == org("other") && is_held("viewer"));
            }
        }
    }
}

/// No role names the program itself: one in a customer's organization that did, by its own uid, or one for
/// the vendor's people, gives it nothing.
#[test]
fn a_role_for_the_service_itself_gives_it_nothing() {
    let prog = account(&org("partner"), 2, PROG);
    let mut w = world();
    w.grant(100, &org("acme"), "admin", to(&prog));
    let theirs = outsider(PARTNER, THEIRS, "prog");
    w.grant(101, &org("acme"), "admin", theirs);
    w.grant(102, &org("partner"), "admin", to(&prog));
    for asked in everywhere() {
        for p in [READ, WRITE] {
            assert!(!w.allows(&prog_as(app()), p, &asked), "{p} on {asked}");
        }
    }
    // Nor is the program anybody at a customer's as what it is at home.
    assert!(!w.allows(&Who::Account(prog), READ, &org("acme")));
}

/// Without the agreement of the two organizations it is nobody, also where the account has every role; so
/// when the other one is deleted, or another one is told to have come.
#[test]
fn a_service_is_nobody_once_the_organizations_do_not_agree() {
    let acme = org("acme");
    let granted = || {
        let mut w = world();
        w.grant(100, &acme, "admin", to(&app()));
        w
    };
    assert!(granted().allows(&prog_as(app()), READ, &acme));

    let mut ended = granted();
    ended.agreed.retain(|(_, to)| *to != acme);
    let mut the_reverse = granted();
    the_reverse.agreed = vec![(acme.clone(), org("partner"))];
    let mut deleted = granted();
    deleted.nodes[1].2 = None;
    let mut made_again = granted();
    made_again.nodes[1].2 = active(9);
    for w in [ended, the_reverse, deleted, made_again] {
        for p in Permission::ALL {
            assert!(!w.allows(&prog_as(app()), *p, &acme), "{p}");
        }
        assert!(w.allows(&Who::Account(app()), READ, &acme));
        assert_eq!(
            is_guest(&w.facts(&acme), &prog_as(app()), scope(&acme)),
            Ok(false)
        );
    }

    // A provider vouches for people: one that its organization stopped changes nothing for a service.
    let mut stopped = granted();
    stopped.providers[1].1.disabled = true;
    assert!(stopped.allows(&prog_as(app()), WRITE, &acme));
    assert_eq!(
        is_guest(&stopped.facts(&acme), &prog_as(app()), scope(&acme)),
        Ok(true)
    );

    // The agreement alone does not do: the account is to be this organization's own, as it is now.
    let w = granted();
    let before = account(&acme, 9, APP);
    for account in [before, account(&org("other"), 3, APP)] {
        assert!(!w.allows(&prog_as(account), READ, &acme));
    }
    // Nobody comes from where they are.
    let mut own = app();
    own.acting_for = Some(ActingFor {
        organization: name("acme"),
        organization_uid: uid(1),
        account: name("prog"),
        account_uid: uid(PROG),
    });
    assert!(!w.allows(&Who::Account(own), READ, &acme));
}

/// Of an account of a project it has what that one has: in the project, and not above it.
#[test]
fn a_service_as_an_account_of_a_project_stays_in_the_project() {
    let web = project("acme", "web");
    let its = account(&web, 4, APP);
    let mut w = world();
    w.grant(100, &web, "editor", to(&its));
    w.grant(101, &org("acme"), "editor", to(&its));
    assert!(w.allows(&prog_as(its.clone()), WRITE, &web));
    assert!(!w.allows(&prog_as(its), READ, &org("acme")));
}

/// Who a deny rule is about, and whom an exception lets through: the plan's table, row by row. The class
/// `service_accounts` in an exception is the organization's own alone, as `users` is.
#[test]
fn a_deny_rule_knows_a_service_by_where_it_is_from() {
    let outside = |org: &str, id| {
        DenyPrincipal::External(ExternalOrganization {
            organization: name(org),
            organization_uid: Some(uid(id)),
        })
    };
    // No rule names the service's own account: one of another organization is refused in a rule.
    let ann = |who| match who {
        Grantee::User(who) => DenyPrincipal::User(who),
        Grantee::Group(who) => DenyPrincipal::Group(who),
        Grantee::ServiceAccount(_) | Grantee::PlatformSupport {} => unreachable!(),
    };
    let rows = [
        // Who is named; is a service denied, is it let through; and the same for the account itself.
        (DenyPrincipal::All {}, (true, None), (true, None)),
        (
            DenyPrincipal::ServiceAccount(reference(&app())),
            (true, Some(true)),
            (true, Some(true)),
        ),
        (
            DenyPrincipal::ServiceAccounts {},
            (true, Some(false)),
            (true, Some(true)),
        ),
        (
            outside("partner", 2),
            (true, Some(true)),
            (false, Some(false)),
        ),
        (
            outside("partner", 9),
            (false, Some(false)),
            (false, Some(false)),
        ),
        (
            outside("other", 3),
            (false, Some(false)),
            (false, Some(false)),
        ),
        (
            DenyPrincipal::Users {},
            (false, Some(false)),
            (false, Some(false)),
        ),
        (
            ann(outsider(PARTNER, THEIRS, "app")),
            (false, Some(false)),
            (false, Some(false)),
        ),
        (
            ann(outsider(PARTNER, THEIRS, "group:app")),
            (false, Some(false)),
            (false, Some(false)),
        ),
    ];
    let acme = org("acme");
    let mut w = world();
    w.grant(100, &acme, "admin", to(&app()));
    let mut is_denied = |who: &Who, about: DenyPrincipal, except: Option<DenyPrincipal>| {
        let record = DenyRuleRecord {
            v: Format,
            uid: uid(800),
            name: name("rule"),
            node: acme.clone(),
            node_uid: uid(1),
            spec: NewDenyRuleSpec {
                principals: vec![about],
                except: except.into_iter().collect(),
                permissions: vec![],
                sets: vec![PermissionSet::Changes],
                condition: None,
            },
            create_time: time::OffsetDateTime::UNIX_EPOCH,
            created_by: "laptop".to_owned(),
            condition: None,
        };
        let rule = StoredDenyRule::decode("rule", &record.encode().unwrap());
        assert!(rule.rule.is_ok());
        w.rules = vec![rule];
        assert!(w.allows(who, READ, &acme));
        !w.allows(who, WRITE, &acme)
    };
    let service = prog_as(app());
    let itself = Who::Account(app());
    for (named, of_service, of_itself) in rows {
        for (who, (denied, let_through)) in [(&service, of_service), (&itself, of_itself)] {
            let about = is_denied(who, named.clone(), None);
            assert_eq!(about, denied, "about {named:?}: {who:?}");
            if let Some(let_through) = let_through {
                let but = is_denied(who, DenyPrincipal::All {}, Some(named.clone()));
                assert_eq!(!but, let_through, "all but {named:?}: {who:?}");
            }
        }
    }
}

/// A suspension of either organization holds it, whichever refuses more; the other customer's does not, and the
/// account itself is held by its own organization's alone.
#[test]
fn a_suspension_of_either_organization_holds_a_service() {
    use Suspended::{ExceptDeletes, No, Whole};
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &org("acme"), "admin", to(&app()));
    let catalogue = Catalogue::predefined();
    for (here, theirs, create, delete) in [
        (No, No, true, true),
        (No, ExceptDeletes, false, true),
        (No, Whole, false, false),
        (ExceptDeletes, No, false, true),
        (ExceptDeletes, Whole, false, false),
        (Whole, No, false, false),
    ] {
        let mut facts = w.facts(&web);
        facts.suspended = here;
        facts.outside[0].suspended = theirs;
        let ask = |who: &Who, p| decide(&catalogue, &facts, who, p, scope(&web)).unwrap();
        for (p, goes_on) in [(READ, true), (WRITE, create), (DELETE, delete)] {
            let got = ask(&prog_as(app()), p);
            let told = format!("{p}, {here:?} here and {theirs:?} there: {got:?}");
            match goes_on {
                true => assert!(matches!(got, Outcome::Allow { .. }), "{told}"),
                false => assert_eq!(got, Outcome::Suspended, "{told}"),
            }
        }
        let own = ask(&Who::Account(app()), WRITE);
        assert_eq!(matches!(own, Outcome::Allow { .. }), here == No);
    }
}

/// It is not of the organization: what is there for the organization's own without a permission is not for
/// it. It is a guest there, and nowhere else.
#[test]
fn a_service_is_a_guest_and_does_not_belong() {
    let w = world();
    let of = |on: &Node, who: &Who| {
        let facts = w.facts(on);
        let belongs = belongs(&facts, who, scope(on)).unwrap();
        (belongs, is_guest(&facts, who, scope(on)).unwrap())
    };
    for on in [org("acme"), project("acme", "web")] {
        assert_eq!(of(&on, &prog_as(app())), (false, true));
        assert_eq!(of(&on, &Who::Account(app())), (true, false));
        assert_eq!(of(&on, &Who::Key), (true, false));
    }
    assert_eq!(of(&org("partner"), &prog_as(app())), (false, false));
}

/// It gives the roles that the account holds, and never `admin`, as no account does; and it is no
/// administrator that an organization could be left with.
#[test]
fn a_service_gives_what_its_account_may_and_is_never_the_last_administrator() {
    let catalogue = Catalogue::predefined();
    let acme = org("acme");
    let mut w = world();
    let give = |w: &World, r: &str| {
        let facts = w.facts(&acme);
        may_give(&catalogue, &facts, &prog_as(app()), &role(r), scope(&acme)).unwrap()
    };
    w.grant(100, &acme, "editor", to(&app()));
    assert_eq!(give(&w, "editor"), Give::Yes);
    assert!(matches!(give(&w, "admin"), Give::NotHeld(Some(_))));
    w.grant(101, &acme, "admin", to(&app()));
    assert!(matches!(give(&w, "admin"), Give::NotHeld(Some(_))));
    w.agreed.clear();
    assert!(matches!(give(&w, "editor"), Give::NotHeld(Some(_))));

    w.grant(102, &acme, "admin", principal(CORP, "ann"));
    let facts = w.facts(&acme);
    let last = |id: u128| {
        let id = uid(id).to_string();
        is_last_administrator(
            &catalogue,
            &facts.chain[0],
            &facts.providers,
            |_| false,
            &id,
        )
    };
    assert!(last(102) && !last(101));
}

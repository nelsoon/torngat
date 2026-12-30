//! The platform's support in a customer's organization (#552): what an access that the organization
//! approved gives it, and nothing by the administrator's key that it comes with.

use torngat_api::deny::DenyPrincipal;
use torngat_api::iam::{Node, NotApplied, Origin, Principal as Grantee};
use torngat_api::identity::Groups;
use torngat_iam::{
    Answer, Catalogue, Suspended, Give, Gives, Outcome, Owner, Permission, Principal as Caller,
    Provider, Reach, StoredDenyRule, Undecided, User, Who, belongs, decide, first_lacking,
    is_guest, may_give, may_give_this, standing,
};
use torngat_pki::admin::AdminFingerprint;

use crate::guests::rule;
use crate::world::{World, active, condition, name, org, principal, project, role, scope, uid};

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;
const DELETE: Permission = Permission::ComputeInstancesDelete;

const CORP: u128 = 10;

/// `acme` with the projects `web` and `db`; and `other`, with one of its own.
fn world() -> World {
    let corp = Provider {
        uid: uid(CORP),
        disabled: false,
    };
    World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (org("other"), None, active(2)),
            (project("acme", "web"), None, active(3)),
            (project("acme", "db"), None, active(4)),
            (project("other", "web"), None, active(5)),
        ],
        providers: vec![(org("acme"), corp)],
        ..World::default()
    }
}

fn support() -> Grantee {
    Grantee::PlatformSupport {}
}

fn everywhere() -> Vec<Node> {
    let nodes = world().nodes.into_iter().map(|n| n.0);
    nodes.chain([Node::Platform {}]).collect()
}

fn ann() -> Who {
    Who::User(User {
        owner: Owner::Organization(uid(1)),
        provider_uid: uid(CORP),
        id: "ann".to_owned(),
        groups: Groups::Stated(vec!["ops".to_owned()]),
        super_admin: false,
    })
}

/// It has the role that was approved, from where it is down, and nothing beside it, above it, in another
/// organization or on the platform.
#[test]
fn support_has_what_was_approved_and_nothing_else() {
    let catalogue = Catalogue::predefined();
    let (acme, web) = (org("acme"), project("acme", "web"));
    for (on, below) in [
        (
            &acme,
            &[acme.clone(), web.clone(), project("acme", "db")][..],
        ),
        (&web, std::slice::from_ref(&web)),
    ] {
        for r in ["viewer", "editor"] {
            let mut w = world();
            w.grant(100, on, r, support());
            let holds = &catalogue.role(&role(r)).unwrap().permissions;
            for p in Permission::ALL {
                for asked in everywhere() {
                    let want = below.contains(&asked) && holds.contains(p);
                    let got = w.allows(&Who::Support, *p, &asked);
                    assert_eq!(got, want, "{r} on {on}: {p} on {asked}");
                }
            }
        }
    }
    // The key that it comes with gives nothing.
    let of_a_key = Who::from(&Caller::Support {
        name: name("alice"),
        fingerprint: AdminFingerprint([7; 32]),
    });
    assert_eq!(of_a_key, Who::Support);
    for p in Permission::ALL {
        for asked in everywhere() {
            assert!(!world().allows(&of_a_key, *p, &asked), "{p} on {asked}");
        }
    }
}

/// What names somebody else is not for support, nor the reverse.
#[test]
fn a_role_for_support_is_nobody_else_s() {
    let web = project("acme", "web");
    for (to, for_support) in [
        (support(), true),
        (principal(CORP, "ann"), false),
        (principal(CORP, "group:ops"), false),
    ] {
        let mut w = world();
        w.grant(100, &web, "editor", to.clone());
        assert_eq!(w.allows(&Who::Support, WRITE, &web), for_support, "{to:?}");
        assert_eq!(w.allows(&ann(), WRITE, &web), !for_support, "{to:?}");
    }
}

/// It belongs to no organization, and is no guest of one, whatever was approved.
#[test]
fn support_belongs_nowhere() {
    let mut w = world();
    for of in ["acme", "other"] {
        w.grant(100, &org(of), "editor", support());
    }
    for on in everywhere() {
        let facts = w.facts(&on);
        assert_eq!(
            belongs(&facts, &Who::Support, scope(&on)),
            Ok(false),
            "{on}"
        );
        assert_eq!(
            is_guest(&facts, &Who::Support, scope(&on)),
            Ok(false),
            "{on}"
        );
    }
}

/// It gives nobody a role, not even the one that it has for good.
#[test]
fn support_gives_no_role() {
    let catalogue = Catalogue::predefined();
    let acme = org("acme");
    let mut w = world();
    w.grant(100, &acme, "editor", support());
    let facts = w.facts(&acme);
    for r in ["viewer", "editor", "admin", "auditor"] {
        let asked = may_give(&catalogue, &facts, &Who::Support, &role(r), scope(&acme));
        assert!(
            matches!(asked, Ok(Give::NotHeld(Some(_)))),
            "{r}: {asked:?}"
        );
    }
    let read = [READ].into();
    let lacks = |who| first_lacking(&catalogue, &facts, who, &read, scope(&acme));
    assert_eq!(lacks(&Who::Support), Ok(Some(READ)));
    // A person who has the same gives it.
    let mut w = world();
    w.grant(100, &acme, "editor", principal(CORP, "ann"));
    let facts = w.facts(&acme);
    let asked = may_give(&catalogue, &facts, &ann(), &role("viewer"), scope(&acme));
    assert_eq!(asked, Ok(Give::Yes));
}

/// Its role binding is an approval's, and what an approval gives is given to others until its end: not by it,
/// as a role, as permissions of a new one, or by a move.
#[test]
fn support_gives_nothing_by_its_approval() {
    let catalogue = Catalogue::predefined();
    let acme = org("acme");
    let until = condition("until noon");
    let gives = |who: &Who, to: Grantee, gives: &Gives| {
        let mut w = world();
        w.grant(100, &acme, "editor", to);
        let given = &mut w.bindings[0];
        (given.origin, given.request) = (Origin::Approval, Some(uid(100)));
        given.condition = Some(until.clone());
        let mut facts = w.facts(&acme);
        facts.answers.insert(until.formula.clone(), Answer::True);
        may_give_this(&catalogue, &facts, who, READ, gives, scope(&acme)).unwrap()
    };
    for reach in [Reach::Others, Reach::Giver, Reach::StoredRole] {
        for given in [
            Gives::Role(role("viewer"), None, reach),
            Gives::Permissions([READ].into(), reach),
        ] {
            let by_support = gives(&Who::Support, support(), &given);
            assert!(
                matches!(by_support, Give::NotHeld(Some(_))),
                "{given:?}: {by_support:?}"
            );
            // A person who has the same by an approval gives it to others.
            let by_ann = gives(&ann(), principal(CORP, "ann"), &given);
            assert_eq!(by_ann == Give::Yes, reach == Reach::Others, "{given:?}");
        }
    }
    let moves = gives(&Who::Support, support(), &Gives::Place);
    assert_eq!(moves, Give::OnlyForATime(READ, Reach::Place));
}

/// It ends when the condition of its role binding does, and has nothing where that cannot be said.
#[test]
fn support_ends_with_its_condition() {
    let catalogue = Catalogue::predefined();
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "editor", support());
    let until = condition("until noon");
    w.bindings[0].condition = Some(until.clone());
    let ask = |answer| {
        let mut facts = w.facts(&web);
        facts.answers.insert(until.formula.clone(), answer);
        decide(&catalogue, &facts, &Who::Support, WRITE, scope(&web))
    };
    assert!(matches!(ask(Answer::True), Ok(Outcome::Allow { .. })));
    assert!(matches!(ask(Answer::False), Ok(Outcome::Deny { .. })));
    let unanswered = w.ask(&Who::Support, WRITE, &web);
    assert_eq!(unanswered, Err(Undecided::NoAnswer));
}

/// A suspension holds it as everybody there.
#[test]
fn a_suspension_holds_support() {
    let catalogue = Catalogue::predefined();
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "editor", support());
    for (suspended, held) in [
        (Suspended::No, [false, false, false]),
        (Suspended::ExceptDeletes, [false, true, false]),
        (Suspended::Whole, [false, true, true]),
    ] {
        let mut facts = w.facts(&web);
        facts.suspended = suspended;
        for (p, held) in [READ, WRITE, DELETE].into_iter().zip(held) {
            let got = decide(&catalogue, &facts, &Who::Support, p, scope(&web)).unwrap();
            assert_eq!(
                !matches!(got, Outcome::Allow { .. }),
                held,
                "{suspended:?}: {p}"
            );
        }
    }
}

/// The organization's deny rules are not about it, those for everybody neither, nor one that cannot be
/// read: what it has, it was approved, and is ended by a revocation.
#[test]
fn no_deny_rule_is_about_support() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "editor", support());
    w.grant(101, &web, "editor", principal(CORP, "ann"));
    w.rules = vec![rule(&[DenyPrincipal::All {}], &[])];
    assert!(w.rules[0].rule.is_ok());
    assert!(!w.allows(&ann(), WRITE, &web));
    assert!(w.allows(&Who::Support, WRITE, &web));
    w.rules = vec![StoredDenyRule::decode("r", b"cut off")];
    let undecided = w.ask(&ann(), WRITE, &web);
    assert_eq!(undecided, Err(Undecided::UnreadableDenyRule));
    assert!(w.allows(&Who::Support, WRITE, &web));
}

/// The list of role bindings says of it that it counts, without a provider that vouches for it, and that it
/// does not when it is of an object that was there before.
#[test]
fn support_s_role_binding_is_shown_as_it_counts() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "viewer", support());
    let counts = |w: &World| {
        let mut facts = w.facts(&web);
        facts.providers.clear();
        let on = facts.chain.last().unwrap();
        let catalogue = Catalogue::predefined();
        standing(&catalogue, on, &[], &[], &on.bindings[0])
    };
    assert_eq!(counts(&w), None);
    w.nodes[2].2 = active(33);
    assert_eq!(counts(&w), Some(NotApplied::AnotherIncarnation));
    assert!(!w.allows(&Who::Support, READ, &web));
}

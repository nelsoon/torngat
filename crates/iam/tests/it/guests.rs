//! People of one organization in another that lets them in, case by case. What they have in every case
//! of a small world is in `small_world.rs`, and in random ones in `model.rs`.

use std::collections::BTreeSet;

use torngat_api::deny::{DenyPrincipal, ExternalOrganization, NewDenyRuleSpec, PermissionSet};
use torngat_api::iam::{Node, NotApplied, Principal as Grantee};
use torngat_api::identity::Groups;
use torngat_api::tenancy::State;
use torngat_iam::{
    Account, Answer, Catalogue, DenyRuleRecord, Format, Give, Outcome, Owner, Permission, Provider,
    StoredDenyRule, Suspended, Undecided, User, Who, belongs, damaged, decide, is_guest,
    is_last_administrator, may_give, standing,
};

use crate::world::{
    World, active, condition, name, org, outsider, principal, project, role, scope, stored, uid,
};

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;
const DELETE: Permission = Permission::ComputeInstancesDelete;

/// The providers of `acme`, of `partner` and of `other`.
const CORP: u128 = 10;
const THEIRS: u128 = 20;
const OTHER: u128 = 30;

const PARTNER: (&str, u128) = ("partner", 2);

/// `acme` with the projects `web` and `db`, which lets in the people of `partner`; and `other`.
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
            (project("acme", "db"), None, active(5)),
        ],
        providers: vec![
            provider("acme", CORP),
            provider("partner", THEIRS),
            provider("other", OTHER),
        ],
        agreed: vec![(org("partner"), org("acme"))],
        ..World::default()
    }
}

/// `ann`, of the organization and the provider of these uids.
fn ann_of(home: u128, provider: u128) -> User {
    User {
        owner: Owner::Organization(uid(home)),
        provider_uid: uid(provider),
        id: "ann".to_owned(),
        groups: Groups::Stated(vec!["ops".to_owned()]),
        super_admin: false,
    }
}

fn guest() -> Who {
    Who::User(ann_of(2, THEIRS))
}

fn everywhere() -> Vec<Node> {
    let nodes = world().nodes.into_iter().map(|n| n.0);
    nodes.chain([Node::Platform {}]).collect()
}

/// Q818: a role gives a guest what it gives anybody, `admin` too, below where it is; and nothing in
/// their own organization, in a third or on the platform.
#[test]
fn a_guest_has_what_a_role_that_names_them_gives() {
    let catalogue = Catalogue::predefined();
    for to in ["ann", "group:ops"] {
        for (on, below) in [
            (
                org("acme"),
                &[org("acme"), project("acme", "web"), project("acme", "db")][..],
            ),
            (project("acme", "web"), &[project("acme", "web")]),
        ] {
            for r in ["viewer", "editor", "admin", "auditor"] {
                let mut w = world();
                w.grant(100, &on, r, outsider(PARTNER, THEIRS, to));
                let holds = &catalogue.role(&role(r)).unwrap().permissions;
                for p in Permission::ALL {
                    for asked in everywhere() {
                        let want = below.contains(&asked) && holds.contains(p);
                        let got = w.allows(&guest(), *p, &asked);
                        assert_eq!(got, want, "{r} on {on}: {p} on {asked}");
                    }
                }
            }
        }
    }
    // So a guest gives a role that they hold, and no more.
    let mut w = world();
    let web = project("acme", "web");
    w.grant(100, &web, "editor", outsider(PARTNER, THEIRS, "ann"));
    let facts = w.facts(&web);
    let give = |r| may_give(&catalogue, &facts, &guest(), &role(r), scope(&web)).unwrap();
    assert_eq!(give("editor"), Give::Yes);
    assert!(matches!(give("admin"), Give::NotHeld(Some(_))));
}

/// A role for one is none for the other: each word of who has it counts.
#[test]
fn a_guest_and_a_person_of_the_organization_are_two() {
    let web = project("acme", "web");
    let own = Who::User(ann_of(1, CORP));
    for (to, for_own, for_guest) in [
        (principal(CORP, "ann"), true, false),
        (principal(CORP, "group:ops"), true, false),
        (outsider(PARTNER, THEIRS, "ann"), false, true),
        (outsider(PARTNER, THEIRS, "group:ops"), false, true),
        (outsider(PARTNER, THEIRS, "bob"), false, false),
        // Their provider without their organization, and the reverse; another uid, a third one.
        (principal(THEIRS, "ann"), false, false),
        (outsider(PARTNER, CORP, "ann"), false, false),
        (outsider(("partner", 9), THEIRS, "ann"), false, false),
        (outsider(("other", 3), THEIRS, "ann"), false, false),
    ] {
        let mut w = world();
        // Also where one record is in both organizations under one uid.
        let (corp, theirs) = (w.providers[0].1, w.providers[1].1);
        for (of, provider) in [("partner", corp), ("acme", theirs)] {
            w.providers.push((org(of), provider));
        }
        w.grant(100, &web, "admin", to.clone());
        assert_eq!(w.allows(&own, WRITE, &web), for_own, "{to:?}");
        assert_eq!(w.allows(&guest(), WRITE, &web), for_guest, "{to:?}");
    }
}

/// Without the agreement there is no guest, whatever is granted: the refusal is a stranger's, and says
/// nothing of the rules, nor that they cannot be read.
#[test]
fn nobody_is_a_guest_without_the_agreement() {
    let (acme, web) = (org("acme"), project("acme", "web"));
    let to = || outsider(PARTNER, THEIRS, "ann");
    let mut w = world();
    w.grant(100, &acme, "admin", to());
    assert!(w.allows(&guest(), WRITE, &web));
    let ended = |change: fn(&mut World)| {
        let mut w = w.clone();
        change(&mut w);
        w
    };
    let worlds = [
        ended(|w| w.agreed.clear()),
        // Of the other way round, and of others.
        ended(|w| w.agreed = vec![(org("acme"), org("partner"))]),
        ended(|w| w.agreed = vec![(org("other"), org("acme"))]),
        // The guest's organization is gone, or another has the name.
        ended(|w| {
            let gone = State::Gone(time::OffsetDateTime::UNIX_EPOCH);
            w.nodes[1].2.as_mut().unwrap().state = gone;
        }),
        ended(|w| w.nodes[1].2 = active(9)),
    ];
    for w in worlds {
        let mut facts = w.facts(&web);
        facts.rules = None;
        let catalogue = Catalogue::predefined();
        let got = decide(&catalogue, &facts, &guest(), WRITE, scope(&web));
        let known = Outcome::Deny {
            held_by: ["editor", "admin"].map(role).to_vec(),
            rules: Vec::new(),
            missing_tags: Default::default(),
        };
        assert_eq!(got, Ok(known));
        let why = standing(
            &catalogue,
            &facts.chain[0],
            &facts.providers,
            &facts.outside,
            &facts.chain[0].bindings[0],
        );
        assert_eq!(why, Some(NotApplied::ExternalNotAllowed));
        // In the ordinary course of things, so no line in the log.
        assert_eq!(damaged(&catalogue, &facts).count(), 0);
    }
    // Their provider stopped, or gone.
    for (change, why) in [
        (
            (|w| w.providers[1].1.disabled = true) as fn(&mut World),
            NotApplied::ProviderDisabled,
        ),
        (|w| drop(w.providers.remove(1)), NotApplied::ProviderGone),
    ] {
        let w = ended(change);
        assert!(!w.allows(&guest(), READ, &web), "{why:?}");
        let facts = w.facts(&acme);
        let on = &facts.chain[0];
        let catalogue = Catalogue::predefined();
        let got = standing(
            &catalogue,
            on,
            &facts.providers,
            &facts.outside,
            &on.bindings[0],
        );
        assert_eq!(got, Some(why));
    }
    // An agreement alone gives nothing.
    let w = world();
    for p in Permission::ALL {
        assert!(!w.allows(&guest(), *p, &web), "{p}");
    }
}

/// Q810: a role with a condition that needs a tag gives a guest nothing where the node has none, and a
/// rule with one refuses them; they are told which tag, as anybody. Without the agreement they are told
/// nothing of either.
#[test]
fn a_guest_is_told_of_the_tag_that_a_condition_needs() {
    let web = project("acme", "web");
    let env = || BTreeSet::from([name("env")]);
    let to = || outsider(PARTNER, THEIRS, "ann");
    let on_role = {
        let mut w = world();
        w.grant(100, &web, "editor", to());
        w.bindings[0].condition = Some(condition("of the role"));
        w
    };
    let on_rule = {
        let mut w = world();
        w.grant(100, &web, "editor", to());
        let all = rule(&[DenyPrincipal::All {}], &[]).rule.unwrap();
        let mut record = all.record().clone();
        record.condition = Some(condition("of the rule"));
        w.rules = vec![StoredDenyRule::decode("r", &record.encode().unwrap())];
        w
    };
    for (w, text, rules) in [
        (on_role, "of the role", vec![]),
        (on_rule, "of the rule", vec![name("r")]),
    ] {
        let ask = |w: &World, answer: Answer| {
            let mut facts = w.facts(&web);
            facts.answers.insert(condition(text).formula, answer);
            let catalogue = Catalogue::predefined();
            decide(&catalogue, &facts, &guest(), WRITE, scope(&web)).unwrap()
        };
        let Outcome::Deny {
            rules: by,
            missing_tags,
            ..
        } = ask(&w, Answer::NoTag(env()))
        else {
            panic!("{text}: not refused");
        };
        assert_eq!((by, missing_tags), (rules.clone(), env()), "{text}");
        let gives = Answer::from(rules.is_empty());
        assert!(matches!(ask(&w, gives), Outcome::Allow { .. }), "{text}");

        let mut ended = w.clone();
        ended.agreed.clear();
        let Outcome::Deny {
            rules,
            missing_tags,
            ..
        } = ask(&ended, Answer::NoTag(env()))
        else {
            panic!("{text}: a stranger is not refused");
        };
        assert!(rules.is_empty() && missing_tags.is_empty(), "{text}");
    }
}

/// A condition counts for a guest as for anybody, on their role and on a rule about everybody of their
/// organization: nothing is decided without its answer. One on a rule about another organization is not
/// asked for them, and the suspension of their own holds them though the condition of their role is true.
#[test]
fn a_condition_counts_for_a_guest() {
    let web = project("acme", "web");
    let catalogue = Catalogue::predefined();
    let given = |under: Option<&str>| {
        let mut w = world();
        w.grant(100, &web, "editor", outsider(PARTNER, THEIRS, "ann"));
        w.bindings[0].condition = under.map(condition);
        w
    };
    let ruled = |about: DenyPrincipal| {
        let mut w = given(None);
        let mut record = rule(&[about], &[]).rule.unwrap().record().clone();
        record.condition = Some(condition("asked"));
        w.rules = vec![StoredDenyRule::decode("r", &record.encode().unwrap())];
        w
    };
    let asks = |w: &World, answer: Option<bool>, theirs: Suspended| {
        let mut facts = w.facts(&web);
        facts.outside[0].suspended = theirs;
        let answer = answer.map(|a| (condition("asked").formula, Answer::from(a)));
        facts.answers.extend(answer);
        decide(&catalogue, &facts, &guest(), WRITE, scope(&web))
    };
    let allowed = |got| matches!(got, Ok(Outcome::Allow { .. }));

    let (role, of_theirs) = (given(Some("asked")), ruled(outside("partner", 2)));
    for (w, inbound_access) in [(&role, true), (&of_theirs, false)] {
        assert!(allowed(asks(w, Some(inbound_access), Suspended::No)));
        let refused = asks(w, Some(!inbound_access), Suspended::No);
        assert!(matches!(refused, Ok(Outcome::Deny { .. })), "{refused:?}");
        assert_eq!(asks(w, None, Suspended::No), Err(Undecided::NoAnswer));
        let suspended = asks(w, Some(inbound_access), Suspended::Whole);
        assert_eq!(suspended, Ok(Outcome::Suspended));
    }
    let of_others = ruled(outside("other", 3));
    for answer in [Some(true), Some(false), None] {
        assert!(
            allowed(asks(&of_others, answer, Suspended::No)),
            "{answer:?}"
        );
    }
}

/// Nobody comes to the platform or to its own organization, and nobody of those is a guest: whatever the
/// gate says was agreed. Nor is an organization's super admin, or a service account.
#[test]
fn the_platform_and_its_organization_have_no_guest_and_are_none() {
    let system = ("system", 6);
    let mut w = world();
    w.nodes.push((org("system"), None, active(6)));
    let on_system = Provider {
        uid: uid(40),
        disabled: false,
    };
    w.providers.push((org("system"), on_system));
    w.agreed.extend([
        (org("partner"), org("system")),
        (org("partner"), Node::Platform {}),
        (org("system"), org("acme")),
        (org("acme"), org("acme")),
        (Node::Platform {}, org("acme")),
    ]);
    w.grant(
        100,
        &org("system"),
        "admin",
        outsider(PARTNER, THEIRS, "ann"),
    );
    w.grant(101, &org("acme"), "admin", outsider(system, 40, "ann"));
    w.grant(
        102,
        &Node::Platform {},
        "platform.admin",
        outsider(PARTNER, THEIRS, "ann"),
    );
    w.grant(103, &org("acme"), "admin", outsider(PARTNER, THEIRS, "ann"));
    let of_system = Who::User(ann_of(6, 40));
    let operator = Who::User(User {
        owner: Owner::Platform,
        ..ann_of(0, THEIRS)
    });
    let emergency = Who::User(User {
        super_admin: true,
        ..ann_of(2, THEIRS)
    });
    let account = Who::Account(Account {
        owner: torngat_api::iam::AccountOwner::Organization {
            org: name("partner"),
        },
        owner_uid: Some(uid(2)),
        name: name("ann"),
        uid: uid(THEIRS),
        acting_for: None,
    });
    assert!(w.allows(&guest(), WRITE, &org("acme")));
    for p in Permission::ALL {
        for on in [org("system"), Node::Platform {}] {
            assert!(!w.allows(&guest(), *p, &on), "{p} on {on}");
        }
        for who in [&of_system, &operator, &emergency, &account] {
            assert!(!w.allows(who, *p, &org("acme")), "{p}: {who:?}");
        }
    }
}

/// A guest is held to the suspensions of where they are and of where they are from, whichever refuses more,
/// and still reads. Nobody else is held to those of another organization.
#[test]
fn a_suspension_of_either_organization_holds_a_guest() {
    use Suspended::{ExceptDeletes, No, Whole};
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &org("acme"), "admin", outsider(PARTNER, THEIRS, "ann"));
    w.grant(101, &org("acme"), "admin", principal(CORP, "ann"));
    let catalogue = Catalogue::predefined();
    let own = Who::User(ann_of(1, CORP));
    for (here, theirs, create, delete) in [
        (No, No, true, true),
        (No, ExceptDeletes, false, true),
        (No, Whole, false, false),
        (ExceptDeletes, No, false, true),
        (ExceptDeletes, Whole, false, false),
        (Whole, No, false, false),
        (Whole, ExceptDeletes, false, false),
    ] {
        let mut facts = w.facts(&web);
        facts.suspended = here;
        facts.outside[0].suspended = theirs;
        let ask = |who: &Who, p| decide(&catalogue, &facts, who, p, scope(&web)).unwrap();
        for (p, goes_on) in [(READ, true), (WRITE, create), (DELETE, delete)] {
            let got = ask(&guest(), p);
            let told = format!("{p}, {here:?} here and {theirs:?} there: {got:?}");
            match goes_on {
                true => assert!(matches!(got, Outcome::Allow { .. }), "{told}"),
                false => assert_eq!(got, Outcome::Suspended, "{told}"),
            }
        }
        let mut without = facts.clone();
        without.outside.clear();
        for who in [&own, &Who::Key] {
            let alone = decide(&catalogue, &without, who, WRITE, scope(&web));
            assert_eq!(Ok(ask(who, WRITE)), alone);
        }
    }
}

/// The organization keeps an administrator of its own: a guest `admin`, a group of them too, is not
/// counted, so the last own one is not removed because of them.
#[test]
fn a_guest_is_never_the_last_administrator() {
    let catalogue = Catalogue::predefined();
    let acme = org("acme");
    let mut w = world();
    let last = |w: &World, id: u128| {
        let facts = w.facts(&acme);
        let id = uid(id).to_string();
        // Were their provider one of the organization's own too.
        let providers: Vec<_> = w.providers.iter().map(|p| p.1).collect();
        is_last_administrator(&catalogue, &facts.chain[0], &providers, |_| false, &id)
    };
    w.grant(100, &acme, "admin", outsider(PARTNER, THEIRS, "ann"));
    w.grant(101, &acme, "admin", outsider(PARTNER, THEIRS, "group:ops"));
    assert!(!last(&w, 100) && !last(&w, 101));
    w.grant(102, &acme, "admin", principal(CORP, "ann"));
    assert!(last(&w, 102) && !last(&w, 100));
}

/// What is for the organization's own people without a permission is not for a guest: the custom roles
/// that would do are not named to them.
#[test]
fn a_guest_does_not_belong() {
    let mut w = world();
    let web = project("acme", "web");
    w.grant(100, &web, "admin", outsider(PARTNER, THEIRS, "ann"));
    // Also where the provider is recorded here too.
    let theirs = w.providers[1].1;
    w.providers.push((org("acme"), theirs));
    let facts = w.facts(&web);
    assert_eq!(belongs(&facts, &guest(), scope(&web)), Ok(false));
    let own = Who::User(ann_of(1, CORP));
    assert_eq!(belongs(&facts, &own, scope(&web)), Ok(true));
}

/// Who is told who they are at `acme` as a guest: a person of an organization that it lets in, through a
/// provider that is there and not disabled; not its own people, and nobody else.
#[test]
fn who_is_a_guest() {
    let web = project("acme", "web");
    let is_guest_at =
        |w: &World, who: &Who, node: &Node| is_guest(&w.facts(node), who, scope(node));
    let w = world();
    let acme = [org("acme"), web.clone()];
    for node in &acme {
        assert_eq!(is_guest_at(&w, &guest(), node), Ok(true), "{node:?}");
    }
    let mut emergency = ann_of(2, THEIRS);
    emergency.super_admin = true;
    for who in [
        Who::User(ann_of(1, CORP)),
        Who::User(ann_of(2, CORP)),
        Who::User(ann_of(3, OTHER)),
        Who::User(emergency),
        Who::Key,
    ] {
        assert_eq!(is_guest_at(&w, &who, &web), Ok(false), "{who:?}");
    }
    let home = org("partner");
    assert_eq!(is_guest_at(&w, &guest(), &home), Ok(false), "at their own");
    for change in [
        (|w| w.providers[1].1.disabled = true) as fn(&mut World),
        |w| w.providers.retain(|p| p.1.uid != uid(THEIRS)),
        |w| w.agreed.clear(),
    ] {
        let mut w = world();
        change(&mut w);
        assert_eq!(is_guest_at(&w, &guest(), &web), Ok(false));
    }
}

/// A rule on `acme` about `principals` but `except`, on what changes something.
pub fn rule(principals: &[DenyPrincipal], except: &[DenyPrincipal]) -> StoredDenyRule {
    let record = DenyRuleRecord {
        v: Format,
        uid: uid(900),
        name: name("r"),
        node: org("acme"),
        node_uid: uid(1),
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
    StoredDenyRule::decode("r", &record.encode().unwrap())
}

fn outside(from: &str, id: u128) -> DenyPrincipal {
    DenyPrincipal::External(ExternalOrganization {
        organization: name(from),
        organization_uid: Some(uid(id)),
    })
}

fn denied(to: Grantee) -> DenyPrincipal {
    match to {
        Grantee::User(who) => DenyPrincipal::User(who),
        Grantee::Group(who) => DenyPrincipal::Group(who),
        Grantee::ServiceAccount(account) => DenyPrincipal::ServiceAccount(account),
        Grantee::PlatformSupport {} => unreachable!(),
    }
}

/// A rule holds a guest as it holds the organization's own people, also one with `admin`; one about
/// their organization holds each of them and nobody else. In doubt it holds: an exception lets a guest
/// through only when it says their organization too, and `users` there does not.
#[test]
fn a_deny_rule_holds_a_guest() {
    let web = project("acme", "web");
    let own = Who::User(ann_of(1, CORP));
    let quiet = Who::User(User {
        groups: Groups::NotStated,
        ..ann_of(2, THEIRS)
    });
    let all = || DenyPrincipal::All {};
    let theirs = |who| denied(outsider(PARTNER, THEIRS, who));
    // Whom it is about, but for whom, and whether it holds the guest, the guest whose groups are not
    // known, and `acme`'s own Ann.
    for (about, except, held) in [
        (all(), None, [true, true, true]),
        (DenyPrincipal::Users {}, None, [true, true, true]),
        (DenyPrincipal::ServiceAccounts {}, None, [false; 3]),
        (outside("partner", 2), None, [true, true, false]),
        (outside("other", 3), None, [false; 3]),
        (outside("partner", 9), None, [false; 3]),
        (theirs("ann"), None, [true, true, false]),
        (theirs("bob"), None, [false; 3]),
        (theirs("group:ops"), None, [true, true, false]),
        (theirs("group:x"), None, [false, true, false]),
        (denied(principal(THEIRS, "ann")), None, [true, true, false]),
        (all(), Some(outside("partner", 2)), [false, false, true]),
        (all(), Some(outside("other", 3)), [true, true, true]),
        (all(), Some(theirs("ann")), [false, false, true]),
        (all(), Some(theirs("group:ops")), [false, true, true]),
        (
            all(),
            Some(denied(principal(THEIRS, "ann"))),
            [true, true, true],
        ),
        (outside("partner", 2), Some(theirs("ann")), [false; 3]),
        // `users` lets through the organization's own people alone, whoever the rule is about.
        (all(), Some(DenyPrincipal::Users {}), [true, true, false]),
        (
            outside("partner", 2),
            Some(DenyPrincipal::Users {}),
            [true, true, false],
        ),
    ] {
        let mut w = world();
        for to in [outsider(PARTNER, THEIRS, "ann"), principal(CORP, "ann")] {
            w.grant(100, &org("acme"), "admin", to);
        }
        let except: Vec<_> = except.into_iter().collect();
        w.rules = vec![rule(std::slice::from_ref(&about), &except)];
        for (who, held) in [&guest(), &quiet, &own].into_iter().zip(held) {
            let told = format!("{about:?} but {except:?}: {who:?}");
            assert_eq!(!w.allows(who, WRITE, &web), held, "{told}");
            assert!(w.allows(who, READ, &web), "{told}");
        }
    }
}

/// I12: a guest is let through nowhere where the rules were not read, or one cannot be: they could be
/// about them.
#[test]
fn rules_that_cannot_be_read_stop_a_guest() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "admin", outsider(PARTNER, THEIRS, "ann"));
    let ask = |rules| {
        let mut facts = w.facts(&web);
        facts.rules = rules;
        let catalogue = Catalogue::predefined();
        decide(&catalogue, &facts, &guest(), READ, scope(&web))
    };
    assert!(matches!(ask(Some(Vec::new())), Ok(Outcome::Allow { .. })));
    assert_eq!(ask(None), Err(Undecided::DenyRulesNotRead));
    let damaged = StoredDenyRule::decode("r", b"{}");
    assert_eq!(ask(Some(vec![damaged])), Err(Undecided::UnreadableDenyRule));
}

/// What the gate read of one organization in two parts counts as one: a provider that is disabled in one
/// of them is disabled, and the suspension that refuses more counts.
#[test]
fn an_organization_that_is_read_twice_counts_as_one() {
    let web = project("acme", "web");
    let mut w = world();
    w.grant(100, &web, "admin", outsider(PARTNER, THEIRS, "ann"));
    let ask = |facts: &torngat_iam::Facts| {
        let catalogue = Catalogue::predefined();
        decide(&catalogue, facts, &guest(), WRITE, scope(&web)).unwrap()
    };
    let mut facts = w.facts(&web);
    facts.outside.push(facts.outside[0].clone());
    assert!(matches!(ask(&facts), Outcome::Allow { .. }));
    facts.outside[1].suspended = Suspended::Whole;
    assert_eq!(ask(&facts), Outcome::Suspended);
    facts.outside[1].providers[0].disabled = true;
    assert!(matches!(ask(&facts), Outcome::Deny { .. }));
    let on = &facts.chain[1];
    let why = standing(
        &Catalogue::predefined(),
        on,
        &facts.providers,
        &facts.outside,
        &stored(&w.bindings[0]),
    );
    assert_eq!(why, Some(NotApplied::ProviderDisabled));
}

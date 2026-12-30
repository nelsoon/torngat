//! What a decision was made from, case by case (#560). That every decision of the small world and of the
//! random model is accounted for is asserted there (`world::assert_explained`).

use torngat_api::deny::{DenyPrincipal, NewDenyRuleSpec};
use torngat_api::iam::{AccountOwner, Node, NotApplied, Principal as Grantee};
use torngat_api::identity::Groups;
use torngat_iam::{
    Access, Account, ActingFor, Answer, BindingEffect, By, Catalogue, DenyRuleRecord, Explained,
    Facts, Format, MAX_EXPLAINED_BINDINGS, Outcome, Owner, Permission, Provider, Said,
    StoredDenyRule, Suspended, Undecided, Unexplained, User, Who, decide, explain,
};

use crate::world::{
    World, active, condition, name, named, org, outsider, principal, project, scope, uid,
};

const READ: Permission = Permission::ComputeInstancesGet;
const WRITE: Permission = Permission::ComputeInstancesCreate;

const CORP: u128 = 10;
/// The provider `corp` that there was before.
const CORP_BEFORE: u128 = 9;

/// `acme` with the project `web`, and the provider `corp`.
fn world() -> World {
    let corp = Provider {
        uid: uid(CORP),
        disabled: false,
    };
    World {
        nodes: vec![
            (org("acme"), None, active(1)),
            (project("acme", "web"), None, active(2)),
        ],
        providers: vec![(org("acme"), corp)],
        ..World::default()
    }
}

fn web() -> Node {
    project("acme", "web")
}

fn ann(groups: Groups) -> Who {
    Who::User(User {
        owner: Owner::Organization(uid(1)),
        provider_uid: uid(CORP),
        id: "ann".to_owned(),
        groups,
        super_admin: false,
    })
}

fn in_groups(groups: &[&str]) -> Groups {
    Groups::Stated(groups.iter().map(ToString::to_string).collect())
}

fn app() -> Account {
    Account {
        owner: AccountOwner::Organization { org: name("acme") },
        owner_uid: Some(uid(1)),
        name: name("app"),
        uid: uid(50),
        acting_for: None,
    }
}

fn to_ann() -> Grantee {
    principal(CORP, "ann")
}

fn denies_ann() -> DenyPrincipal {
    let Grantee::User(ann) = to_ann() else {
        unreachable!()
    };
    DenyPrincipal::User(ann)
}

fn denies_group(id: &str) -> DenyPrincipal {
    let Grantee::Group(group) = principal(CORP, &format!("group:{id}")) else {
        unreachable!()
    };
    DenyPrincipal::Group(group)
}

/// The rule `named` on `acme` that denies `permission`, when `text` is true if there is one.
fn rule(
    named: &str,
    permission: Permission,
    principals: &[DenyPrincipal],
    except: &[DenyPrincipal],
    text: Option<&str>,
) -> StoredDenyRule {
    let record = DenyRuleRecord {
        v: Format,
        uid: uid(900),
        name: name(named),
        node: org("acme"),
        node_uid: uid(1),
        spec: NewDenyRuleSpec {
            principals: principals.to_vec(),
            except: except.to_vec(),
            permissions: vec![permission.name().to_owned()],
            sets: Vec::new(),
            condition: None,
        },
        create_time: time::OffsetDateTime::UNIX_EPOCH,
        created_by: "laptop".to_owned(),
        condition: text.map(condition),
    };
    StoredDenyRule::decode(named, &record.encode().unwrap())
}

/// Gives the binding of this id a condition.
fn when(world: &mut World, id: u128, text: &str) {
    let mut bindings = world.bindings.iter_mut();
    let binding = bindings.find(|b| b.uid == uid(id)).unwrap();
    binding.condition = Some(condition(text));
}

fn answered(world: &World, answers: &[(&str, Answer)]) -> Facts {
    let mut facts = world.facts(&web());
    let answers = answers.iter().cloned();
    facts
        .answers
        .extend(answers.map(|(text, answer)| (condition(text).formula, answer)));
    facts
}

/// What `decide` says about `web`, and what it was made from.
fn asked<'a>(
    facts: &'a Facts,
    who: &Who,
    p: Permission,
) -> (Result<Outcome, Undecided>, Explained<'a>) {
    let (catalogue, web) = (Catalogue::predefined(), web());
    let got = decide(&catalogue, facts, who, p, scope(&web));
    let told = explain(&catalogue, facts, who, &named(who), p, scope(&web), &got);
    (got, told.unwrap())
}

/// The bindings that are told, by the end of their id, each with what it does.
fn bindings<'a>(told: &Explained<'a>) -> Vec<(u128, BindingEffect<'a>)> {
    let id = |id: &str| u128::from_str_radix(&id.replace('-', ""), 16).unwrap();
    let each = told.role_bindings.iter();
    each.map(|b| (id(&b.stored.id), b.effect)).collect()
}

fn rules<'a>(told: &Explained<'a>) -> Vec<(&'a str, Said<'a>)> {
    let each = told.deny_rules.iter();
    each.map(|r| (r.rule.record().name.as_str(), r.said))
        .collect()
}

const GIVES: BindingEffect<'static> = BindingEffect::Gives(Said::Always);

/// An administrator among the service accounts has a role with the permission, and is refused it all the
/// same: that is accounted for.
#[test]
fn what_no_service_account_has_is_told_beside_the_role_that_has_it() {
    let app = Who::Account(app());
    let mut world = world();
    world.grant(100, &org("acme"), "admin", named(&app));
    let facts = world.facts(&web());
    let keys = Permission::IamServiceAccountKeysCreate;
    let (_, told) = asked(&facts, &app, keys);
    assert_eq!((told.access, told.withheld), (Access::Denied, true));
    assert_eq!(bindings(&told), [(100, GIVES)]);
    assert!(told.held_by.is_empty());
    let (_, told) = asked(&facts, &app, WRITE);
    assert_eq!((told.access, told.withheld), (Access::Allowed, false));
}

/// Who has no place there has nothing there, though a role binding alone would give it: that is accounted
/// for.
#[test]
fn who_does_not_belong_there_is_told_so_beside_the_role_that_would_give() {
    let before = Who::Account(Account {
        owner_uid: Some(uid(77)),
        ..app()
    });
    let mut world = world();
    world.grant(100, &org("acme"), "editor", named(&before));
    let facts = world.facts(&web());
    let (_, told) = asked(&facts, &before, WRITE);
    assert_eq!((told.access, told.belongs), (Access::Denied, false));
    assert_eq!(bindings(&told), [(100, GIVES)]);
    let (_, told) = asked(&facts, &Who::Account(app()), WRITE);
    assert_eq!((told.access, told.belongs), (Access::Allowed, true));
}

/// The platform's support is explained as anybody else: by the role binding of the approval, by a condition of
/// it that is over, and by there being none. It has a place in an organization though it belongs to none, and
/// not on the platform. No rule is about it, and nothing about it is told of somebody else.
#[test]
fn support_is_told_the_role_binding_of_the_approval() {
    let mut world = world();
    let told_of = |world: &World, answers: &[(&str, Answer)]| {
        let facts = answered(world, answers);
        let (_, told) = asked(&facts, &Who::Support, WRITE);
        assert!(told.deny_rules.is_empty());
        let effects: Vec<_> = bindings(&told)
            .iter()
            .map(|(id, e)| (*id, format!("{e:?}")))
            .collect();
        (told.access, told.belongs, effects)
    };
    world.rules = vec![rule("all", WRITE, &[DenyPrincipal::All {}], &[], None)];
    assert_eq!(told_of(&world, &[]), (Access::Denied, true, vec![]));
    world.grant(100, &org("acme"), "editor", Grantee::PlatformSupport {});
    when(&mut world, 100, "in time");
    let gives = |said: Said<'_>| vec![(100, format!("{:?}", BindingEffect::Gives(said)))];
    let now = told_of(&world, &[("in time", Answer::True)]);
    assert_eq!(now, (Access::Allowed, true, gives(Said::True)));
    let over = told_of(&world, &[("in time", Answer::False)]);
    assert_eq!(over, (Access::Denied, true, gives(Said::False)));

    world.rules.clear();
    let facts = answered(&world, &[("in time", Answer::True)]);
    let (_, told) = asked(&facts, &ann(in_groups(&[])), WRITE);
    assert_eq!((told.access, bindings(&told)), (Access::Denied, vec![]));
    let on_the_platform = Node::Platform {};
    let facts = world.facts(&on_the_platform);
    let at = scope(&on_the_platform);
    let nodes = Permission::PlatformNodesList;
    let got = decide(&Catalogue::predefined(), &facts, &Who::Support, nodes, at);
    let (catalogue, named) = (Catalogue::predefined(), named(&Who::Support));
    let told = explain(&catalogue, &facts, &Who::Support, &named, nodes, at, &got).unwrap();
    assert_eq!((told.access, told.belongs), (Access::Denied, false));
}

/// A rule without a condition decides alone. Another whose formula was asked for a role binding has an
/// answer all the same, and is told as one that refuses: more than the decision names, and accounted for.
#[test]
fn a_rule_that_refuses_and_was_not_needed_is_told() {
    let mut world = world();
    world.grant(100, &org("acme"), "editor", to_ann());
    when(&mut world, 100, "same");
    world.rules = vec![
        rule("b-other", WRITE, &[denies_ann()], &[], Some("other")),
        rule("c-same", WRITE, &[denies_ann()], &[], Some("same")),
        rule("a-always", WRITE, &[denies_ann()], &[], None),
    ];
    let facts = answered(&world, &[("same", Answer::True)]);
    let (got, told) = asked(&facts, &ann(in_groups(&[])), WRITE);
    let Ok(Outcome::Deny { rules: by, .. }) = got else {
        panic!("{got:?}")
    };
    assert_eq!(by, [name("a-always")]);
    assert_eq!(told.access, Access::Denied);
    // No role would help.
    assert!(told.held_by.is_empty());
    let each = [
        ("a-always", Said::Always),
        ("b-other", Said::NotNeeded),
        ("c-same", Said::True),
    ];
    assert_eq!(rules(&told), each);
}

/// A person whose groups were left out is not told "denied" when their groups could make it another answer.
#[test]
fn a_refusal_that_the_groups_could_change_says_so() {
    let devs = || principal(CORP, "group:devs");
    let refuses = |who, except| vec![rule("r", WRITE, &[who], except, None)];
    let everybody = || DenyPrincipal::Users {};
    let except = [denies_group("devs")];
    for (to, rules, access) in [
        // Nothing gives it, or a group could.
        (vec![], vec![], Access::Denied),
        (vec![devs()], vec![], Access::DependsOnGroups),
        // It is theirs, and the rule is about a group, or lets one through.
        (
            vec![to_ann()],
            refuses(denies_group("devs"), &[]),
            Access::DependsOnGroups,
        ),
        (
            vec![to_ann()],
            refuses(everybody(), &except),
            Access::DependsOnGroups,
        ),
        // The rule is about them whatever their groups are.
        (vec![to_ann()], refuses(denies_ann(), &[]), Access::Denied),
        (vec![devs()], refuses(everybody(), &[]), Access::Denied),
        // Both by a group: another one than the rule's could give it.
        (
            vec![devs()],
            refuses(denies_group("ops"), &[]),
            Access::DependsOnGroups,
        ),
        (
            vec![devs()],
            refuses(everybody(), &except),
            Access::DependsOnGroups,
        ),
        // Nothing gives it, so letting a group through the rule changes nothing.
        (vec![], refuses(everybody(), &except), Access::Denied),
    ] {
        let mut world = World { rules, ..world() };
        for to in &to {
            world.grant(100, &web(), "editor", to.clone());
        }
        let facts = world.facts(&web());
        let case = format!("{to:?} {:?}", world.rules);
        let (_, told) = asked(&facts, &ann(Groups::NotStated), WRITE);
        assert_eq!(told.access, access, "{case}");
        // None is an answer.
        let (_, told) = asked(&facts, &ann(in_groups(&[])), WRITE);
        assert_ne!(told.access, Access::DependsOnGroups, "{case}");
    }
    let mut world = world();
    world.grant(100, &web(), "editor", devs());
    world.grant(101, &web(), "viewer", devs());
    world.grant(102, &web(), "editor", principal(CORP_BEFORE, "group:devs"));
    let facts = world.facts(&web());
    let (_, told) = asked(&facts, &ann(Groups::NotStated), WRITE);
    let effects = [
        (100, BindingEffect::GroupNotStated),
        // Of a group of the provider that there was before.
        (102, BindingEffect::EarlierPrincipal),
        (101, BindingEffect::RoleLacksPermission),
    ];
    assert_eq!(bindings(&told), effects);
}

/// The role bindings that look like the principal's and give them nothing are told, each with the reason; of
/// others there is nothing.
#[test]
fn a_binding_that_looks_like_theirs_is_told_with_why_it_gives_nothing() {
    let mut world = world();
    let earlier = |who: &str| principal(CORP_BEFORE, who);
    world.grant(100, &web(), "editor", earlier("ann"));
    world.grant(101, &web(), "editor", earlier("group:devs"));
    world.grant(102, &web(), "editor", to_ann());
    world.bindings[2].node_uid = Some(uid(77));
    world.grant(103, &web(), "nothing", to_ann());
    world.grant(104, &web(), "viewer", to_ann());
    // Somebody else's.
    world.grant(105, &web(), "editor", principal(CORP, "bob"));
    world.grant(106, &web(), "editor", principal(CORP, "group:ops"));
    world.grant(107, &web(), "editor", earlier("bob"));
    world.grant(108, &web(), "editor", earlier("group:ops"));
    world.grant(109, &web(), "editor", named(&Who::Account(app())));
    world.grant(
        110,
        &web(),
        "editor",
        outsider(("umbrella", 5), CORP, "ann"),
    );
    // Anybody's.
    world.grant(111, &web(), "editor", principal(CORP, "bob"));
    let mut facts = world.facts(&web());
    facts.chain[1].bindings[11].binding = None;
    let (_, told) = asked(&facts, &ann(in_groups(&["devs"])), WRITE);
    assert_eq!(told.access, Access::Denied);
    let not_applied = BindingEffect::NotApplied;
    let effects = [
        (100, BindingEffect::EarlierPrincipal),
        (101, BindingEffect::EarlierPrincipal),
        (102, not_applied(NotApplied::AnotherIncarnation)),
        (103, not_applied(NotApplied::UnknownRole)),
        (111, not_applied(NotApplied::Unreadable)),
        (104, BindingEffect::RoleLacksPermission),
    ];
    assert_eq!(bindings(&told), effects);
    assert!(told.role_bindings.iter().all(|b| *b.on == web()));

    // An account made again under its name.
    let before = Account {
        uid: uid(49),
        ..app()
    };
    let mut world = self::world();
    world.grant(100, &web(), "editor", named(&Who::Account(before)));
    let facts = world.facts(&web());
    let (_, told) = asked(&facts, &Who::Account(app()), WRITE);
    assert_eq!(bindings(&told), [(100, BindingEffect::EarlierPrincipal)]);
}

/// The one that decided comes first and is never cut off, however many there are.
#[test]
fn the_binding_that_decided_is_told_first_of_a_bounded_list() {
    let most = MAX_EXPLAINED_BINDINGS as u128;
    let mut world = world();
    world.grant(100, &org("acme"), "viewer", to_ann());
    for id in 0..most {
        world.grant(200 + id, &web(), "editor", to_ann());
        when(&mut world, 200 + id, "no");
    }
    world.grant(900, &web(), "editor", to_ann());
    let facts = answered(&world, &[("no", Answer::False)]);
    let (got, told) = asked(&facts, &ann(in_groups(&[])), WRITE);
    let Ok(Outcome::Allow {
        by: By::Binding { id, .. },
    }) = got
    else {
        panic!("{got:?}")
    };
    assert_eq!(id, uid(900));
    let told_of = bindings(&told);
    assert_eq!(told_of.len(), MAX_EXPLAINED_BINDINGS);
    assert_eq!(told_of[0], (900, GIVES));
    assert_eq!(told_of[1], (200, BindingEffect::Gives(Said::False)));
    assert!(told.truncated);

    // Exactly as many are told whole.
    world.bindings.drain(..2);
    let facts = answered(&world, &[("no", Answer::False)]);
    let (_, told) = asked(&facts, &ann(in_groups(&[])), WRITE);
    let count = told.role_bindings.len();
    assert_eq!((count, told.truncated), (MAX_EXPLAINED_BINDINGS, false));
}

/// "No answer" is said of what was asked for this decision and got none; of what made no difference it is
/// said that no answer was needed.
#[test]
fn a_condition_without_an_answer_needed_one_or_did_not() {
    let mut world = world();
    world.grant(100, &web(), "editor", to_ann());
    when(&mut world, 100, "open");
    let who = ann(in_groups(&[]));
    let facts = answered(&world, &[]);
    let (got, told) = asked(&facts, &who, WRITE);
    assert_eq!(got, Err(Undecided::NoAnswer));
    assert_eq!(told.access, Access::Undecided);
    assert_eq!(
        bindings(&told),
        [(100, BindingEffect::Gives(Said::NoAnswer))]
    );
    // Another error than that one, as of too many formulas.
    let (catalogue, web) = (Catalogue::predefined(), web());
    let over = Err(Undecided::TooManyFormulas);
    let told = explain(
        &catalogue,
        &facts,
        &who,
        &named(&who),
        WRITE,
        scope(&web),
        &over,
    );
    let told = told.unwrap();
    assert_eq!(
        bindings(&told),
        [(100, BindingEffect::Gives(Said::NotNeeded))]
    );

    // One without a condition gives it, and only the rule's was asked.
    world.grant(101, &web, "editor", to_ann());
    world.rules = vec![rule("r", WRITE, &[denies_ann()], &[], Some("rule"))];
    let facts = answered(&world, &[]);
    let (got, told) = asked(&facts, &who, WRITE);
    assert_eq!(got, Err(Undecided::NoAnswer));
    let effects = [(101, GIVES), (100, BindingEffect::Gives(Said::NotNeeded))];
    assert_eq!(bindings(&told), effects);
    assert_eq!(rules(&told), [("r", Said::NoAnswer)]);

    // Each other word.
    let tags = [name("env")].into();
    let facts = answered(
        &world,
        &[
            ("open", Answer::NoTag(tags)),
            ("rule", Answer::NoTag([name("env")].into())),
        ],
    );
    let (_, told) = asked(&facts, &who, WRITE);
    let tags = [name("env")].into();
    assert_eq!(told.access, Access::Denied);
    assert_eq!(rules(&told), [("r", Said::NoTag(&tags))]);
    assert_eq!(
        bindings(&told)[1].1,
        BindingEffect::Gives(Said::NoTag(&tags))
    );
    let facts = answered(&world, &[("rule", Answer::False)]);
    let (_, told) = asked(&facts, &who, WRITE);
    assert_eq!(told.access, Access::Allowed);
    assert_eq!(rules(&told), [("r", Said::False)]);
}

/// A rule that would refuse is told though nothing gives the permission: a role would not help. One about
/// another permission or somebody else is not.
#[test]
fn a_rule_is_told_when_nothing_gives_the_permission() {
    let bob = principal(CORP, "bob");
    let Grantee::User(bob) = bob else {
        unreachable!()
    };
    let world = World {
        rules: vec![
            rule("r", WRITE, &[denies_ann()], &[], None),
            rule("other", READ, &[denies_ann()], &[], None),
            rule("bob", WRITE, &[DenyPrincipal::User(bob)], &[], None),
        ],
        ..world()
    };
    let facts = world.facts(&web());
    let (got, told) = asked(&facts, &ann(in_groups(&[])), WRITE);
    assert!(matches!(got, Ok(Outcome::Deny { rules, .. }) if rules.is_empty()));
    assert_eq!(rules(&told), [("r", Said::Always)]);
    let roles: Vec<_> = told.held_by.iter().map(|r| r.as_str()).collect();
    assert_eq!(roles, ["editor", "admin"]);
}

/// A suspension is told whether or not it refuses this, and as the reason only when it is.
#[test]
fn a_suspension_is_told() {
    let mut world = world();
    world.grant(100, &web(), "editor", to_ann());
    let facts = Facts {
        suspended: Suspended::ExceptDeletes,
        ..world.facts(&web())
    };
    for (p, access) in [(WRITE, Access::Suspended), (READ, Access::Allowed)] {
        let (_, told) = asked(&facts, &ann(in_groups(&[])), p);
        assert_eq!(
            (told.access, told.suspended),
            (access, Suspended::ExceptDeletes)
        );
        assert_eq!(bindings(&told), [(100, GIVES)]);
    }
}

/// Q857 a: nothing is told of a person or a service of another organization, though they may come and have a
/// role there.
#[test]
fn nothing_is_told_of_a_principal_of_another_organization() {
    let mut world = world();
    let corp = Provider {
        uid: uid(20),
        disabled: false,
    };
    world.nodes.push((org("umbrella"), None, active(5)));
    world.providers.push((org("umbrella"), corp));
    world.agreed.push((org("umbrella"), org("acme")));
    let guest = Who::User(User {
        owner: Owner::Organization(uid(5)),
        provider_uid: uid(20),
        id: "ann".to_owned(),
        groups: in_groups(&[]),
        super_admin: false,
    });
    let service = Who::Account(Account {
        acting_for: Some(ActingFor {
            organization: name("umbrella"),
            organization_uid: uid(5),
            account: name("prog"),
            account_uid: uid(60),
        }),
        ..app()
    });
    let to = outsider(("umbrella", 5), 20, "ann");
    world.grant(100, &web(), "editor", to);
    world.grant(101, &web(), "editor", named(&service));
    let (catalogue, web, facts) = (Catalogue::predefined(), web(), world.facts(&web()));
    for who in [guest, service] {
        let got = decide(&catalogue, &facts, &who, WRITE, scope(&web));
        assert!(matches!(got, Ok(Outcome::Allow { .. })), "{got:?}");
        let to = named(&who);
        let told = explain(&catalogue, &facts, &who, &to, WRITE, scope(&web), &got);
        assert_eq!(told, Err(Unexplained::FromExternal));
    }
}

/// What does not follow from the list is not told: each outcome that is not the one there is.
#[test]
fn an_outcome_that_the_list_does_not_account_for_is_an_error() {
    let deny = |rules: &[&str]| Outcome::Deny {
        held_by: Vec::new(),
        rules: rules.iter().map(|r| name(r)).collect(),
        missing_tags: Default::default(),
    };
    let allow = |id| Outcome::Allow {
        by: By::Binding {
            id: uid(id),
            node: web(),
            role: crate::world::role("editor"),
        },
    };
    let who = ann(in_groups(&[]));
    let mut has = world();
    has.grant(100, &web(), "editor", to_ann());
    has.grant(101, &web(), "editor", to_ann());
    when(&mut has, 101, "no");
    let mut refused = has.clone();
    refused.rules = vec![rule("r", WRITE, &[denies_ann()], &[], None)];
    // A rule that is about them, where nothing gives it; and one whose condition is false.
    let ruled = World {
        rules: refused.rules.clone(),
        ..world()
    };
    let mut lifted = has.clone();
    lifted.rules = vec![rule("r", WRITE, &[denies_ann()], &[], Some("no"))];
    let suspended = |facts| Facts {
        suspended: Suspended::Whole,
        ..facts
    };
    let wrong = [
        // Nothing gives it.
        (world(), allow(100)),
        (world(), Outcome::Suspended),
        (world(), deny(&["r"])),
        // Something does: another than is said, without a rule, and with no suspension.
        (has.clone(), allow(101)),
        (has.clone(), allow(102)),
        (has.clone(), deny(&[])),
        (has.clone(), deny(&["r"])),
        (has.clone(), Outcome::Suspended),
        (refused.clone(), deny(&["other"])),
        (ruled, deny(&["r"])),
        (lifted, deny(&["r"])),
        // A rule refuses.
        (refused.clone(), allow(100)),
        (has.clone(), Outcome::Allow { by: By::AdminKey }),
        (has, Outcome::Allow { by: By::SuperAdmin }),
    ];
    let (catalogue, web) = (Catalogue::predefined(), web());
    for (world, outcome) in wrong {
        let facts = answered(&world, &[("no", Answer::False)]);
        let said = Ok(outcome);
        let told = explain(
            &catalogue,
            &facts,
            &who,
            &to_ann(),
            WRITE,
            scope(&web),
            &said,
        );
        assert_eq!(told, Err(Unexplained::Unaccounted), "{said:?}");
    }

    // A suspension is there, and is not what refuses; and who has no place, or may never have it, is not allowed.
    let app = Who::Account(app());
    let before = Who::Account(Account {
        owner_uid: Some(uid(77)),
        ..self::app()
    });
    let mut theirs = world();
    theirs.grant(100, &org("acme"), "admin", named(&app));
    let keys = Permission::IamServiceAccountKeysCreate;
    for (world, who, p) in [
        (&world(), &who, WRITE),
        (&refused, &who, WRITE),
        (&theirs, &before, WRITE),
        (&theirs, &app, keys),
    ] {
        let facts = suspended(answered(world, &[]));
        for outcome in [Outcome::Suspended, allow(100)] {
            let said = Ok(outcome);
            let told = explain(&catalogue, &facts, who, &named(who), p, scope(&web), &said);
            assert_eq!(told, Err(Unexplained::Unaccounted), "{who:?} {said:?}");
        }
    }
}

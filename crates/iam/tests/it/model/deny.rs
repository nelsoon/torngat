//! Deny rules in the model: random ones beside the random grants, and what they mean in words.

use torngat_api::deny::{DenyPrincipal, NewDenyRuleSpec, PermissionSet};
use torngat_api::iam::Identity;
use torngat_iam::{DenyRuleRecord, Format, StoredDenyRule};

use super::*;

/// What lists, reads and deletes the rules, and what lists the suspensions, which no rule denies.
const NEVER_DENIED: [&str; 4] = [
    "iam.denyRules.list",
    "iam.denyRules.get",
    "iam.denyRules.delete",
    "tenancy.suspensions.list",
];

/// Who a rule names, in the words of the plan.
#[derive(Debug, Clone, Copy)]
enum Named {
    All,
    Users,
    Accounts,
    /// The user, or the group, of this number and provider.
    User(usize, usize),
    Group(usize, usize),
}

#[derive(Debug)]
struct Rule {
    spot: Spot,
    /// Made on an earlier object of the name: of a project, as an organization's name has one only.
    old: bool,
    principals: Vec<Named>,
    except: Vec<Named>,
    /// `changes`, or this permission alone.
    only: Option<Permission>,
}

impl Rule {
    /// Mostly one that bears on the question: on a node above it, about the caller.
    fn random(r: &mut Rng, plan: &Plan, p: Permission) -> Self {
        let near: Vec<Spot> = std::iter::successors(Some(plan.asked), |s| plan.above(*s)).collect();
        let home = plan.home(plan.asked);
        let of_home = |s: &Spot| plan.home(*s) == home && !is_folder(plan, *s);
        let all = (0..plan.places.len()).map(Spot::Place).chain([home]);
        let anywhere: Vec<Spot> = all.filter(of_home).collect();
        let near: Vec<Spot> = near.into_iter().filter(of_home).collect();
        let from = if r.one_in(4) || near.is_empty() {
            &anywhere
        } else {
            &near
        };
        let named = |r: &mut Rng| {
            let provider = if r.one_in(4) {
                r.below(plan.providers.len())
            } else {
                plan.provider
            };
            match r.below(6) {
                0 => Named::All,
                1 => Named::Users,
                2 => Named::Accounts,
                3 => Named::User(r.below(2), provider),
                _ => Named::Group(r.below(2), provider),
            }
        };
        let spot = from[r.below(from.len())];
        Self {
            spot,
            old: r.one_in(6) && matches!(spot, Spot::Place(_)),
            principals: (0..1 + r.below(2)).map(|_| named(r)).collect(),
            except: (0..r.below(2))
                .map(|_| named(r))
                .filter(|n| !matches!(n, Named::All))
                .collect(),
            only: match r.below(4) {
                0 | 1 if !p.is_platform() && !NEVER_DENIED.contains(&p.name()) => Some(p),
                2 => Some(Permission::NetworkNetworksDelete),
                _ => None,
            },
        }
    }

    /// Whether it refuses the plan's caller `p` on `target`. `stated`: whether they say their groups.
    fn refuses(&self, plan: &Plan, stated: bool, p: Permission, target: Spot) -> bool {
        let names = |n: &Named, in_doubt: bool| match *n {
            Named::All | Named::Users => true,
            Named::Accounts => false,
            Named::User(user, provider) => provider == plan.provider && user == plan.user,
            Named::Group(group, provider) => {
                let is_in = if stated {
                    plan.groups.contains(&group)
                } else {
                    in_doubt
                };
                provider == plan.provider && is_in
            }
        };
        let changes = !(p.name().ends_with(".get") || p.name().ends_with(".list"));
        !self.old
            && !NEVER_DENIED.contains(&p.name())
            && plan.is_there(self.spot)
            && plan.reaches(self.spot, target)
            && self.principals.iter().any(|n| names(n, true))
            && !self.except.iter().any(|n| names(n, false))
            && self.only.map_or(changes, |only| only == p)
    }

    fn stored(&self, plan: &Plan, n: usize) -> StoredDenyRule {
        let principal = |n: &Named| {
            let of = |id: usize, provider: usize| Identity {
                organization: None,
                organization_uid: None,
                provider: name("corp"),
                provider_uid: Some(uid(300 + provider as u128)),
                id: format!("p{id}"),
            };
            match *n {
                Named::All => DenyPrincipal::All {},
                Named::Users => DenyPrincipal::Users {},
                Named::Accounts => DenyPrincipal::ServiceAccounts {},
                Named::User(id, provider) => DenyPrincipal::User(of(id, provider)),
                Named::Group(id, provider) => DenyPrincipal::Group(of(id, provider)),
            }
        };
        let node_uid = match self.spot {
            _ if self.old => 900,
            Spot::Org(o) => 100 + o as u128,
            Spot::Place(p) => 200 + p as u128,
            Spot::Platform => unreachable!(),
        };
        let named = format!("r{n}");
        let record = DenyRuleRecord {
            v: Format,
            uid: uid(2000 + n as u128),
            name: name(&named),
            node: plan.node(self.spot),
            node_uid: uid(node_uid),
            spec: NewDenyRuleSpec {
                principals: self.principals.iter().map(principal).collect(),
                except: self.except.iter().map(principal).collect(),
                permissions: self.only.iter().map(|p| p.name().to_owned()).collect(),
                sets: self
                    .only
                    .is_none()
                    .then_some(PermissionSet::Changes)
                    .into_iter()
                    .collect(),
                condition: None,
            },
            create_time: time::OffsetDateTime::UNIX_EPOCH,
            created_by: "laptop".to_owned(),
            condition: None,
        };
        StoredDenyRule::decode(&named, &record.encode().unwrap())
    }
}

fn is_folder(plan: &Plan, spot: Spot) -> bool {
    matches!(spot, Spot::Place(p) if !plan.places[p].is_project)
}

/// One question in an organization, with rules: the plan's caller, whose token states their groups
/// or not.
fn each_case_with_rules(
    mut check: impl FnMut(&mut Rng, &Plan, &[Rule], bool, Facts, &Who, Permission, Spot),
) {
    each_case(|r, plan, mut facts, who, p, spot| {
        if spot == Spot::Platform {
            return;
        }
        let rules: Vec<_> = (0..r.below(4)).map(|_| Rule::random(r, plan, p)).collect();
        let stored = rules
            .iter()
            .enumerate()
            .map(|(n, rule)| rule.stored(plan, n));
        facts.rules = Some(stored.collect());
        let (mut who, stated) = (who.clone(), !r.one_in(3));
        if let (Who::User(user), false) = (&mut who, stated) {
            user.groups = Groups::NotStated;
        }
        check(r, plan, &rules, stated, facts, &who, p, spot);
    });
}

/// I15: allowed is what a grant gives and no rule refuses, in every case; the rules are named to who
/// a grant would have allowed and to nobody else, and the administrator's key is never refused.
#[test]
fn the_evaluator_agrees_with_an_independent_model_of_deny_rules() {
    let catalogue = catalogue();
    let (mut allowed, mut by_rule, mut unstated) = (0, 0, 0);
    each_case_with_rules(|_, plan, rules, stated, facts, who, p, spot| {
        let node = plan.node(spot);
        let gives = plan
            .grants
            .iter()
            .any(|g| plan.gives(g, p, spot) && (stated || !g.to_group));
        let refusing = rules
            .iter()
            .enumerate()
            .filter(|(_, r)| r.refuses(plan, stated, p, spot));
        let refusing: Vec<_> = refusing.map(|(n, _)| name(&format!("r{n}"))).collect();
        let answer = decide(&catalogue, &facts, who, p, scope(&node));
        assert_explained((&catalogue, &facts), who, p, &node, &answer);
        match &answer.unwrap() {
            Outcome::Allow { .. } => {
                assert!(
                    gives && refusing.is_empty(),
                    "{p} on {node}: {plan:?} {rules:?}"
                );
                allowed += 1;
            }
            Outcome::Deny {
                rules: named,
                held_by,
                ..
            } if gives => {
                assert_eq!(*named, refusing, "{p} on {node}: {plan:?} {rules:?}");
                assert!(
                    !named.is_empty() && held_by.is_empty(),
                    "{plan:?} {rules:?}"
                );
                by_rule += 1;
                unstated += usize::from(!stated);
            }
            Outcome::Deny { rules, .. } => assert!(rules.is_empty(), "{plan:?}"),
            Outcome::Suspended => panic!("nothing is suspended"),
        }
        let by_key = decide(&catalogue, &facts, &Who::Key, p, scope(&node));
        assert_eq!(by_key, Ok(Outcome::Allow { by: By::AdminKey }));
    });
    // Enough of each for the comparison to mean something.
    let seen = (allowed, by_rule, unstated);
    assert!(allowed > 300 && by_rule > 200 && unstated > 30, "{seen:?}");
}

/// One more rule, whatever it is, never allows what the others do not; without any, the answer is
/// that of the grants alone. The order the rules were read in changes nothing.
#[test]
fn adding_a_rule_never_adds_an_allow() {
    let catalogue = catalogue();
    let mut taken = 0;
    each_case_with_rules(|r, plan, rules, _, mut facts, who, p, spot| {
        let node = plan.node(spot);
        let allows = |facts: &Facts| {
            let answer = decide(&catalogue, facts, who, p, scope(&node)).unwrap();
            matches!(answer, Outcome::Allow { .. })
        };
        let before = allows(&facts);
        let answer = decide(&catalogue, &facts, who, p, scope(&node));
        let more = Rule::random(r, plan, p).stored(plan, rules.len());
        let stored = facts.rules.as_mut().unwrap();
        r.shuffle(stored);
        assert_eq!(decide(&catalogue, &facts, who, p, scope(&node)), answer);
        facts.rules.as_mut().unwrap().push(more);
        let after = allows(&facts);
        assert!(before || !after, "{plan:?} {rules:?}");
        taken += usize::from(before && !after);
        facts.rules = Some(Vec::new());
        assert!(allows(&facts) || !before, "{plan:?} {rules:?}");
    });
    assert!(taken > 50, "{taken} taken away");
}

//! The model with custom roles, drawn under the names of predefined ones on purpose: a table by
//! name and owner says what each holds, and nothing of the evaluator's.

use std::collections::BTreeSet;

use torngat_api::iam::RoleOwner;
use torngat_iam::{CustomOwner, Format, StoredRole, decode_roles};

use super::*;
use crate::world::role;

const NAMES: [&str; 5] = ["viewer", "editor", "admin", "net-ops", "billing"];

/// A custom role of the owner that the question is about.
#[derive(Debug, Clone)]
struct Made {
    name: &'static str,
    uid: u128,
    holds: BTreeSet<Permission>,
    /// It holds a name that no version knows, too, and one that only predefined roles hold.
    unknown: bool,
    damaged: bool,
}

/// A grant on the question's chain that names a custom role: its id, the name and the uid.
#[derive(Debug)]
struct Names {
    grant: usize,
    name: &'static str,
    uid: u128,
}

fn made(r: &mut Rng, p: Permission, on_platform: bool) -> Vec<Made> {
    let mut all = Vec::new();
    for (i, name) in NAMES.into_iter().enumerate() {
        if r.one_in(3) {
            continue;
        }
        let may = |q: &Permission| q.class() == torngat_iam::Class::Open;
        let ours = |q: &Permission| may(q) && q.is_platform() == on_platform;
        let mut holds: BTreeSet<_> = (0..1 + r.below(4))
            .map(|_| Permission::ALL[r.below(Permission::ALL.len())])
            .filter(ours)
            .collect();
        if ours(&p) && r.one_in(2) {
            holds.insert(p);
        }
        all.push(Made {
            name,
            uid: 700 + i as u128,
            holds,
            unknown: r.one_in(4),
            damaged: r.one_in(6),
        });
    }
    all
}

fn catalogue_of(roles: &[Made], owner: &CustomOwner) -> Catalogue {
    let at = time::OffsetDateTime::UNIX_EPOCH;
    let rows: Vec<_> = roles
        .iter()
        .map(|m| {
            let mut permissions: BTreeSet<_> =
                m.holds.iter().map(|p| p.name().to_owned()).collect();
            if m.unknown {
                permissions.insert("compute.instances.dance".to_owned());
                if *owner == CustomOwner::Platform {
                    let closed = Permission::PlatformJoinTokensCreate;
                    permissions.insert(closed.name().to_owned());
                }
            }
            let stored = StoredRole {
                v: Format,
                uid: uid(m.uid),
                name: role(m.name),
                title: String::new(),
                description: String::new(),
                permissions,
                create_time: at,
                created_by: "laptop".to_owned(),
                update_time: at,
                updated_by: "laptop".to_owned(),
            };
            let mut value = stored.encode().unwrap().unwrap();
            if m.damaged {
                value.pop();
            }
            (m.name, value)
        })
        .collect();
    let rows = rows.iter().map(|(name, value)| (*name, value.as_slice()));
    let stored = decode_roles(owner, rows);
    catalogue().with_stored(stored).unwrap()
}

/// One question, some of whose grants name custom roles instead of the plan's.
struct Case<'a> {
    plan: &'a Plan,
    facts: Facts,
    who: &'a Who,
    p: Permission,
    spot: Spot,
    owner: CustomOwner,
    roles: Vec<Made>,
    names: Vec<Names>,
}

impl Case<'_> {
    fn allowed(&self, roles: &[Made]) -> bool {
        let node = self.plan.node(self.spot);
        let catalogue = catalogue_of(roles, &self.owner);
        let got = decide(&catalogue, &self.facts, self.who, self.p, scope(&node)).unwrap();
        matches!(got, Outcome::Allow { .. })
    }

    /// The model's answer.
    fn expected(&self) -> bool {
        let gives = |(i, g): (usize, &Grant)| {
            let Some(named) = self.names.iter().find(|n| n.grant == i) else {
                return self.plan.gives(g, self.p, self.spot);
            };
            // Everything of the grant but its role: as one that holds what is asked.
            let (role, asked) = if self.spot == Spot::Platform {
                ("platform.admin", Permission::PlatformNodesGet)
            } else {
                ("admin", Permission::ComputeInstancesGet)
            };
            let sure = Grant { role, ..*g };
            let table = self.roles.iter().find(|m| m.name == named.name);
            self.plan.gives(&sure, asked, self.spot)
                && table
                    .is_some_and(|m| m.uid == named.uid && !m.damaged && m.holds.contains(&self.p))
        };
        self.plan.grants.iter().enumerate().any(gives)
    }
}

fn each_custom_case(mut check: impl FnMut(&mut Rng, &Case<'_>)) {
    each_case(|r, plan, mut facts, who, p, spot| {
        let owner = match plan.node(plan.home(spot)) {
            Node::Organization { org } => CustomOwner::Organization(org),
            _ => CustomOwner::Platform,
        };
        let roles = made(r, p, spot == Spot::Platform);
        let mut names = Vec::new();
        for b in facts.chain.iter_mut().flat_map(|on| &mut on.bindings) {
            if r.one_in(3) {
                continue;
            }
            let b = b.binding.as_mut().unwrap();
            let named = Names {
                grant: (b.metadata.uid.as_u128() - 1000) as usize,
                name: NAMES[r.below(NAMES.len())],
                uid: 0,
            };
            let there = roles.iter().find(|m| m.name == named.name);
            // Of an earlier role of the name, sometimes.
            let uid_named = match there {
                Some(m) if !r.one_in(5) => m.uid,
                _ => 799,
            };
            b.spec.role = role(named.name);
            b.spec.role_owner = Some(match owner {
                CustomOwner::Platform => RoleOwner::Platform,
                CustomOwner::Organization(_) => RoleOwner::Organization,
            });
            b.spec.role_uid = Some(uid(uid_named));
            names.push(Names {
                uid: uid_named,
                ..named
            });
        }
        let case = Case {
            plan,
            facts,
            who,
            p,
            spot,
            owner,
            roles,
            names,
        };
        check(r, &case);
    });
}

/// X37: every decision is what the table by name and owner says, for a role with an owner and for
/// a predefined one of the same name.
#[test]
fn the_evaluator_tells_roles_of_one_name_apart() {
    let (mut allowed, mut refused) = (0, 0);
    each_custom_case(|_, case| {
        let want = case.expected();
        let got = case.allowed(&case.roles);
        assert_eq!(
            got, want,
            "{} : {:?} {:?} {:?}",
            case.p, case.plan, case.roles, case.names
        );
        *(if got { &mut allowed } else { &mut refused }) += 1;
    });
    assert!(allowed > 500, "{allowed} allowed");
    assert!(refused > 5_000, "{refused} refused");
}

/// X37 (3.9): taking a role's record away, damaging it, or taking one name out of its list never
/// adds an allow.
#[test]
fn passing_a_role_over_never_widens() {
    let mut lost = 0;
    each_custom_case(|r, case| {
        if case.roles.is_empty() {
            return;
        }
        let before = case.allowed(&case.roles);
        let mut less = case.roles.clone();
        let at = r.below(less.len());
        match r.below(3) {
            0 => {
                less.remove(at);
            }
            1 => less[at].damaged = true,
            _ => {
                let holds: Vec<_> = less[at].holds.iter().copied().collect();
                if !holds.is_empty() {
                    less[at].holds.remove(&holds[r.below(holds.len())]);
                }
            }
        }
        let after = case.allowed(&less);
        assert!(before || !after, "{}: {:?}", case.p, case.plan);
        lost += usize::from(before && !after);
    });
    assert!(lost > 50, "{lost} lost what they had");
}

//! The evaluator against a small model written another way: it knows no chain, no facts and no
//! catalogue, only a plan of who was given what where, and what the roles mean in words.

mod custom;
mod deny;

use std::collections::BTreeSet;

use torngat_api::iam::{ACCOUNT_KEY_ROLE, Node, NodeKind};
use torngat_api::identity::Groups;
use torngat_api::tenancy::{State, StateKey};
use torngat_iam::{
    By, Catalogue, Facts, Outcome, Permission, PersonOwner, Provider, StoredBinding, Undecided,
    Who, decide, formulas_asked, is_last_administrator, may_give, standing,
};

use crate::roles::net_ops;
use crate::world::{
    DAMAGES, World, active, assert_explained, condition, folder, name, of_org, org, outsider,
    person, person_of, principal, project, role, scope, stored, uid,
};

/// splitmix64: a failure is found again by its seed.
pub(crate) struct Rng(pub(crate) u64);

impl Rng {
    pub(crate) fn below(&mut self, n: usize) -> usize {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        ((z ^ (z >> 31)) % n as u64) as usize
    }

    pub(crate) fn one_in(&mut self, n: usize) -> bool {
        self.below(n) == 0
    }

    fn shuffle<T>(&mut self, v: &mut [T]) {
        for i in (1..v.len()).rev() {
            v.swap(i, self.below(i + 1));
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Spot {
    Platform,
    Org(usize),
    /// A folder or a project.
    Place(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Life {
    Here,
    Deleting,
    Gone,
}

#[derive(Debug)]
struct Place {
    org: usize,
    inside: Option<usize>,
    is_project: bool,
    life: Life,
}

#[derive(Debug)]
struct Grant {
    spot: Spot,
    /// Made on an earlier object of the name.
    old: bool,
    role: &'static str,
    provider: usize,
    /// Whether it says the organization of the provider, as one for a guest does.
    outside: bool,
    to_group: bool,
    to: usize,
}

#[derive(Debug)]
struct Plan {
    /// Where the caller asks.
    asked: Spot,
    orgs: [Life; 2],
    /// Whether the two let in each other's people.
    agreed: bool,
    places: Vec<Place>,
    /// Whose each is, whether it is disabled, and whether it was deleted.
    providers: Vec<(Spot, bool, bool)>,
    grants: Vec<Grant>,
    /// The caller: a user of this provider, and the groups they are in.
    provider: usize,
    user: usize,
    groups: Vec<usize>,
}

const ROLES: [&str; 8] = [
    "viewer",
    "editor",
    "admin",
    "auditor",
    ACCOUNT_KEY_ROLE,
    "net-ops",
    "platform.viewer",
    "platform.admin",
];

impl Plan {
    fn random(r: &mut Rng) -> Self {
        let life = |r: &mut Rng| match r.below(12) {
            0 => Life::Gone,
            1 => Life::Deleting,
            _ => Life::Here,
        };
        let mut places: Vec<Place> = Vec::new();
        let mut depths = Vec::new();
        for _ in 0..r.below(9) {
            let org = r.below(2);
            let is_project = r.one_in(2);
            let folders: Vec<usize> = (0..places.len())
                .filter(|p| {
                    let up: &Place = &places[*p];
                    up.org == org && !up.is_project && up.life != Life::Gone
                })
                .filter(|p| is_project || depths[*p] < 4)
                .collect();
            let inside =
                (!folders.is_empty() && !r.one_in(4)).then(|| folders[r.below(folders.len())]);
            depths.push(inside.map_or(1, |p| depths[p] + 1));
            // What is gone is in no folder.
            let life = match life(r) {
                Life::Gone if inside.is_some() => Life::Deleting,
                life => life,
            };
            places.push(Place {
                org,
                inside,
                is_project,
                life,
            });
        }
        let homes = [
            Spot::Org(0),
            Spot::Org(0),
            Spot::Org(1),
            Spot::Platform,
            Spot::Platform,
        ];
        let providers = homes.map(|home| (home, r.one_in(6), r.one_in(8))).to_vec();
        let mut plan = Self {
            orgs: [life(r), life(r)],
            agreed: false,
            asked: match r.below(3 + places.len()) {
                0 => Spot::Platform,
                n @ 1..=2 => Spot::Org(n - 1),
                n => Spot::Place(n - 3),
            },
            places,
            provider: r.below(providers.len()),
            providers,
            grants: Vec::new(),
            user: r.below(2),
            groups: (0..2).filter(|_| r.one_in(2)).collect(),
        };
        // Mostly a caller who is at home where they ask, and grants that bear on the question:
        // else hardly any is allowed.
        while plan.providers[plan.provider].0 != plan.home(plan.asked) && !r.one_in(8) {
            plan.provider = r.below(plan.providers.len());
        }
        let near: Vec<Spot> = std::iter::successors(Some(plan.asked), |s| plan.above(*s)).collect();
        for _ in 0..r.below(8) {
            let bears = r.one_in(2);
            plan.grants.push(Grant {
                spot: match r.below(3 + plan.places.len()) {
                    _ if bears => near[r.below(near.len())],
                    0 => Spot::Platform,
                    n @ 1..=2 => Spot::Org(n - 1),
                    n => Spot::Place(n - 3),
                },
                old: r.one_in(6),
                role: ROLES[r.below(ROLES.len())],
                provider: if bears {
                    plan.provider
                } else {
                    r.below(plan.providers.len())
                },
                outside: false,
                to_group: r.one_in(2),
                to: r.below(2),
            });
        }
        plan
    }

    /// The same where people of the two organizations may be let into the other: mostly a caller of one
    /// who asks in the other, and grants that say where who they are for is from.
    fn with_guests(r: &mut Rng) -> Self {
        let mut plan = Self::random(r);
        plan.agreed = !r.one_in(4);
        let here = plan.home(plan.asked);
        if here != Spot::Platform && !r.one_in(4) {
            let before = plan.provider;
            while [here, Spot::Platform].contains(&plan.providers[plan.provider].0) {
                plan.provider = r.below(plan.providers.len());
            }
            for g in plan.grants.iter_mut().filter(|g| g.provider == before) {
                g.provider = plan.provider;
            }
        }
        for n in 0..plan.grants.len() {
            let from = plan.providers[plan.grants[n].provider].0;
            let is_theirs = from != plan.home(plan.grants[n].spot);
            // The platform has no name to say.
            plan.grants[n].outside = from != Spot::Platform && is_theirs != r.one_in(6);
        }
        plan
    }

    fn above(&self, spot: Spot) -> Option<Spot> {
        match spot {
            Spot::Platform | Spot::Org(_) => None,
            Spot::Place(p) => Some(match self.places[p].inside {
                Some(folder) => Spot::Place(folder),
                None => Spot::Org(self.places[p].org),
            }),
        }
    }

    /// The organization a spot is in, or the platform.
    fn home(&self, spot: Spot) -> Spot {
        self.above(spot).map_or(spot, |up| self.home(up))
    }

    /// Whether a grant on `spot` reaches `target`.
    fn reaches(&self, spot: Spot, target: Spot) -> bool {
        spot == target || self.above(target).is_some_and(|up| self.reaches(spot, up))
    }

    fn is_there(&self, spot: Spot) -> bool {
        match spot {
            Spot::Platform => true,
            Spot::Org(o) => self.orgs[o] != Life::Gone,
            Spot::Place(p) => self.places[p].life != Life::Gone && self.is_there(self.home(spot)),
        }
    }

    /// Whether the grant gives the caller `p` on `target`.
    fn gives(&self, g: &Grant, p: Permission, target: Spot) -> bool {
        let (home, disabled, deleted) = self.providers[g.provider];
        let to_caller = if g.to_group {
            self.groups.contains(&g.to)
        } else {
            g.to == self.user
        };
        // There is only ever one platform, so no grant is of an earlier one.
        let of_this_object = !g.old || g.spot == Spot::Platform;
        // Of the organization that the grant is in; or of the other one, which it says, and both agree.
        let here = self.home(g.spot);
        let is_from_there = if g.outside {
            let of_organizations = here != Spot::Platform && home != Spot::Platform;
            self.agreed && of_organizations && home != here && self.is_there(home)
        } else {
            home == here
        };
        self.reaches(g.spot, target)
            && self.is_there(g.spot)
            && of_this_object
            && is_from_there
            && !disabled
            && !deleted
            && g.provider == self.provider
            && to_caller
            && means(g.role, p.name(), self.node(g.spot).kind())
    }

    fn node(&self, spot: Spot) -> Node {
        let org_name = |o: usize| ["acme", "umbrella"][o];
        match spot {
            Spot::Platform => Node::Platform {},
            Spot::Org(o) => org(org_name(o)),
            Spot::Place(p) => {
                let place = &self.places[p];
                let make = if place.is_project { project } else { folder };
                make(org_name(place.org), &format!("n{p}"))
            }
        }
    }

    fn world(&self) -> World {
        let state = |life, id| {
            let at = time::OffsetDateTime::UNIX_EPOCH;
            let state = match life {
                Life::Here => State::Active,
                Life::Deleting => State::Deleting(at),
                Life::Gone => State::Gone(at),
            };
            Some(StateKey { uid: id, state })
        };
        let mut world = World::default();
        if self.agreed {
            let (acme, umbrella) = (self.node(Spot::Org(0)), self.node(Spot::Org(1)));
            world.agreed = vec![(acme.clone(), umbrella.clone()), (umbrella, acme)];
        }
        for (o, life) in self.orgs.iter().enumerate() {
            let state = state(*life, uid(100 + o as u128));
            world.nodes.push((self.node(Spot::Org(o)), None, state));
        }
        for (p, place) in self.places.iter().enumerate() {
            // A folder or a project that is gone leaves no state key.
            if place.life != Life::Gone {
                let inside = place.inside.map(|f| name(&format!("n{f}")));
                let state = state(place.life, uid(200 + p as u128));
                world.nodes.push((self.node(Spot::Place(p)), inside, state));
            }
        }
        for (i, (home, disabled, deleted)) in self.providers.iter().enumerate() {
            if !deleted {
                let provider = Provider {
                    uid: uid(300 + i as u128),
                    disabled: *disabled,
                };
                world.providers.push((self.node(*home), provider));
            }
        }
        for (i, g) in self.grants.iter().enumerate() {
            let to = format!("{}p{}", if g.to_group { "group:" } else { "" }, g.to);
            let provider = 300 + g.provider as u128;
            let to = match self.providers[g.provider].0 {
                Spot::Org(o) if g.outside => {
                    outsider((["acme", "umbrella"][o], 100 + o as u128), provider, &to)
                }
                _ => principal(provider, &to),
            };
            world.grant(1000 + i as u128, &self.node(g.spot), g.role, to);
            world.bindings[i].node_uid = match g.spot {
                Spot::Platform => None,
                _ if g.old => Some(uid(900)),
                Spot::Org(o) => Some(uid(100 + o as u128)),
                Spot::Place(p) => Some(uid(200 + p as u128)),
            };
        }
        world
    }

    /// The caller as the principal of a request, of an organization or of the platform.
    fn who(&self) -> Who {
        let owner = match self.providers[self.provider].0 {
            Spot::Org(o) => of_org(["acme", "umbrella"][o], 100 + o as u128),
            _ => PersonOwner::Platform,
        };
        let groups = self.groups.iter().map(|g| format!("p{g}")).collect();
        let (provider, id) = (300 + self.provider as u128, format!("p{}", self.user));
        Who::from(&person_of(owner, provider, &id, Groups::Stated(groups)))
    }
}

/// What each role means, in words: from the permission's name, not from the catalogue.
pub fn means(role: &str, permission: &str, on: NodeKind) -> bool {
    let on_platform = on == NodeKind::Platform;
    let platform = permission.starts_with("platform.");
    let reads = permission.ends_with(".get") || permission.ends_with(".list");
    let any = |words: &[&str]| words.iter().any(|w| permission.contains(w));
    if platform != on_platform {
        return false;
    }
    // The accounts and their keys, where the accounts are, but not to change them.
    if role == ACCOUNT_KEY_ROLE {
        let of_accounts = permission.starts_with("iam.serviceAccounts.") && reads;
        let of_keys = permission.starts_with("iam.serviceAccountKeys.");
        return on == NodeKind::Organization && (of_accounts || of_keys);
    }
    // Who can sign in and who may do what.
    let access = permission.starts_with("iam.");
    // The tags there are, for everyone.
    if permission == "iam.tagKeys.list" {
        return ["viewer", "editor", "admin", "auditor"].contains(&role);
    }
    match role {
        "viewer" => !platform && !access && reads,
        // An organization or a project itself is its administrator's to change, to move and to delete, a
        // folder only to move and to delete (owner's decisions Q653 a and Q836 a).
        "editor" => {
            let itself = [".update", ".move", ".delete"]
                .iter()
                .any(|v| permission.ends_with(v) && permission != "tenancy.folders.update");
            !platform && !access && !(permission.starts_with("tenancy.") && itself)
        }
        "admin" => !platform,
        "auditor" => (access || permission.starts_with("tenancy.")) && reads,
        "net-ops" => permission.starts_with("network."),
        "platform.viewer" => {
            let secret = [
                "Settings.",
                "joinTokens.",
                "nodeRegistrations.",
                "adminKeys.",
                // Not secret, but every project's (owner's decision Q652 a).
                "placement.list",
            ];
            platform && reads && !any(&secret)
        }
        "platform.admin" => {
            platform
                && !any(&[
                    "adminKeys.",
                    "backup.",
                    "members.forget",
                    "nodes.makeController",
                    "organizations.recoverEmergencyAccount",
                    "accessRequests.create",
                    "accessRequests.cancel",
                    "accessRequests.revoke",
                ])
        }
        _ => false,
    }
}

const CASES: u64 = 20_000;

/// Runs `check` on one question about each of many plans: what is read for it, the caller, the
/// permission and the node.
fn each_case(check: impl FnMut(&mut Rng, &Plan, Facts, &Who, Permission, Spot)) {
    each_case_of(Plan::random, check);
}

/// The same of plans that `plan` makes.
fn each_case_of(
    plan: fn(&mut Rng) -> Plan,
    mut check: impl FnMut(&mut Rng, &Plan, Facts, &Who, Permission, Spot),
) {
    for seed in 0..CASES {
        let mut r = Rng(seed);
        let plan = plan(&mut r);
        let spot = plan.asked;
        // Mostly a permission that is asked on such a node.
        let p = loop {
            let p = Permission::ALL[r.below(Permission::ALL.len())];
            if p.is_platform() == (spot == Spot::Platform) || r.one_in(20) {
                break p;
            }
        };
        let facts = plan.world().facts(&plan.node(spot));
        check(&mut r, &plan, facts, &plan.who(), p, spot);
    }
}

fn catalogue() -> Catalogue {
    Catalogue::predefined().with([net_ops()]).unwrap()
}

/// The same answer as the model in every case. An allow names, for the log, a grant that gives it;
/// a refusal names the same roles whatever is stored.
#[test]
fn the_evaluator_agrees_with_an_independent_model() {
    let catalogue = catalogue();
    let (mut allowed, mut refused, mut to_operators) = (0, 0, 0);
    each_case(|_, plan, facts, who, p, spot| {
        let node = plan.node(spot);
        let gives: Vec<_> = (0..plan.grants.len())
            .filter(|g| plan.gives(&plan.grants[*g], p, spot))
            .map(|g| uid(1000 + g as u128))
            .collect();
        let got = decide(&catalogue, &facts, who, p, scope(&node));
        assert_explained((&catalogue, &facts), who, p, &node, &got);
        match got.unwrap() {
            Outcome::Allow {
                by: By::Binding { id, .. },
            } => {
                assert!(gives.contains(&id), "{p} on {node}: {plan:?}");
                allowed += 1;
                to_operators += usize::from(spot == Spot::Platform);
            }
            Outcome::Allow { by } => panic!("a user allowed by {by:?}"),
            Outcome::Frozen => panic!("nothing is frozen"),
            Outcome::Deny {
                held_by,
                rules,
                missing_tags,
            } => {
                assert!(rules.is_empty() && missing_tags.is_empty());
                assert!(gives.is_empty(), "{p} on {node}: {plan:?}");
                let holds = |r: &&str| means(r, p.name(), node.kind());
                let known: Vec<_> = ROLES.into_iter().filter(holds).collect();
                let held_by: Vec<_> = held_by.iter().map(|r| r.as_str()).collect();
                assert_eq!(held_by, known, "{p} on {node}");
                refused += 1;
            }
        }
    });
    // Enough of both for the comparison to mean something.
    assert!(allowed > 500, "{allowed} allowed");
    assert!(refused > 5_000, "{refused} refused");
    assert!(to_operators > 100, "{to_operators} allowed on the platform");
}

/// I3: the same where each organization may let in the other's people: a guest has what the grants that
/// name them with their organization give, conditional ones when their formula is true, and nobody else
/// has anything of those.
#[test]
fn guests_have_what_the_model_says() {
    let catalogue = catalogue();
    let (mut guests, mut refused, mut asked_of) = (0, 0, 0);
    each_case_of(Plan::with_guests, |r, plan, mut facts, who, p, spot| {
        let node = plan.node(spot);
        let gives = |g: &usize| plan.gives(&plan.grants[*g], p, spot);
        let gives: Vec<_> = (0..plan.grants.len()).filter(gives).collect();
        let got = decide(&catalogue, &facts, who, p, scope(&node)).unwrap();
        let told = format!("{p} on {node}: {plan:?}: {got:?}");
        let is_guest = plan.providers[plan.provider].0 != plan.home(spot);
        match &got {
            Outcome::Allow {
                by: By::Binding { id, .. },
            } => {
                let g = id.as_u128() as usize - 1000;
                assert!(gives.contains(&g), "{told}");
                assert_eq!(plan.grants[g].outside, is_guest, "{told}");
                guests += usize::from(is_guest);
            }
            Outcome::Deny { .. } => {
                assert!(gives.is_empty(), "{told}");
                refused += usize::from(is_guest);
            }
            other => panic!("{told}: {other:?}"),
        }

        // Each with a condition: the formulas asked are those of the grants that would give it.
        let of = |b: &StoredBinding| b.binding.as_ref().unwrap().uid.as_u128() as usize - 1000;
        for b in facts.chain.iter_mut().flat_map(|on| &mut on.bindings) {
            let text = of(b).to_string();
            b.binding.as_mut().unwrap().condition = Some(condition(&text));
        }
        let formulas = formulas_asked(&catalogue, &facts, who, p, None, scope(&node)).unwrap();
        let asked: BTreeSet<_> = formulas.keys().map(|f| f.text.clone()).collect();
        let want: BTreeSet<_> = gives.iter().map(ToString::to_string).collect();
        assert_eq!(asked, want, "{told}");
        asked_of += usize::from(is_guest && !asked.is_empty());
        let answer = r.one_in(2);
        let formulas: Vec<_> = formulas.into_keys().cloned().collect();
        let answers = formulas.into_iter().map(|f| (f, answer.into()));
        facts.answers.extend(answers);
        let after = decide(&catalogue, &facts, who, p, scope(&node));
        assert_explained((&catalogue, &facts), who, p, &node, &after);
        let allowed = matches!(after.unwrap(), Outcome::Allow { .. });
        assert_eq!(allowed, answer && !gives.is_empty(), "{told}");
    });
    assert!(
        guests > 500 && refused > 5_000 && asked_of > 500,
        "{guests}, {refused}, {asked_of}"
    );
}

/// One more grant, whatever it is, never takes away what the others give.
#[test]
fn adding_a_grant_never_removes_an_allow() {
    let catalogue = catalogue();
    let mut allowed = 0;
    each_case(|r, plan, mut facts, who, p, spot| {
        let node = plan.node(spot);
        let before = decide(&catalogue, &facts, who, p, scope(&node)).unwrap();
        if let Outcome::Deny { .. } = before {
            return;
        }
        let at = r.below(facts.chain.len());
        let on = &mut facts.chain[at];
        // No grant is made on a node that is not there.
        if on.state.is_none() && on.node != (Node::Platform {}) {
            return;
        }
        let mut one = World {
            nodes: vec![(on.node.clone(), None, on.state)],
            ..World::default()
        };
        let to = principal(300 + r.below(5) as u128, ["p0", "group:p1"][r.below(2)]);
        one.grant(
            1 + r.below(5000) as u128,
            &on.node,
            ROLES[r.below(ROLES.len())],
            to,
        );
        on.bindings.extend(one.bindings.iter().map(stored));
        let after = decide(&catalogue, &facts, who, p, scope(&node)).unwrap();
        assert!(matches!(after, Outcome::Allow { .. }), "{plan:?}");
        allowed += 1;
    });
    assert!(allowed > 500, "{allowed} allowed");
}

/// The order the records were read in changes nothing, the grant named for the log included.
#[test]
fn the_order_of_the_records_does_not_matter() {
    let catalogue = catalogue();
    each_case(|r, plan, mut facts, who, p, spot| {
        let node = plan.node(spot);
        let before = decide(&catalogue, &facts, who, p, scope(&node));
        for on in &mut facts.chain {
            r.shuffle(&mut on.bindings);
        }
        r.shuffle(&mut facts.providers);
        let after = decide(&catalogue, &facts, who, p, scope(&node));
        assert_eq!(before, after, "{plan:?}");
    });
}

/// I12: a damaged grant changes no decision: the answer is the one without it, so nobody gets more
/// and nobody gets less. Often it would have allowed, had it not been damaged.
#[test]
fn a_damaged_grant_never_widens_a_decision() {
    let catalogue = catalogue();
    let mut lost = 0;
    each_case(|r, plan, mut intact, who, p, spot| {
        let node = plan.node(spot);
        let ask = |facts| decide(&catalogue, facts, who, p, scope(&node)).unwrap();
        let at = r.below(intact.chain.len());
        let on = &mut intact.chain[at];
        let mut one = World {
            nodes: vec![(on.node.clone(), None, on.state)],
            ..World::default()
        };
        let role = ["admin", "platform.admin"][usize::from(spot == Spot::Platform)];
        let to = principal(300 + plan.provider as u128, &format!("p{}", plan.user));
        one.grant(5000, &on.node, role, to);
        on.bindings.extend(one.bindings.iter().map(stored));
        let (mut damaged, mut without) = (intact.clone(), intact.clone());
        for (d, w) in damaged.chain.iter_mut().zip(&mut without.chain) {
            for i in (0..w.bindings.len()).rev() {
                if w.bindings[i].id == uid(5000).to_string() || r.one_in(4) {
                    w.bindings.remove(i);
                    DAMAGES[r.below(DAMAGES.len())].0(&mut d.bindings[i]);
                }
            }
        }
        let answer = ask(&damaged);
        assert_eq!(answer, ask(&without), "{p} on {node}: {plan:?}");
        let refused = matches!(answer, Outcome::Deny { .. });
        lost += usize::from(refused && matches!(ask(&intact), Outcome::Allow { .. }));
    });
    assert!(lost > 500, "{lost} would have been allowed");
}

/// Grants with a condition, each answered with true, with false or not at all: the caller is allowed
/// when one that is always given or whose condition is true allows them; when none does and one has no
/// answer, nothing is decided; else the refusal is the one without them. What is asked is those that
/// could make the difference. None of them counts for giving a role, nor as the last administrator.
#[test]
fn a_condition_without_a_clear_answer_never_allows() {
    let catalogue = catalogue();
    let (mut met, mut unmet, mut open) = (0, 0, 0);
    each_case(|r, plan, mut facts, who, p, spot| {
        let node = plan.node(spot);
        let role = role(ROLES[r.below(ROLES.len())]);
        // Of each, whether it has no condition; else the answer, if there is one.
        let kinds = [Err(()), Ok(None), Ok(Some(false)), Ok(Some(true))];
        let when: Vec<_> = plan.grants.iter().map(|_| kinds[r.below(4)]).collect();
        // Some have the same formula, and so the same answer.
        let text = |g: usize| when[g].ok().map(|answer| format!("{answer:?} {}", g % 3));
        let of = |b: &StoredBinding| b.binding.as_ref().unwrap().uid.as_u128() as usize - 1000;
        let mut always = facts.clone();
        for on in &mut always.chain {
            on.bindings.retain(|b| when[of(b)].is_err());
        }
        for b in facts.chain.iter_mut().flat_map(|on| &mut on.bindings) {
            let g = of(b);
            let b = b.binding.as_mut().unwrap();
            b.condition = text(g).map(|text| condition(&text));
            if let (Some(formula), Ok(Some(answer))) = (b.formula(), when[g]) {
                facts.answers.insert(formula.clone(), answer.into());
            }
        }
        let could = |g: &usize| plan.gives(&plan.grants[*g], p, spot);
        let could: Vec<_> = (0..plan.grants.len()).filter(could).collect();
        let any = |w| could.iter().any(|g| when[*g] == w);
        let got = decide(&catalogue, &facts, who, p, scope(&node));
        assert_explained((&catalogue, &facts), who, p, &node, &got);
        let told = format!("{p} on {node}: {plan:?}, {when:?}");
        if any(Err(())) || any(Ok(Some(true))) {
            assert!(matches!(got, Ok(Outcome::Allow { .. })), "{told}: {got:?}");
            met += usize::from(!any(Err(())));
        } else if any(Ok(None)) {
            assert_eq!(got, Err(Undecided::NoAnswer), "{told}");
            open += 1;
        } else {
            let without = decide(&catalogue, &always, who, p, scope(&node));
            assert_eq!(got, without, "{told}");
            assert!(matches!(got, Ok(Outcome::Deny { .. })), "{told}: {got:?}");
            unmet += usize::from(!could.is_empty());
        }

        let asked = formulas_asked(&catalogue, &facts, who, p, None, scope(&node)).unwrap();
        let asked: Vec<_> = asked.keys().map(|f| f.text.clone()).collect();
        // None when one of them has no condition.
        let differ: Option<BTreeSet<_>> = could.iter().map(|g| text(*g)).collect();
        let differ: Vec<_> = differ.unwrap_or_default().into_iter().collect();
        assert_eq!(asked, differ, "{told}");

        let gives = |facts| may_give(&catalogue, facts, who, &role, scope(&node));
        assert_eq!(gives(&facts), gives(&always), "{told}");
        for (on, always) in facts.chain.iter().zip(&always.chain) {
            for b in &on.bindings {
                let last =
                    |on| is_last_administrator(&catalogue, on, &facts.providers, |_| false, &b.id);
                assert_eq!(last(on), last(always), "{told}");
            }
        }
    });
    assert!(
        met > 200 && unmet > 200 && open > 200,
        "{met}, {unmet}, {open}"
    );
}

/// As many formulas as can be stored are asked in one decision, one that several grants have once; of
/// one more none is asked.
#[test]
fn the_formulas_of_a_decision_are_bounded() {
    let acme = org("acme");
    let mut w = World {
        nodes: vec![(acme.clone(), None, active(1))],
        ..World::default()
    };
    let provider = Provider {
        uid: uid(10),
        disabled: false,
    };
    w.providers.push((acme.clone(), provider));
    let ann = Who::from(&person(10, "ann", Groups::NotStated));
    let mut asked = |formulas: u128| {
        w.bindings.clear();
        // As many role bindings as a node can have.
        for n in 0..256 {
            w.grant(100 + n, &acme, "viewer", principal(10, "ann"));
            w.bindings.last_mut().unwrap().condition = Some(condition(&(n % formulas).to_string()));
        }
        let read = Permission::ComputeInstancesGet;
        let facts = w.facts(&acme);
        let asked = formulas_asked(&catalogue(), &facts, &ann, read, None, scope(&acme));
        asked.map(|a| a.len())
    };
    assert_eq!(asked(224), Ok(224));
    assert_eq!(asked(225), Err(Undecided::TooManyFormulas));
}

/// Tags and the time are there for what is to come (#559): whatever they are, each answer is the one
/// without them: a decision, who may give a role, why a grant gives nothing, and which grant is the last
/// administrator's.
#[test]
fn tags_and_the_time_change_no_decision() {
    let catalogue = catalogue();
    let (mut allowed, mut tagged) = (0, 0);
    each_case(|r, plan, mut facts, who, p, spot| {
        let node = plan.node(spot);
        let role = role(ROLES[r.below(ROLES.len())]);
        let ask = |facts: &Facts| {
            let given = facts.chain.iter().flat_map(|on| {
                let each = on.bindings.iter();
                each.map(|b| {
                    let why = standing(&catalogue, on, &facts.providers, &facts.outside, b);
                    let last =
                        is_last_administrator(&catalogue, on, &facts.providers, |_| false, &b.id);
                    (why, last)
                })
            });
            (
                decide(&catalogue, facts, who, p, scope(&node)),
                may_give(&catalogue, facts, who, &role, scope(&node)),
                given.collect::<Vec<_>>(),
            )
        };
        let before = ask(&facts);
        for on in &mut facts.chain {
            let count = r.below(3);
            tagged += count;
            let keys = (0..count).map(|key| uid(400 + key as u128));
            on.tags = Some(
                keys.map(|key| (key, uid(410 + r.below(3) as u128)))
                    .collect(),
            );
        }
        let at = i64::try_from(r.below(4_000_000_000)).unwrap();
        facts.now = Some(time::OffsetDateTime::from_unix_timestamp(at).unwrap());
        let after = ask(&facts);
        assert_eq!(before, after, "{plan:?}");
        allowed += usize::from(matches!(after.0, Ok(Outcome::Allow { .. })));
    });
    assert!(allowed > 500 && tagged > 5_000, "{allowed}, {tagged}");
}

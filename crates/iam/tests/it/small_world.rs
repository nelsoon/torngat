//! Every question there is in a small world, against a model of its own.
//!
//! The model ([`Case::expected`], [`is_whole`]) is written from the rules in
//! docs/SECURITY-NOTES.md (I3, I4, I6, I9, I10, I12) and docs/ARCHITECTURE.md, not from the evaluator:
//! it shares the types with it and nothing else. What a role means is `model.rs`'s [`means`].
//!
//! The world: the organization `acme` with the project `web` in the folder `eng` and the project `db`
//! at its top; the organization `umbrella`; the platform; two identity providers of `acme` and one of
//! each of the others. Nothing is drawn by chance. Each test goes through all of its size and asserts
//! how many questions that is, so that the world does not shrink unseen.
//!
//! Left out because another question is the same but for a name, each with the reason:
//! - *What is asked in `umbrella`*: the two organizations differ in name and uid only, and rules compare
//!   those and prefer none. Callers and grantees of `umbrella` are there.
//! - *A caller who is not `ann` of a first provider, or whose group is not `staff`*: identifiers and
//!   uids are only compared. Grants to `bob`, to `other` and to who is of another provider are there.
//! - *A grant on a node that is not above the one asked about*: the gate does not read it, so the facts
//!   are those without it.
//!
//! Left out as larger than this world, so not shown here: more than one node that is not active, or more
//! than one provider that is not enabled, at a time; with two grants, other roles, grantees and callers
//! than [`TWO`] has; 257 grants on a node and folders in folders, which have tests of their own; the deny
//! rules and the credential's ceiling, of which there are none yet. Which permissions a custom role may
//! hold is gone through whole in `custom.rs`, so here one has a single open one.

use time::OffsetDateTime;
use torngat_api::iam::{AccountOwner, AccountRef, Node, Origin, Principal, RoleOwner};
use torngat_api::tenancy::{State, StateKey};
use torngat_iam::{
    Account, BindingRecord, By, Catalogue, CustomOwner, Facts, Format, Give, NodeFacts, Outcome,
    Owner, Permission, Provider, StoredBinding, StoredRole, Undecided, User, Who, decide,
    decode_roles, may_give,
};

use crate::model::means;
use crate::world::{folder, name, org, principal, project, role, scope, stored, uid};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Place {
    Platform,
    Acme,
    Eng,
    Web,
    Db,
    Umbrella,
}
use Place::{Acme, Db, Eng, Platform, Umbrella, Web};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Life {
    Active,
    Deleting,
    /// An organization alone: its name is never given again.
    Gone,
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Health {
    Enabled,
    Disabled,
    Deleted,
}

/// The identity providers, each with who it belongs to: the first of each is `ann`'s.
const PROVIDERS: [(u128, Place); 4] = [(10, Acme), (11, Acme), (20, Umbrella), (30, Platform)];

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum To {
    /// A user or a group, of the provider of this uid.
    User(u128, &'static str),
    Group(u128, &'static str),
    /// The account `app` of this owner, or the one there was before it.
    Account(Place, u128),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Gives {
    Predefined(&'static str),
    /// The custom role `ops` of who the place belongs to.
    Ops,
    /// An earlier role of that name.
    OpsBefore,
    /// A custom role that is not there.
    NoRole,
    /// `ops` of the other side: the platform's in an organization, an organization's on the platform.
    OpsOfTheOtherSide,
    /// `ops` as a predefined role, which it is not.
    OpsWithoutOwner,
    /// All of the place, but the grant does not decode.
    Unreadable,
    /// The same, but it is stored under another id than it states.
    AnotherId,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Grant {
    on: Place,
    /// Made on an earlier object of the name. Never so on the platform, of which there is one.
    before: bool,
    gives: Gives,
    to: To,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    Key,
    /// `ann` of the first provider of this place; whether she is in `staff`.
    Ann(Place, bool),
    /// The `ann` of an earlier organization `acme`, by a provider of the same uid.
    AnnBefore,
    /// The account `app` of this owner; whether that owner is an earlier object of its name.
    App(Place, bool),
}

/// The uid of what had a name before, of each owner's account and of the one before it, and of `ops`.
const BEFORE: u128 = 900;
const APP: u128 = 40;
const APP_BEFORE: u128 = 41;
const OPS: u128 = 70;

/// What a viewer may do, and what takes an editor: on the platform, its own two.
const READS: [Permission; 2] = [
    Permission::ComputeInstancesGet,
    Permission::PlatformNodesGet,
];
const WRITES: [Permission; 2] = [
    Permission::ComputeInstancesCreate,
    Permission::PlatformNodesUpdate,
];

/// One question, printed whole when the answers differ.
#[derive(Debug, Clone)]
struct Case {
    asked: Place,
    /// The one node that is not active, and the one provider that is not enabled.
    life: Option<(Place, Life)>,
    health: Option<(u128, Health)>,
    grants: Vec<Grant>,
    caller: Caller,
    permission: Permission,
}

impl Place {
    fn node(self) -> Node {
        match self {
            Platform => Node::Platform {},
            Acme => org("acme"),
            Eng => folder("acme", "eng"),
            Web => project("acme", "web"),
            Db => project("acme", "db"),
            Umbrella => org("umbrella"),
        }
    }

    fn uid(self) -> Option<u128> {
        (self != Platform).then_some(self as u128)
    }

    /// The organization it is or is in, or the platform.
    fn home(self) -> Self {
        match self {
            Platform | Umbrella => self,
            Acme | Eng | Web | Db => Acme,
        }
    }

    /// It as the owner of an account, which a folder is not.
    fn owner(self) -> AccountOwner {
        match self.node() {
            Node::Platform {} => AccountOwner::Platform {},
            Node::Organization { org } => AccountOwner::Organization { org },
            Node::Project { org, project } => AccountOwner::Project { org, project },
            Node::Folder { .. } => unreachable!(),
        }
    }

    fn first_provider(self) -> u128 {
        PROVIDERS.iter().find(|p| p.1 == self).unwrap().0
    }
}

/// The rules.
impl Case {
    /// The key's question in a world where all is well.
    fn new(asked: Place, grants: Vec<Grant>) -> Self {
        Self {
            asked,
            life: None,
            health: None,
            grants,
            caller: Caller::Key,
            permission: READS[usize::from(asked == Platform)],
        }
    }

    fn life_of(&self, place: Place) -> Life {
        let other = self.life.filter(|(p, _)| *p == place);
        other.map_or(Life::Active, |(_, life)| life)
    }

    fn health_of(&self, provider: u128) -> Health {
        let other = self.health.filter(|(p, _)| *p == provider);
        other.map_or(Health::Enabled, |(_, health)| health)
    }

    /// The object of the name is there, being deleted or not.
    fn is_there(&self, place: Place) -> bool {
        matches!(self.life_of(place), Life::Active | Life::Deleting)
    }

    /// The place asked about and those it is in, from the top. A project that is not there is in no
    /// folder that anyone knows of.
    fn path(&self) -> &'static [Place] {
        match self.asked {
            Platform => &[Platform],
            Acme => &[Acme],
            Umbrella => &[Umbrella],
            Eng => &[Acme, Eng],
            Db => &[Acme, Db],
            Web if self.life_of(Web) == Life::Missing => &[Acme, Web],
            Web => &[Acme, Eng, Web],
        }
    }

    /// Whether the caller is allowed.
    fn expected(&self) -> bool {
        // I12: nobody but the key has anything below what is not there.
        let (_, above) = self.path().split_last().unwrap();
        let is_in_something = above.iter().all(|p| self.is_there(*p));
        let belongs = match self.caller {
            Caller::Key => return true,
            Caller::AnnBefore => false,
            // I3: a person is somebody in the organization of their provider only.
            Caller::Ann(home, _) => home == self.asked.home() && self.is_there(home),
            // S-R7, S-R22: an account, where its very owner is among what was read.
            Caller::App(owner, before) => {
                !before && self.path().contains(&owner) && self.is_there(owner)
            }
        };
        belongs && is_in_something && self.grants.iter().any(|g| self.counts(g))
    }

    /// Whether this grant gives the caller the permission.
    fn counts(&self, g: &Grant) -> bool {
        let holds = match g.gives {
            Gives::Predefined(role) => means(role, self.permission.name(), g.on == Platform),
            Gives::Ops => self.permission == WRITES[usize::from(g.on == Platform)],
            _ => false,
        };
        // I9, I3: a provider that is there and not disabled, and of who the place belongs to.
        let vouches = |p: u128| {
            let of_the_place = PROVIDERS.contains(&(p, g.on.home()));
            of_the_place && self.health_of(p) == Health::Enabled
        };
        let to_caller = match (g.to, self.caller) {
            (To::User(p, id), Caller::Ann(home, _)) => {
                id == "ann" && p == home.first_provider() && vouches(p)
            }
            (To::Group(p, id), Caller::Ann(home, in_staff)) => {
                in_staff && id == "staff" && p == home.first_provider() && vouches(p)
            }
            // S-R22: the platform's on the platform, an organization's in it, a project's in that
            // project only.
            (To::Account(of, id), Caller::App(owner, _)) => {
                let may_be_there = match owner {
                    Web | Db => g.on == owner,
                    _ => g.on.home() == owner,
                };
                of == owner && id == APP && may_be_there
            }
            _ => false,
        };
        let on_what_is_there = self.path().contains(&g.on) && self.is_there(g.on) && !g.before;
        on_what_is_there && holds && to_caller
    }

    /// How far it is from a world where all is well: of the questions that differ, the nearest is shown.
    fn size(&self) -> usize {
        let before = self.grants.iter().filter(|g| g.before).count();
        10 * self.grants.len()
            + before
            + usize::from(self.life.is_some())
            + usize::from(self.health.is_some())
    }
}

/// What the gate would read of the world.
impl Case {
    fn facts(&self) -> Facts {
        let at = OffsetDateTime::UNIX_EPOCH;
        let node = |place: Place| NodeFacts {
            node: place.node(),
            parent: (place == Web && self.is_there(Web)).then(|| name("eng")),
            state: place.uid().and_then(|id| {
                let state = match self.life_of(place) {
                    Life::Active => State::Active,
                    Life::Deleting => State::Deleting(at),
                    Life::Gone => State::Gone(at),
                    Life::Missing => return None,
                };
                Some(StateKey {
                    uid: uid(id),
                    state,
                })
            }),
            bindings: Vec::new(),
            tags: None,
        };
        let ours = PROVIDERS.iter().filter(|p| p.1 == self.asked.home());
        let there = ours.filter(|p| self.health_of(p.0) != Health::Deleted);
        let providers = there.map(|p| Provider {
            uid: uid(p.0),
            disabled: self.health_of(p.0) == Health::Disabled,
        });
        let mut facts = Facts {
            chain: self.path().iter().copied().map(node).collect(),
            providers: providers.collect(),
            now: None,
        };
        for (id, g) in (100..).zip(&self.grants) {
            let on = self.path().iter().position(|p| *p == g.on);
            if let Some(on) = on {
                facts.chain[on].bindings.push(g.stored(id));
            }
        }
        facts
    }
}

impl Caller {
    fn who(self) -> Who {
        match self {
            Self::Key => Who::Key,
            Self::Ann(home, in_staff) => Who::User(User {
                owner: home
                    .uid()
                    .map_or(Owner::Platform, |id| Owner::Organization(uid(id))),
                provider_uid: uid(home.first_provider()),
                id: "ann".to_owned(),
                groups: in_staff.then(|| "staff".to_owned()).into_iter().collect(),
            }),
            Self::AnnBefore => {
                let Who::User(ann) = Self::Ann(Acme, true).who() else {
                    unreachable!()
                };
                Who::User(User {
                    owner: Owner::Organization(uid(BEFORE)),
                    ..ann
                })
            }
            Self::App(owner, before) => Who::Account(Account {
                owner: owner.owner(),
                owner_uid: owner.uid().map(|id| uid(if before { BEFORE } else { id })),
                name: name("app"),
                uid: uid(APP),
            }),
        }
    }
}

impl Grant {
    fn stored(&self, id: u128) -> StoredBinding {
        let on_platform = self.on == Platform;
        let (own, other, all) = if on_platform {
            (
                RoleOwner::Platform,
                RoleOwner::Organization,
                "platform.admin",
            )
        } else {
            (RoleOwner::Organization, RoleOwner::Platform, "admin")
        };
        let (called, owner, role_uid) = match self.gives {
            Gives::Predefined(role) => (role, None, None),
            Gives::Unreadable | Gives::AnotherId => (all, None, None),
            Gives::Ops => ("ops", Some(own), Some(OPS)),
            Gives::OpsBefore => ("ops", Some(own), Some(BEFORE)),
            Gives::NoRole => ("none", Some(own), Some(OPS)),
            Gives::OpsOfTheOtherSide => ("ops", Some(other), Some(OPS)),
            Gives::OpsWithoutOwner => ("ops", None, None),
        };
        let made_on = |id| uid(if self.before { BEFORE } else { id });
        let mut read = stored(&BindingRecord {
            v: Format,
            uid: uid(id),
            node: self.on.node(),
            node_uid: self.on.uid().map(made_on),
            role: role(called),
            role_owner: owner,
            role_uid: role_uid.map(uid),
            principal: match self.to {
                To::User(p, id) => principal(p, id),
                To::Group(p, id) => principal(p, &format!("group:{id}")),
                To::Account(owner, id) => Principal::ServiceAccount(AccountRef {
                    owner: owner.owner(),
                    account: name("app"),
                    account_uid: Some(uid(id)),
                }),
            },
            create_time: OffsetDateTime::UNIX_EPOCH,
            created_by: "laptop".to_owned(),
            origin: Origin::Direct,
        });
        match self.gives {
            Gives::Unreadable => read.binding = None,
            Gives::AnotherId => read.id = uid(BEFORE).to_string(),
            _ => {}
        }
        read
    }
}

/// The predefined roles, and `ops` of who `on` belongs to with these permissions, as it is stored.
fn catalogue(on: Place, permissions: &[Permission]) -> Catalogue {
    let owner = match on.home() {
        Platform => CustomOwner::Platform,
        _ => CustomOwner::Organization(name("acme")),
    };
    let at = OffsetDateTime::UNIX_EPOCH;
    let ops = StoredRole {
        v: Format,
        uid: uid(OPS),
        name: role("ops"),
        title: String::new(),
        description: String::new(),
        permissions: permissions.iter().map(|p| p.name().to_owned()).collect(),
        create_time: at,
        created_by: "laptop".to_owned(),
        update_time: at,
        updated_by: "laptop".to_owned(),
    };
    let ops = ops.encode().unwrap().unwrap();
    let read = decode_roles(&owner, [("ops", ops.as_slice())]);
    Catalogue::predefined().with_stored(read).unwrap()
}

/// The predefined roles that a refusal names, in the order they are listed.
const PREDEFINED: [&str; 6] = [
    "viewer",
    "editor",
    "admin",
    "auditor",
    "platform.viewer",
    "platform.admin",
];

/// The answers of the evaluator beside those of the model.
#[derive(Default)]
struct Compared {
    questions: usize,
    allowed: usize,
    differ: usize,
    nearest: Option<(usize, String)>,
}

impl Compared {
    fn one(&mut self, size: usize, agrees: bool, allowed: bool, say: impl FnOnce() -> String) {
        self.questions += 1;
        self.allowed += usize::from(allowed);
        if !agrees {
            self.differ += 1;
            if self.nearest.as_ref().is_none_or(|n| size < n.0) {
                self.nearest = Some((size, say()));
            }
        }
    }

    /// All agree, and there were as many as there should be.
    fn end(self, questions: usize, allowed: usize) {
        if let Some((_, nearest)) = self.nearest {
            panic!(
                "{} of {} differ, the smallest:\n{nearest}",
                self.differ, self.questions
            );
        }
        assert_eq!((self.questions, self.allowed), (questions, allowed));
    }
}

/// The grants of a sweep, in one place each: every combination of these.
struct Size {
    gives: &'static [Gives],
    to: &'static [To],
    callers: &'static [Caller],
}

/// With one grant: every role, every form of one, everybody.
const ONE: Size = Size {
    gives: &[
        Gives::Predefined("viewer"),
        Gives::Predefined("editor"),
        Gives::Predefined("admin"),
        Gives::Predefined("auditor"),
        Gives::Predefined("platform.viewer"),
        Gives::Predefined("platform.admin"),
        Gives::Ops,
        Gives::OpsBefore,
        Gives::NoRole,
        Gives::OpsOfTheOtherSide,
        Gives::OpsWithoutOwner,
        Gives::Unreadable,
        Gives::AnotherId,
    ],
    to: &[
        To::User(10, "ann"),
        To::User(10, "bob"),
        To::User(11, "ann"),
        To::User(20, "ann"),
        To::User(30, "ann"),
        To::Group(10, "staff"),
        To::Group(10, "other"),
        // Named as the user is, and a user named as the group is.
        To::Group(10, "ann"),
        To::User(10, "staff"),
        To::Group(11, "staff"),
        To::Group(20, "staff"),
        To::Group(30, "staff"),
        To::Account(Platform, APP),
        To::Account(Acme, APP),
        To::Account(Acme, APP_BEFORE),
        To::Account(Web, APP),
        To::Account(Web, APP_BEFORE),
        To::Account(Db, APP),
        To::Account(Umbrella, APP),
    ],
    callers: &[
        Caller::Key,
        Caller::Ann(Acme, false),
        Caller::Ann(Acme, true),
        Caller::AnnBefore,
        Caller::Ann(Umbrella, true),
        Caller::Ann(Platform, true),
        Caller::App(Platform, false),
        Caller::App(Acme, false),
        Caller::App(Acme, true),
        Caller::App(Web, false),
        Caller::App(Web, true),
        Caller::App(Db, false),
        Caller::App(Umbrella, false),
    ],
};

/// With two grants: what can give, and each way of giving nothing that is not a matter of the node.
const TWO: Size = Size {
    gives: &[
        Gives::Predefined("viewer"),
        Gives::Predefined("editor"),
        Gives::Ops,
        Gives::OpsBefore,
        Gives::Unreadable,
    ],
    to: &[
        To::User(10, "ann"),
        To::User(10, "bob"),
        To::User(11, "ann"),
        To::Group(10, "staff"),
        To::Account(Acme, APP),
    ],
    callers: &[Caller::Ann(Acme, true), Caller::App(Acme, false)],
};

impl Size {
    fn grants(&self, on: &[Place]) -> Vec<Grant> {
        let mut grants = Vec::new();
        for on in on {
            for before in [false, true] {
                for gives in self.gives {
                    for to in self.to {
                        grants.push(Grant {
                            on: *on,
                            before,
                            gives: *gives,
                            to: *to,
                        });
                    }
                }
            }
        }
        grants.retain(|g| g.on != Platform || !g.before);
        grants
    }

    /// Asks everything about `asked` with each of these sets of grants stored.
    fn ask(&self, asked: Place, sets: impl Iterator<Item = Vec<Grant>>, compared: &mut Compared) {
        let on_platform = usize::from(asked == Platform);
        let permissions = [READS[on_platform], WRITES[on_platform]];
        let catalogue = catalogue(asked, &[WRITES[on_platform]]);
        let node = asked.node();
        let known = permissions.map(|p| {
            let holds = |r: &&str| means(r, p.name(), asked == Platform);
            PREDEFINED.into_iter().filter(holds).collect::<Vec<_>>()
        });
        let callers: Vec<_> = self.callers.iter().map(|c| (*c, c.who())).collect();
        let mut case = Case::new(asked, Vec::new());
        let mut lives = vec![None];
        for place in case.path() {
            let end = match place {
                Platform => continue,
                Acme | Umbrella => &[Life::Deleting, Life::Gone, Life::Missing][..],
                Eng if asked != Eng => &[Life::Deleting],
                Eng | Web | Db => &[Life::Deleting, Life::Missing],
            };
            lives.extend(end.iter().map(|life| Some((*place, *life))));
        }
        let mut healths = vec![None];
        for (provider, _) in PROVIDERS.iter().filter(|p| p.1 == asked.home()) {
            healths.extend([Health::Disabled, Health::Deleted].map(|h| Some((*provider, h))));
        }
        for grants in sets {
            case.grants = grants;
            for life in &lives {
                case.life = *life;
                for health in &healths {
                    case.health = *health;
                    let facts = case.facts();
                    for (caller, who) in &callers {
                        case.caller = *caller;
                        for (p, held_by) in permissions.iter().zip(&known) {
                            case.permission = *p;
                            let got = decide(&catalogue, &facts, who, *p, scope(&node));
                            let expected = case.expected();
                            let agrees = case.agrees(&got, expected, held_by);
                            compared.one(case.size(), agrees, expected, || {
                                format!("{case:#?}\nshould be allowed: {expected}\ngot: {got:?}\nfrom {facts:#?}")
                            });
                        }
                    }
                }
            }
        }
    }

    /// No grant and every one; or every two, one twice too, both ways round.
    fn sweep(&self, asked: Place, two: bool, compared: &mut Compared) {
        let on = match asked {
            Web => &[Acme, Eng, Web][..],
            Eng => &[Acme, Eng],
            Db => &[Acme, Db],
            Acme => &[Acme],
            _ => &[Platform],
        };
        let grants = self.grants(on);
        let none = [Vec::new()].into_iter();
        let one = grants.iter().map(|g| vec![*g]);
        let both = |a: &Grant| grants.iter().map(|b| vec![*a, *b]).collect::<Vec<_>>();
        if two {
            self.ask(asked, grants.iter().flat_map(both), compared);
        } else {
            self.ask(asked, none.chain(one), compared);
        }
    }
}

impl Case {
    /// Whether the answer is what it should be. An allow is by the key's rule for the key and by a grant
    /// that counts for another. A refusal names the roles that would do, the same whatever is stored (I6).
    fn agrees(&self, got: &Result<Outcome, Undecided>, expected: bool, known: &[&str]) -> bool {
        match got {
            Ok(Outcome::Allow { by }) => {
                let counts = |id| {
                    let mut grants = (100..).zip(&self.grants);
                    grants.any(|(n, g)| uid(n) == id && self.counts(g))
                };
                expected
                    && match by {
                        By::AdminKey => self.caller == Caller::Key,
                        By::Binding { id, .. } => counts(*id),
                    }
            }
            Ok(Outcome::Deny { held_by }) => {
                let told = held_by.iter().map(|r| r.as_str());
                !expected && told.eq(known.iter().copied())
            }
            Err(_) => false,
        }
    }
}

#[test]
fn every_question_with_one_grant() {
    let mut compared = Compared::default();
    for asked in [Platform, Acme, Eng, Web, Db] {
        ONE.sweep(asked, false, &mut compared);
    }
    compared.end(3_169_114, 246_444);
}

/// In parts, a test each, that run at the same time.
fn two_grants(asked: Place, questions: usize, allowed: usize) {
    let mut compared = Compared::default();
    TWO.sweep(asked, true, &mut compared);
    compared.end(questions, allowed);
}

#[test]
fn every_question_with_two_grants_on_an_organization() {
    two_grants(Acme, 200_000, 8_528);
}

#[test]
fn every_question_with_two_grants_on_a_folder() {
    two_grants(Eng, 1_200_000, 59_832);
}

#[test]
fn every_question_with_two_grants_on_a_project_in_a_folder() {
    two_grants(Web, 3_150_000, 166_568);
}

/// I10: whoever may give a role holds all of it there, and whoever holds all of it may.
#[test]
fn a_role_is_given_by_who_holds_all_of_it() {
    let mut compared = Compared::default();
    for asked in [Platform, Web] {
        let on_platform = asked == Platform;
        let catalogue = catalogue(asked, &[WRITES[usize::from(on_platform)]]);
        let node = asked.node();
        let on = if on_platform {
            &[Platform][..]
        } else {
            &[Acme, Eng, Web]
        };
        let roles = PREDEFINED.map(|r| {
            let of_it = |p: &&Permission| means(r, p.name(), on_platform);
            (
                r,
                Permission::ALL
                    .iter()
                    .filter(of_it)
                    .copied()
                    .collect::<Vec<_>>(),
            )
        });
        for grant in ONE.grants(on) {
            let mut case = Case::new(asked, vec![grant]);
            let facts = case.facts();
            for caller in ONE.callers {
                case.caller = *caller;
                for (called, permissions) in &roles {
                    let holds = |p: &Permission| {
                        case.permission = *p;
                        case.expected()
                    };
                    let expected = !permissions.is_empty() && permissions.iter().all(holds);
                    let got = may_give(
                        &catalogue,
                        &facts,
                        &caller.who(),
                        &role(called),
                        scope(&node),
                    );
                    // No role of the other side is given, not by the key either.
                    let agrees = match &got {
                        Ok(Give::Yes) => expected,
                        Ok(Give::NoSuchRole) => permissions.is_empty(),
                        Ok(Give::NotHeld(Some(_))) => !expected && !permissions.is_empty(),
                        _ => false,
                    };
                    compared.one(case.size(), agrees, expected, || {
                        format!("{case:#?}\nto give {called}: {expected}\ngot: {got:?}")
                    });
                }
            }
        }
    }
    compared.end(134_862, 6_535);
}

/// Whether the nodes read are all those of the one asked about, in the order they are in one another.
fn is_whole(asked: &Node, chain: &[NodeFacts]) -> bool {
    let Some((last, above)) = chain.split_last() else {
        return false;
    };
    let of = |n: &Node| match n {
        Node::Platform {} => None,
        Node::Organization { org } | Node::Folder { org, .. } | Node::Project { org, .. } => {
            Some(org.clone())
        }
    };
    let of_the_same = chain.iter().all(|n| of(&n.node) == of(asked));
    let starts_at_the_top = chain.iter().enumerate().all(|(i, n)| {
        let is_the_top = matches!(n.node, Node::Platform {} | Node::Organization { .. });
        is_the_top == (i == 0)
    });
    // Each says that it is in the one before it, which is a folder or the top.
    let each_in_the_one_before = chain[0].parent.is_none()
        && chain.windows(2).all(|two| match &two[0].node {
            Node::Organization { .. } => two[1].parent.is_none(),
            Node::Folder { folder, .. } => two[1].parent.as_ref() == Some(folder),
            _ => false,
        });
    let is_known = |n: &NodeFacts| match n.state.map(|s| s.state) {
        // Only an organization stays known once it is gone.
        Some(State::Gone(_)) => matches!(n.node, Node::Organization { .. }),
        Some(_) => true,
        None => matches!(n.node, Node::Platform {} | Node::Organization { .. }),
    };
    let not_there = last.state.is_none() && last.parent.is_none();
    let in_itself = (1..chain.len()).any(|i| chain[..i].iter().any(|n| n.node == chain[i].node));
    last.node == *asked
        && of_the_same
        && starts_at_the_top
        && each_in_the_one_before
        && !in_itself
        && above.iter().all(is_known)
        && (is_known(last) || not_there)
}

/// Every row of up to three nodes, whole or not: one that is not the whole chain of the node asked about
/// is an error, and one that is, is decided on (I12).
#[test]
fn every_chain_is_whole_or_an_error() {
    let at = OffsetDateTime::UNIX_EPOCH;
    let nodes = [
        Node::Platform {},
        org("acme"),
        folder("acme", "eng"),
        folder("acme", "core"),
        project("acme", "web"),
        org("umbrella"),
        folder("umbrella", "eng"),
    ];
    let states = [None, Some(State::Active), Some(State::Gone(at))];
    let grant = Grant {
        on: Acme,
        before: false,
        gives: Gives::Predefined("viewer"),
        to: To::User(10, "ann"),
    };
    let bindings = |on: &Node| {
        let of_acme = (*on == org("acme")).then(|| grant.stored(100));
        of_acme.into_iter().collect()
    };
    let mut links = Vec::new();
    for node in &nodes {
        for parent in [None, Some("eng"), Some("core")] {
            for state in states {
                // The platform has no state key.
                if state.is_some() && matches!(node, Node::Platform {}) {
                    continue;
                }
                links.push(NodeFacts {
                    node: node.clone(),
                    parent: parent.map(name),
                    state: state.map(|state| StateKey { uid: uid(1), state }),
                    bindings: bindings(node),
                    tags: None,
                });
            }
        }
    }
    let ann = Caller::Ann(Acme, false).who();
    let catalogue = Catalogue::predefined();
    let mut compared = Compared::default();
    let mut ask = |chain: Vec<&NodeFacts>| {
        let facts = Facts {
            chain: chain.into_iter().cloned().collect(),
            providers: vec![Provider {
                uid: uid(10),
                disabled: false,
            }],
            now: None,
        };
        for asked in [&nodes[0], &nodes[1], &nodes[2], &nodes[4]] {
            let whole = is_whole(asked, &facts.chain);
            let is_there = |s: StateKey| s.state == State::Active;
            let top = facts.chain.first();
            let in_acme =
                top.is_some_and(|n| n.node == org("acme") && n.state.is_some_and(is_there));
            let got = decide(&catalogue, &facts, &ann, READS[0], scope(asked));
            let agrees = match &got {
                Ok(Outcome::Allow { .. }) => whole && in_acme,
                Ok(Outcome::Deny { .. }) => whole && !in_acme,
                Err(e) => !whole && *e == Undecided::BrokenChain,
            };
            compared.one(facts.chain.len(), agrees, whole, || {
                format!("asked about {asked}, whole: {whole}\ngot: {got:?}\nfrom {facts:#?}")
            });
        }
    };
    ask(vec![]);
    for a in &links {
        ask(vec![a]);
        for b in &links {
            ask(vec![a, b]);
            for c in &links {
                ask(vec![a, b, c]);
            }
        }
    }
    compared.end(754_000, 25);
}

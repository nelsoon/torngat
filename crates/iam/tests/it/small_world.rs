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
//! Where `acme` lets in the people of `umbrella` they are guests there: those have tests of their own
//! below, and in all the others no organization lets anybody in.
//!
//! Left out because another question is the same but for a name, each with the reason:
//! - *What is asked in `umbrella`*: the two organizations differ in name and uid only, and rules compare
//!   those and prefer none. Callers and grantees of `umbrella` are there.
//! - *A grant on a node that is not above the one asked about*: the gate does not read it, so the facts
//!   are those without it.
//!
//! Left out though it is no full symmetry:
//! - *A caller who is not `ann` of a first provider, or whose group is not `staff`*. Grants to `bob`, to
//!   `other` and to who is of another provider are there, so a rule that took one for another is found;
//!   one that knew a caller by the place of their provider in the list, or minded a second group, is not.
//!   The random questions of `model.rs` have such callers.
//!
//! The decisions are explained too ([`assert_explained`], #560), each of them, but for those of three tests
//! and, with a node that is not active or a provider that is not enabled, of a fourth ([`Explains`]): two
//! nodes or two providers at a time, and one grant asked with every permission or with what is withheld.
//!
//! Left out as larger than this world, so not shown here:
//! - More than two nodes that are not active, or two providers that are not enabled, at a time; two
//!   nodes and two providers together; two grants with two nodes that are not active.
//! - Grants on a folder in a folder: of folders in folders only the shape of the chain is asked.
//! - Who may give a role where a node is not active or a provider not enabled.
//! - With two grants: other roles, grantees and callers than [`TWO`] has, and what is asked on `db` or on
//!   the platform.
//! - Other permissions than two of each side ([`READS`], [`WRITES`]) and what no account has
//!   ([`WITHHELD`]), and one asked on the other side.
//!   Which permission is in which role is pinned whole in `roles.rs`, and which a custom role may hold is
//!   gone through whole in `custom.rs`: here one has a single open one.
//! - A question about an operation; a grant that states another node than the one it is stored on; a
//!   provider read twice. `decisions.rs` has tests of the last two.
//! - With deny rules: other grants than those of [`everybody`] and of the group; more than two rules, of
//!   which `model/deny.rs` draws up to three; more than one exception; one named permission that is not a
//!   read. No rule is on a folder. What a stored rule can be, and how it is damaged, is in `deny.rs`.
//! - With conditions: more than two; one where a node is not active or a provider not enabled; two with
//!   a grant of an earlier object. What a formula says is not asked: it has an answer, or none.
//! - With tags: more than one key; other rules than those of the test with two of them, and other grants
//!   than those of [`everybody`]; a node that is not active, a provider that is not enabled.

use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::deny::{DenyPrincipal, ExternalOrganization, NewDenyRuleSpec, PermissionSet};
use torngat_api::iam::{
    ACCOUNT_KEY_ROLE, AccountOwner, AccountRef, Identity, Node, Origin, Principal, RoleOwner,
};
use torngat_api::identity::Groups;
use torngat_api::tenancy::{State, StateKey};
use torngat_iam::{
    Account, ActingFor, Answer, BindingRecord, By, Catalogue, CustomOwner, DenyRuleRecord, Facts,
    Format, FormulaOf, Give, Gives as Given, NodeFacts, Outcome, Outside, Owner, Permission,
    Provider, Reach, StoredBinding, StoredDenyRule, StoredRole, Tags, Undecided, User, Who, decide,
    decode_roles, formulas_asked, may_give, may_give_this,
};

use crate::model::means;
use crate::world::{
    assert_explained, condition, folder, name, org, outsider, principal, project, role, scope,
    stored, uid,
};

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
    /// The same, said to be of the organization `umbrella`.
    TheirUser(u128, &'static str),
    TheirGroup(u128, &'static str),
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
    when: When,
}

/// The condition of a grant or a rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum When {
    /// It has none.
    Always,
    True,
    False,
    /// It needs a tag that the node does not have (Q810).
    NoTag,
    /// Its formula has no answer.
    Open,
    /// Of a grant that an approval made, whose end is its condition: before the end, after it, and without
    /// an answer.
    Approved,
    Ended,
    ApprovedOpen,
}

impl When {
    /// Whether a rule with it refuses.
    fn refuses(self) -> bool {
        matches!(self, Self::Always | Self::True | Self::NoTag)
    }

    /// What a grant with it is to who gives what they hold by it: as one with this, or as none.
    fn to_give(self) -> Option<Self> {
        match self {
            Self::Always | Self::Approved => Some(Self::Always),
            Self::ApprovedOpen => Some(Self::Open),
            Self::True | Self::False | Self::NoTag | Self::Open | Self::Ended => None,
        }
    }

    fn is_an_approval_s(self) -> bool {
        matches!(self, Self::Approved | Self::Ended | Self::ApprovedOpen)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Caller {
    Key,
    /// `ann` of the first provider of this place; whether she is in `staff`.
    Ann(Place, bool),
    /// The same `ann`, whose token does not state her groups.
    AnnSilent(Place),
    /// The `ann` of an earlier organization `acme`, by a provider of the same uid.
    AnnBefore,
    /// The account `app` of this owner; whether that owner is an earlier object of its name.
    App(Place, bool),
    /// The same, as which a service account of `umbrella` acts.
    Service(Place, bool),
    /// The super admin of this organization; whether of an earlier one of its name.
    SuperAdmin(Place, bool),
    /// That of `acme`, where its flag was forgotten.
    Unflagged,
}

/// Who a deny rule is about, or lets through.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Whom {
    All,
    Users,
    Accounts,
    /// The people of `umbrella`.
    Outside,
    One(To),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Denies {
    /// What a viewer may do, by its name.
    Read,
    /// The set `changes`.
    Changes,
    /// The rule does not decode.
    Unreadable,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Rule {
    /// Never a folder.
    on: Place,
    /// Made on an earlier object of the name.
    before: bool,
    about: Whom,
    except: Option<Whom>,
    denies: Denies,
    when: When,
}

/// The uid of what had a name before, of each owner's account and of the one before it, and of `ops`.
const BEFORE: u128 = 900;
const APP: u128 = 40;
const APP_BEFORE: u128 = 41;
const OPS: u128 = 70;
const SUPER_ADMIN: u128 = 50;
/// `umbrella`, as a grant or a rule of `acme` names it.
const UMBRELLA: (&str, u128) = ("umbrella", Umbrella as u128);

/// What a viewer may do, and what takes an editor: on the platform, its own two.
const READS: [Permission; 2] = [
    Permission::ComputeInstancesGet,
    Permission::PlatformNodesGet,
];
const WRITES: [Permission; 2] = [
    Permission::ComputeInstancesCreate,
    Permission::PlatformNodesUpdate,
];

/// What no service account has (Q714 a).
const WITHHELD: &[Permission] = &[
    Permission::IamServiceAccountKeysCreate,
    Permission::IamServiceAccountsTrust,
];

/// One question, printed whole when the answers differ.
#[derive(Debug, Clone)]
struct Case {
    asked: Place,
    /// Whether `acme` lets in the people of `umbrella`, and that one lets them go.
    agreed: bool,
    /// The nodes that are not active, and the providers that are not enabled.
    lives: Vec<(Place, Life)>,
    healths: Vec<(u128, Health)>,
    grants: Vec<Grant>,
    /// The deny rules of `acme`.
    rules: Vec<Rule>,
    /// What was read of the tags of each place; of one that is not here, nothing was.
    tags: Vec<(Place, Tagged)>,
    caller: Caller,
    permission: Permission,
}

/// What a place has of the one tag key there is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Tagged {
    NotRead,
    No,
    Prod,
    Dev,
}

/// The uids of the tag key and of its two values.
const ENV: u128 = 60;
const PROD: u128 = 61;
const DEV: u128 = 62;

impl Tagged {
    fn stored(self) -> Option<Tags> {
        let of = |value| Some(Tags::from([(uid(ENV), uid(value))]));
        match self {
            Self::NotRead => None,
            Self::No => Some(Tags::new()),
            Self::Prod => of(PROD),
            Self::Dev => of(DEV),
        }
    }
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
            agreed: false,
            lives: Vec::new(),
            healths: Vec::new(),
            grants,
            rules: Vec::new(),
            tags: Vec::new(),
            caller: Caller::Key,
            permission: READS[usize::from(asked == Platform)],
        }
    }

    fn life_of(&self, place: Place) -> Life {
        let other = self.lives.iter().find(|(p, _)| *p == place);
        other.map_or(Life::Active, |(_, life)| *life)
    }

    fn health_of(&self, provider: u128) -> Health {
        let other = self.healths.iter().find(|(p, _)| *p == provider);
        other.map_or(Health::Enabled, |(_, health)| *health)
    }

    fn tagged(&self, place: Place) -> Tagged {
        let read = self.tags.iter().find(|(p, _)| *p == place);
        read.map_or(Tagged::NotRead, |(_, tagged)| *tagged)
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

    /// Whether the caller is somebody where it is asked. The key needs no place.
    fn belongs(&self) -> bool {
        // I12: nobody but the key has anything below what is not there.
        let (_, above) = self.path().split_last().unwrap();
        let is_in_something = above.iter().all(|p| self.is_there(*p));
        let belongs = match self.caller {
            Caller::Key | Caller::AnnBefore => false,
            // I3: a person is somebody in the organization of their provider only.
            Caller::Ann(home, _) | Caller::AnnSilent(home) => {
                let is_home = home == self.asked.home() && self.is_there(home);
                is_home || self.is_guest()
            }
            Caller::SuperAdmin(home, before) => {
                !before && home == self.asked.home() && self.is_there(home)
            }
            Caller::Unflagged => self.asked.home() == Acme && self.is_there(Acme),
            // S-R7, S-R22: an account, where its very owner is among what was read.
            Caller::App(owner, before) => {
                !before && self.path().contains(&owner) && self.is_there(owner)
            }
            // And for a service of another organization, while that one may come.
            Caller::Service(owner, before) => {
                let its = !before && self.path().contains(&owner) && self.is_there(owner);
                its && self.is_guest()
            }
        };
        belongs && is_in_something
    }

    /// I3: who is of `umbrella` is somebody in `acme` too, once both agree and while `acme` is there.
    fn is_guest(&self) -> bool {
        let of_umbrella = matches!(
            self.caller,
            Caller::Ann(Umbrella, _) | Caller::AnnSilent(Umbrella) | Caller::Service(..)
        );
        self.agreed && of_umbrella && self.asked.home() == Acme && self.is_there(Acme)
    }

    /// Whether the caller would be allowed if there was no deny rule.
    fn granted(&self) -> bool {
        let has = |w| self.has(w);
        self.caller == Caller::Key || self.is_admin() || has(When::Always) || has(When::True)
    }

    fn is_super_admin(&self) -> bool {
        matches!(self.caller, Caller::SuperAdmin(..))
    }

    /// The super admin has at home what `admin` has, whatever is stored.
    fn is_admin(&self) -> bool {
        let admins = means("admin", self.permission.name(), self.asked.node().kind());
        self.is_super_admin() && self.belongs() && admins
    }

    /// Whether nothing is decided for want of an answer: with one, the caller could be allowed.
    fn is_open(&self) -> bool {
        match self.granted() {
            false => self.has(When::Open),
            true => self.refusing().is_empty() && self.is_denied(When::Open),
        }
    }

    /// Whether a rule with this condition refuses the caller the permission, that aside.
    fn is_denied(&self, when: When) -> bool {
        self.rules.iter().any(|r| r.when == when && self.denies(r))
    }

    /// The rules that refuse the caller, by their places in the list: those without a condition, or
    /// when there is none, those whose condition is true or needs a tag that is not there.
    fn refusing(&self) -> Vec<usize> {
        let always = self.is_denied(When::Always);
        let refuses = |r: &Rule| match always {
            true => r.when == When::Always,
            false => r.when.refuses(),
        };
        let refuses = |n: &usize| refuses(&self.rules[*n]) && self.denies(&self.rules[*n]);
        (0..self.rules.len()).filter(refuses).collect()
    }

    /// The tags that a refusal names: those that a rule that refuses needs; or, where no grant lets the
    /// caller in, those that a grant to them needs.
    fn missing(&self) -> Vec<String> {
        if self.granted() {
            let refusing = self.refusing().into_iter();
            let refusing = refusing.filter(|n| self.rules[*n].when == When::NoTag);
            return refusing.map(|n| format!("of-r{n}")).collect();
        }
        let needs = |g: &Grant| g.when == When::NoTag && self.has(When::NoTag) && self.counts(g);
        let grants = (100..).zip(&self.grants).filter(|(_, g)| needs(g));
        grants
            .map(|(id, _): (u128, _)| format!("of-{id}"))
            .collect()
    }

    /// Whether the caller has the permission by a grant with this condition, that aside.
    fn has(&self, when: When) -> bool {
        let is = |g: &Grant| g.when == when && self.counts(g);
        self.belongs() && !self.is_withheld() && self.grants.iter().any(is)
    }

    /// The formulas to ask: of each grant with a condition that counts, unless one without does; and
    /// when any counts, of each rule with one that would refuse, unless one without does. Each with
    /// where it is stored.
    fn asked(&self) -> Vec<(String, FormulaOf)> {
        if !WHENS.iter().any(|w| self.has(*w)) {
            return Vec::new();
        }
        let grants = (100..).zip(&self.grants).filter(|(_, g)| self.counts(g));
        let grants = grants.filter(|_| !self.has(When::Always));
        let rules = (0..).zip(&self.rules).filter(|(_, r)| self.denies(r));
        let rules = rules.filter(|_| !self.is_denied(When::Always));
        let grants = grants.map(|(id, g): (u128, _)| {
            let of = match g.on {
                Platform | Acme | Umbrella => FormulaOf::Root,
                Eng => FormulaOf::Folder(1),
                Web | Db => FormulaOf::Below,
            };
            (format!("grant {id}"), of)
        });
        let rules = rules.map(|(n, _): (usize, _)| (format!("rule {n}"), FormulaOf::Rules));
        grants.chain(rules).collect()
    }

    /// Whether nothing is decided for the caller, as a rule cannot be read: it could be about anyone
    /// of the organization. One on an organization `acme` before this one is no better: there never was
    /// one.
    fn stops(&self) -> bool {
        let is_damaged = |r: &Rule| r.denies == Denies::Unreadable || r.on == Acme && r.before;
        // Q748: no rule is about the super admin.
        !self.is_super_admin() && self.belongs() && self.rules.iter().any(is_damaged)
    }

    /// Whether the caller is allowed.
    fn expected(&self) -> bool {
        self.granted() && !self.stops() && self.refusing().is_empty() && !self.is_open()
    }

    /// Whether this rule refuses the caller the permission (I15), its condition aside.
    fn denies(&self, r: &Rule) -> bool {
        let name = self.permission.name();
        let denies = match r.denies {
            Denies::Read => self.permission == READS[0],
            // What deletes a rule is never denied.
            Denies::Changes => {
                !name.ends_with(".get")
                    && !name.ends_with(".list")
                    && name != "iam.denyRules.delete"
            }
            Denies::Unreadable => false,
        };
        // In doubt it is about the caller, and lets nobody through.
        denies
            && self.path().contains(&r.on)
            && self.is_there(r.on)
            && !r.before
            && self.is_named(r.about, true)
            && !r.except.is_some_and(|e| self.is_named(e, false))
    }

    /// Whether a rule's `whom` is the caller. `in_doubt`: whether who does not state their groups is
    /// in one of their provider, an account is the one of its uid and another owner, and a person the one
    /// of their provider and another organization, or one of `users` or `service_accounts` from another
    /// organization.
    fn is_named(&self, whom: Whom, in_doubt: bool) -> bool {
        let is_account = self.is_account();
        // As the rule would name them were they of the organization that it says.
        let whom = match (whom, self.caller) {
            (Whom::One(to), Caller::Ann(home, _) | Caller::AnnSilent(home)) => {
                let (to, is_theirs) = match to {
                    To::TheirUser(p, id) => (To::User(p, id), true),
                    To::TheirGroup(p, id) => (To::Group(p, id), true),
                    own => (own, false),
                };
                if !in_doubt && is_theirs != (home == Umbrella) {
                    return false;
                }
                Whom::One(to)
            }
            _ => whom,
        };
        match (whom, self.caller) {
            // The key is the platform's: no customer's rule is about it.
            (_, Caller::Key) => false,
            // Q748: nor about the account that is there for when the rules are wrong.
            (_, Caller::SuperAdmin(..)) => false,
            (Whom::All, _) => true,
            (Whom::Users, _) => !is_account && (in_doubt || !self.is_guest()),
            (Whom::Accounts, _) => is_account && (in_doubt || !self.is_guest()),
            (Whom::Outside, _) => self.is_guest(),
            (Whom::One(To::User(p, id)), Caller::Ann(home, _) | Caller::AnnSilent(home)) => {
                id == "ann" && p == home.first_provider()
            }
            (Whom::One(To::Group(p, id)), Caller::Ann(home, in_staff)) => {
                in_staff && id == "staff" && p == home.first_provider()
            }
            (Whom::One(To::Group(p, _)), Caller::AnnSilent(home)) => {
                in_doubt && p == home.first_provider()
            }
            // Every `app` has the same uid here, which no two accounts have elsewhere: a rule whose
            // owner is not the caller's is a doubt.
            (Whom::One(To::Account(of, id)), Caller::App(owner, _) | Caller::Service(owner, _)) => {
                id == APP && (in_doubt || of == owner)
            }
            (Whom::One(_), _) => false,
        }
    }

    /// Q714 a: an account never adds a key to an account, whatever its role.
    fn is_withheld(&self) -> bool {
        self.is_account() && WITHHELD.contains(&self.permission)
    }

    fn is_account(&self) -> bool {
        matches!(self.caller, Caller::App(..) | Caller::Service(..))
    }

    /// Whether this grant gives the caller the permission, its condition aside.
    fn counts(&self, g: &Grant) -> bool {
        let holds = match g.gives {
            Gives::Predefined(role) => means(role, self.permission.name(), g.on.node().kind()),
            Gives::Ops => self.permission == WRITES[usize::from(g.on == Platform)],
            _ => false,
        };
        // I9, I3: a provider that is there and not disabled, and of who the place belongs to.
        let vouches = |p: u128| {
            let of_the_place = PROVIDERS.contains(&(p, g.on.home()));
            of_the_place && self.health_of(p) == Health::Enabled
        };
        let to_caller = match (g.to, self.caller) {
            (To::User(p, id), Caller::Ann(home, _) | Caller::AnnSilent(home)) => {
                id == "ann" && p == home.first_provider() && vouches(p)
            }
            (To::Group(p, id), Caller::Ann(home, in_staff)) => {
                in_staff && id == "staff" && p == home.first_provider() && vouches(p)
            }
            // I3: a guest by their own organization's provider, where the grant says that it is.
            (To::TheirUser(20, "ann"), Caller::Ann(..) | Caller::AnnSilent(_))
            | (To::TheirGroup(20, "staff"), Caller::Ann(_, true)) => {
                self.is_guest() && self.health_of(20) == Health::Enabled
            }
            // S-R22: the platform's on the platform, an organization's in it, a project's in that
            // project only.
            (To::Account(of, id), Caller::App(owner, _) | Caller::Service(owner, _)) => {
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
        let excepts = self.rules.iter().filter(|r| r.except.is_some()).count();
        10 * (self.grants.len() + self.rules.len())
            + before
            + excepts
            + self.lives.len()
            + self.healths.len()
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
            tags: self.tagged(place).stored(),
        };
        let providers = |of: Place| {
            let theirs = PROVIDERS.iter().filter(|p| p.1 == of);
            let there = theirs.filter(|p| self.health_of(p.0) != Health::Deleted);
            let read = there.map(|p| Provider {
                uid: uid(p.0),
                disabled: self.health_of(p.0) == Health::Disabled,
            });
            read.collect::<Vec<_>>()
        };
        let umbrella = || Outside {
            name: name("umbrella"),
            uid: uid(Umbrella as u128),
            providers: providers(Umbrella),
            suspended: torngat_iam::Suspended::No,
        };
        let is_acme_s = self.agreed && self.asked.home() == Acme;
        let mut facts = Facts {
            chain: self.path().iter().copied().map(node).collect(),
            providers: providers(self.asked.home()),
            outside: is_acme_s.then(umbrella).into_iter().collect(),
            rules: Some((0..).zip(&self.rules).map(|(n, r)| r.stored(n)).collect()),
            suspended: torngat_iam::Suspended::No,
            now: None,
            answers: Default::default(),
        };
        let answer = |when, of: String, tag: String| {
            let answer = match when {
                When::Always | When::Open | When::ApprovedOpen => return None,
                When::True | When::Approved => Answer::True,
                When::False | When::Ended => Answer::False,
                When::NoTag => Answer::NoTag([name(&tag)].into()),
            };
            Some((condition(&of).formula, answer))
        };
        for (n, r) in self.rules.iter().enumerate() {
            let answer = answer(r.when, format!("rule {n}"), format!("of-r{n}"));
            facts.answers.extend(answer);
        }
        for (id, g) in (100..).zip(&self.grants) {
            let answer = answer(g.when, format!("grant {id}"), format!("of-{id}"));
            facts.answers.extend(answer);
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
                groups: Groups::Stated(in_staff.then(|| "staff".to_owned()).into_iter().collect()),
                super_admin: false,
            }),
            Self::AnnSilent(home) => {
                let Who::User(ann) = Self::Ann(home, true).who() else {
                    unreachable!()
                };
                Who::User(User {
                    groups: Groups::NotStated,
                    ..ann
                })
            }
            Self::AnnBefore => {
                let Who::User(ann) = Self::Ann(Acme, true).who() else {
                    unreachable!()
                };
                Who::User(User {
                    owner: Owner::Organization(uid(BEFORE)),
                    ..ann
                })
            }
            Self::SuperAdmin(home, before) => Who::User(User {
                owner: home.uid().map_or(Owner::Platform, |id| {
                    Owner::Organization(uid(if before { BEFORE } else { id }))
                }),
                provider_uid: uid(SUPER_ADMIN),
                id: "account".to_owned(),
                groups: Groups::Stated(Vec::new()),
                super_admin: true,
            }),
            Self::Unflagged => {
                let Who::User(account) = Self::SuperAdmin(Acme, false).who() else {
                    unreachable!()
                };
                Who::User(User {
                    super_admin: false,
                    ..account
                })
            }
            Self::App(owner, before) => Who::Account(Account {
                owner: owner.owner(),
                owner_uid: owner.uid().map(|id| uid(if before { BEFORE } else { id })),
                name: name("app"),
                uid: uid(APP),
                acting_for: None,
            }),
            Self::Service(owner, before) => {
                let Who::Account(app) = Self::App(owner, before).who() else {
                    unreachable!()
                };
                Who::Account(Account {
                    acting_for: Some(ActingFor {
                        organization: name("umbrella"),
                        organization_uid: uid(UMBRELLA.1),
                        account: name("app"),
                        account_uid: uid(APP),
                    }),
                    ..app
                })
            }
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
                To::TheirUser(p, id) => outsider(UMBRELLA, p, id),
                To::TheirGroup(p, id) => outsider(UMBRELLA, p, &format!("group:{id}")),
                To::Account(owner, id) => Principal::ServiceAccount(AccountRef {
                    owner: owner.owner(),
                    account: name("app"),
                    account_uid: Some(uid(id)),
                }),
            },
            create_time: OffsetDateTime::UNIX_EPOCH,
            created_by: "laptop".to_owned(),
            origin: match self.when.is_an_approval_s() {
                true => Origin::Approval,
                false => Origin::Direct,
            },
            request: self.when.is_an_approval_s().then(|| uid(id)),
            condition: (self.when != When::Always).then(|| condition(&format!("grant {id}"))),
        });
        match self.gives {
            Gives::Unreadable => read.binding = None,
            Gives::AnotherId => read.id = uid(BEFORE).to_string(),
            _ => {}
        }
        read
    }
}

impl Whom {
    fn principal(self) -> DenyPrincipal {
        let of = |provider, id: &str| Identity {
            organization: None,
            organization_uid: None,
            provider: name("corp"),
            provider_uid: Some(uid(provider)),
            id: id.to_owned(),
        };
        let theirs = |provider, id: &str| Identity {
            organization: Some(name("umbrella")),
            organization_uid: Some(uid(UMBRELLA.1)),
            ..of(provider, id)
        };
        match self {
            Self::Outside => DenyPrincipal::External(ExternalOrganization {
                organization: name("umbrella"),
                organization_uid: Some(uid(UMBRELLA.1)),
            }),
            Self::One(To::TheirUser(p, id)) => DenyPrincipal::User(theirs(p, id)),
            Self::One(To::TheirGroup(p, id)) => DenyPrincipal::Group(theirs(p, id)),
            Self::All => DenyPrincipal::All {},
            Self::Users => DenyPrincipal::Users {},
            Self::Accounts => DenyPrincipal::ServiceAccounts {},
            Self::One(To::User(p, id)) => DenyPrincipal::User(of(p, id)),
            Self::One(To::Group(p, id)) => DenyPrincipal::Group(of(p, id)),
            Self::One(To::Account(owner, id)) => DenyPrincipal::ServiceAccount(AccountRef {
                owner: owner.owner(),
                account: name("app"),
                account_uid: Some(uid(id)),
            }),
        }
    }
}

impl Rule {
    /// Named by its place in the list.
    fn stored(&self, n: usize) -> StoredDenyRule {
        let named = format!("r{n}");
        let (permissions, sets) = match self.denies {
            Denies::Read => (vec![READS[0].name().to_owned()], vec![]),
            Denies::Changes => (vec![], vec![PermissionSet::Changes]),
            Denies::Unreadable => return StoredDenyRule::decode(&named, b"{}"),
        };
        let record = DenyRuleRecord {
            v: Format,
            uid: uid(800 + n as u128),
            name: name(&named),
            node: self.on.node(),
            node_uid: uid(if self.before { BEFORE } else { self.on as u128 }),
            spec: NewDenyRuleSpec {
                principals: vec![self.about.principal()],
                except: self.except.iter().map(|e| e.principal()).collect(),
                permissions,
                sets,
                condition: None,
            },
            create_time: OffsetDateTime::UNIX_EPOCH,
            created_by: "laptop".to_owned(),
            condition: (self.when != When::Always).then(|| condition(&format!("rule {n}"))),
        };
        StoredDenyRule::decode(&named, &record.encode().unwrap())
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
const PREDEFINED: [&str; 7] = [
    "viewer",
    "editor",
    "admin",
    "auditor",
    ACCOUNT_KEY_ROLE,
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
    /// What is asked in an organization, and on the platform.
    asks: [&'static [Permission]; 2],
    /// Which of the decisions are explained too ([`assert_explained`]).
    explains: Explains,
}

/// The explaining takes longer than all the rest: it is left out where the states of the nodes and the
/// providers, or the permissions, make most of the questions, and other tests ask the same grants.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Explains {
    Every,
    /// Those where each node is active and each provider enabled.
    WhereAllIsWell,
    None,
}

const READ_AND_WRITE: [&[Permission]; 2] = [&[READS[0], WRITES[0]], &[READS[1], WRITES[1]]];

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
    asks: READ_AND_WRITE,
    explains: Explains::Every,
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
    asks: READ_AND_WRITE,
    explains: Explains::Every,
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
                            when: When::Always,
                        });
                    }
                }
            }
        }
        grants.retain(|g| g.on != Platform || !g.before);
        grants
    }

    /// Asks everything about `asked` with each of these sets of grants and rules stored, in each of these states.
    fn ask(
        &self,
        asked: Place,
        states: &[States],
        sets: impl Iterator<Item = (Vec<Grant>, Vec<Rule>)>,
        compared: &mut Compared,
    ) {
        self.ask_of(Case::new(asked, Vec::new()), states, sets, compared);
    }

    /// The same in the world of `case`, with its tags.
    fn ask_of(
        &self,
        mut case: Case,
        states: &[States],
        sets: impl Iterator<Item = (Vec<Grant>, Vec<Rule>)>,
        compared: &mut Compared,
    ) {
        let asked = case.asked;
        let on_platform = usize::from(asked == Platform);
        let permissions = self.asks[on_platform];
        let catalogue = catalogue(asked, &[WRITES[on_platform]]);
        let node = asked.node();
        let known = permissions.iter().map(|p| {
            let holds = |r: &&str| means(r, p.name(), node.kind());
            PREDEFINED.into_iter().filter(holds).collect::<Vec<_>>()
        });
        let known: Vec<_> = known.collect();
        let callers: Vec<_> = self.callers.iter().map(|c| (*c, c.who())).collect();
        for (grants, rules) in sets {
            (case.grants, case.rules) = (grants, rules);
            for (lives, healths) in states {
                case.lives.clone_from(lives);
                case.healths.clone_from(healths);
                let explains = match self.explains {
                    Explains::Every => true,
                    Explains::WhereAllIsWell => lives.is_empty() && healths.is_empty(),
                    Explains::None => false,
                };
                let facts = case.facts();
                for (caller, who) in &callers {
                    case.caller = *caller;
                    for (p, held_by) in permissions.iter().zip(&known) {
                        case.permission = *p;
                        let got = decide(&catalogue, &facts, who, *p, scope(&node));
                        if explains {
                            assert_explained((&catalogue, &facts), who, *p, &node, &got);
                        }
                        let expected = case.expected();
                        let mut agrees = case.agrees(&got, expected, held_by);
                        let mut whens = (case.grants.iter().map(|g| g.when))
                            .chain(case.rules.iter().map(|r| r.when));
                        if whens.any(|w| w != When::Always) {
                            let on = scope(&node);
                            let asked = formulas_asked(&catalogue, &facts, who, *p, None, on);
                            agrees &= match asked {
                                Ok(asked) => {
                                    let asked =
                                        asked.into_iter().map(|(f, of)| (f.text.clone(), of));
                                    asked.eq(case.asked())
                                }
                                Err(e) => case.stops() && e == Undecided::UnreadableDenyRule,
                            };
                        }
                        compared.one(case.size(), agrees, expected, || {
                                format!("{case:#?}\nshould be allowed: {expected}\ngot: {got:?}\nfrom {facts:#?}")
                            });
                    }
                }
            }
        }
    }

    /// No grant, and every one.
    fn ask_one(&self, asked: Place, states: &[States], compared: &mut Compared) {
        let one = self.grants(above(asked)).into_iter().map(|g| vec![g]);
        let sets = [vec![]].into_iter().chain(one);
        self.ask(asked, states, sets.map(|g| (g, vec![])), compared);
    }

    /// Every two grants, one twice too, both ways round.
    fn ask_two(&self, asked: Place, states: &[States], compared: &mut Compared) {
        let grants = self.grants(above(asked));
        let sets = twos(&grants).map(|g| (g, vec![]));
        self.ask(asked, states, sets, compared);
    }
}

fn twos<T: Copy>(all: &[T]) -> impl Iterator<Item = Vec<T>> {
    let both = |a: &T| all.iter().map(|b| vec![*a, *b]).collect::<Vec<_>>();
    all.iter().flat_map(both)
}

/// The place, and those it is in while all is there.
fn above(asked: Place) -> &'static [Place] {
    Case::new(asked, Vec::new()).path()
}

/// The nodes that are not active, and the providers that are not enabled.
type States = (Vec<(Place, Life)>, Vec<(u128, Health)>);

/// Every state in which `nodes` of the places of `asked` are not active and `providers` of those of its
/// organization are not enabled.
fn states(asked: Place, nodes: usize, providers: usize) -> Vec<States> {
    let places = above(asked).iter().filter(|p| **p != Platform);
    let lives = places.map(|p| {
        let ends = match p {
            Acme | Umbrella => &[Life::Deleting, Life::Gone, Life::Missing][..],
            // A folder above that is not there is a broken chain, which another test asks about.
            Eng if asked != Eng => &[Life::Deleting],
            _ => &[Life::Deleting, Life::Missing],
        };
        ends.iter().map(|life| (*p, *life)).collect()
    });
    let ours = PROVIDERS.iter().filter(|p| p.1 == asked.home());
    let healths = ours.map(|p| vec![(p.0, Health::Disabled), (p.0, Health::Deleted)]);
    let healths = choose(&healths.collect::<Vec<_>>(), providers);
    let lives = choose(&lives.collect::<Vec<_>>(), nodes);
    let each = |l: &Vec<_>| {
        healths
            .iter()
            .map(|h| (l.clone(), h.clone()))
            .collect::<Vec<_>>()
    };
    lives.iter().flat_map(each).collect()
}

/// Every way to take one of `count` of the lists.
fn choose<T: Copy>(lists: &[Vec<T>], count: usize) -> Vec<Vec<T>> {
    let Some((first, rest)) = lists.split_first().filter(|_| count > 0) else {
        return if count == 0 { vec![vec![]] } else { vec![] };
    };
    let mut all = choose(rest, count);
    for more in choose(rest, count - 1) {
        all.extend(first.iter().map(|t| [&[*t], &more[..]].concat()));
    }
    all
}

/// At most one of each.
fn near(asked: Place) -> Vec<States> {
    let each = [(0, 0), (0, 1), (1, 0), (1, 1)];
    each.iter()
        .flat_map(|(n, p)| states(asked, *n, *p))
        .collect()
}

impl Case {
    /// Whether the answer is what it should be. An allow is by the key's rule for the key and by a grant
    /// that counts for another. A refusal names the roles that would do, the same whatever is stored
    /// (I6): none, where no role would; or, to who a grant allows, the rules that refuse. Only a rule that
    /// cannot be read is an error, and then a condition without an answer that could make the difference.
    fn agrees(&self, got: &Result<Outcome, Undecided>, expected: bool, known: &[&str]) -> bool {
        match got {
            Ok(Outcome::Allow { by }) => {
                // Of several, one without a condition.
                let when = match self.has(When::Always) {
                    true => When::Always,
                    false => When::True,
                };
                let counts = |id| {
                    let mut grants = (100..).zip(&self.grants);
                    grants.any(|(n, g)| uid(n) == id && g.when == when && self.counts(g))
                };
                expected
                    && match by {
                        By::AdminKey => self.caller == Caller::Key,
                        By::SuperAdmin => self.is_super_admin(),
                        By::Binding { id, .. } => counts(*id),
                    }
            }
            Ok(Outcome::Deny {
                held_by,
                rules,
                missing_tags,
            }) => {
                let told = held_by.iter().map(|r| r.as_str());
                let known = if self.is_withheld() { &[] } else { known };
                // S-R25: an account is not told of the role that it can never hold.
                let is_app = matches!(self.caller, Caller::App(..));
                let known: Vec<_> = (known.iter().copied())
                    .filter(|r| !(is_app && *r == ACCOUNT_KEY_ROLE))
                    .collect();
                let refusing = self.refusing().into_iter();
                let refusing: Vec<_> = refusing.map(|n| name(&format!("r{n}"))).collect();
                !expected
                    && !self.stops()
                    && !self.is_open()
                    && missing_tags.iter().map(Name::as_str).eq(&self.missing())
                    && if self.granted() {
                        held_by.is_empty() && *rules == refusing
                    } else {
                        rules.is_empty() && told.eq(known)
                    }
            }
            // Nothing is suspended here.
            Ok(Outcome::Suspended) => false,
            Err(Undecided::UnreadableDenyRule) => self.stops(),
            Err(e) => !self.stops() && self.is_open() && *e == Undecided::NoAnswer,
        }
    }
}

const PLACES: [Place; 5] = [Platform, Acme, Eng, Web, Db];

/// The super admin accounts, and one whose flag was forgotten.
const EMERGENCIES: &[Caller] = &[
    Caller::SuperAdmin(Acme, false),
    Caller::SuperAdmin(Acme, true),
    Caller::SuperAdmin(Umbrella, false),
    // There is none of the platform. Were there one, it would have nothing.
    Caller::SuperAdmin(Platform, false),
    Caller::Unflagged,
];

/// What each may do with one grant to anybody, itself too, where a node or a provider is not as it should
/// be: `acme`'s has in `acme` what `admin` has, and nobody else has anything.
#[test]
fn an_super_admin_has_what_admin_has_at_home() {
    let of = Size {
        gives: &[
            Gives::Predefined("admin"),
            Gives::Predefined("platform.admin"),
            Gives::Unreadable,
        ],
        to: &[To::User(10, "ann"), To::User(SUPER_ADMIN, "someone")],
        callers: EMERGENCIES,
        asks: [Permission::ALL; 2],
        explains: Explains::None,
    };
    let mut compared = Compared::default();
    for asked in PLACES {
        of.ask_one(asked, &near(asked), &mut compared);
    }
    compared.end(3_091_380, 221_940);
}

/// Q748: with every one of these rules, also one that cannot be read, which refuses everybody else.
#[test]
fn no_deny_rule_is_about_the_super_admin() {
    let of = Size {
        callers: EMERGENCIES,
        ..RULED
    };
    let rules = rules(&[Acme, Web, Db], &[Whom::All, Whom::Users], &[None]);
    let whens = [When::Always, When::True, When::Open];
    let mut compared = Compared::default();
    for asked in [Acme, Eng, Web, Db] {
        let rules = rules
            .iter()
            .flat_map(|r| whens.map(|when| Rule { when, ..*r }));
        let sets = rules.map(|r| (everybody(), vec![r]));
        of.ask(asked, &states(asked, 0, 0), sets, &mut compared);
    }
    compared.end(3_000, 600);
}

/// I10: it may give every role of an organization at home, and where its flag is forgotten, none. Of
/// `acme`'s, four roles in each of its four places, and on `acme` itself the one for accounts' keys.
#[test]
fn the_super_admin_gives_the_roles_of_its_organization() {
    let mut compared = Compared::default();
    for asked in PLACES {
        let case = [Case::new(asked, Vec::new())].into_iter();
        ask_giving(asked, EMERGENCIES, case, &mut compared);
    }
    compared.end(175, 17);
}

#[test]
fn every_question_with_one_grant() {
    let mut compared = Compared::default();
    for asked in PLACES {
        ONE.ask_one(asked, &near(asked), &mut compared);
    }
    compared.end(3_169_114, 246_444);
}

/// Q714 a: what no account has, asked with one grant of every role to everybody. Allowed are the key,
/// and who is `ann` with `admin`.
#[test]
fn no_account_has_what_is_withheld() {
    let of = Size {
        asks: [WITHHELD, WITHHELD],
        explains: Explains::WhereAllIsWell,
        ..ONE
    };
    let mut compared = Compared::default();
    for asked in PLACES {
        of.ask_one(asked, &near(asked), &mut compared);
    }
    compared.end(3_169_114, 244_300);
}

#[test]
fn every_question_with_two_nodes_that_are_not_active() {
    let of = Size {
        explains: Explains::None,
        ..ONE
    };
    let mut compared = Compared::default();
    for asked in PLACES {
        let states = [states(asked, 2, 0), states(asked, 2, 1)].concat();
        of.ask_one(asked, &states, &mut compared);
    }
    compared.end(3_663_530, 283_358);
}

#[test]
fn every_question_with_two_providers_that_are_not_enabled() {
    let of = Size {
        explains: Explains::None,
        ..ONE
    };
    let mut compared = Compared::default();
    for asked in PLACES {
        let states = [states(asked, 0, 2), states(asked, 1, 2)].concat();
        of.ask_one(asked, &states, &mut compared);
    }
    compared.end(2_519_816, 194_696);
}

/// In parts, a test each, that run at the same time.
fn two_grants(asked: Place, questions: usize, allowed: usize) {
    let mut compared = Compared::default();
    TWO.ask_two(asked, &near(asked), &mut compared);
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

const ANN: Whom = Whom::One(To::User(10, "ann"));
const STAFF: Whom = Whom::One(To::Group(10, "staff"));
const ACME_S_APP: Whom = Whom::One(To::Account(Acme, APP));

/// Everybody of `acme` whom a rule is asked about, and those whom none is about.
const RULED: Size = Size {
    gives: &[],
    to: &[],
    callers: &[
        Caller::Key,
        Caller::Ann(Acme, false),
        Caller::Ann(Acme, true),
        Caller::AnnSilent(Acme),
        Caller::AnnBefore,
        Caller::Ann(Umbrella, true),
        Caller::AnnSilent(Platform),
        Caller::App(Acme, false),
        Caller::App(Web, false),
        Caller::App(Db, false),
        Caller::App(Platform, false),
    ],
    asks: READ_AND_WRITE,
    explains: Explains::Every,
};

/// Every rule on these places, about each of `abouts` but for each of `excepts`; and one that cannot
/// be read.
fn rules(on: &[Place], abouts: &[Whom], excepts: &[Option<Whom>]) -> Vec<Rule> {
    let mut rules = vec![Rule {
        on: on[0],
        before: false,
        about: abouts[0],
        except: None,
        denies: Denies::Unreadable,
        when: When::Always,
    }];
    for on in on {
        for before in [false, true] {
            for about in abouts {
                for except in excepts {
                    for denies in [Denies::Read, Denies::Changes] {
                        rules.push(Rule {
                            on: *on,
                            before,
                            about: *about,
                            except: *except,
                            denies,
                            when: When::Always,
                        });
                    }
                }
            }
        }
    }
    rules
}

/// `admin` for everybody of `acme`, where each can have it: a rule is in front of every allow.
fn everybody() -> Vec<Grant> {
    let admin = |on, to| Grant {
        on,
        before: false,
        gives: Gives::Predefined("admin"),
        to,
        when: When::Always,
    };
    vec![
        admin(Acme, To::User(10, "ann")),
        admin(Acme, To::Account(Acme, APP)),
        admin(Web, To::Account(Web, APP)),
        admin(Db, To::Account(Db, APP)),
    ]
}

/// I15, with one rule: on each node that can have one, about each kind of caller, with an exception and
/// without, for who states their groups and who does not.
#[test]
fn every_question_with_one_rule() {
    let abouts = [
        Whom::All,
        Whom::Users,
        Whom::Accounts,
        ANN,
        Whom::One(To::User(10, "bob")),
        // Named as the group is.
        Whom::One(To::User(10, "staff")),
        Whom::One(To::User(11, "ann")),
        STAFF,
        Whom::One(To::Group(10, "other")),
        Whom::One(To::Group(11, "staff")),
        ACME_S_APP,
        Whom::One(To::Account(Acme, APP_BEFORE)),
        Whom::One(To::Account(Web, APP)),
        Whom::One(To::Account(Db, APP)),
    ];
    // A rule cannot let everyone through.
    let but_for = abouts[1..].iter().map(|a| Some(*a));
    let excepts: Vec<_> = [None].into_iter().chain(but_for).collect();
    let rules = rules(&[Acme, Web, Db], &abouts, &excepts);
    let by_group = vec![Grant {
        to: To::Group(10, "staff"),
        ..everybody()[0]
    }];
    let mut compared = Compared::default();
    for asked in [Acme, Eng, Web, Db] {
        let all_well = states(asked, 0, 0);
        let any = [all_well.clone(), states(asked, 1, 0)].concat();
        for (grants, states) in [
            (everybody(), &any),
            (by_group.clone(), &all_well),
            (vec![], &all_well),
        ] {
            let sets = rules.iter().map(|r| (grants.clone(), vec![*r]));
            RULED.ask(asked, states, sets, &mut compared);
        }
    }
    compared.end(1_604_746, 413_198);
}

/// With two rules, both ways round: either refuses, and an exception of one is none of the other.
#[test]
fn every_question_with_two_rules() {
    let abouts = [Whom::All, Whom::Users, STAFF, ACME_S_APP];
    let rules = rules(&[Acme, Web], &abouts, &[None, Some(ANN), Some(STAFF)]);
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let sets = twos(&rules).map(|r| (everybody(), r));
        RULED.ask(asked, &states(asked, 0, 0), sets, &mut compared);
    }
    compared.end(413_996, 112_334);
}

/// With tags: whichever each node has, also where they were not read, every answer is the one without
/// them, as no rule and no grant reads one. And the tag that counts on a node is its own, or that of the
/// nearest above it, an error where one of them was not read.
#[test]
fn every_question_with_one_rule_and_tags() {
    let abouts = [Whom::All, Whom::Users, STAFF, ACME_S_APP];
    let rules = rules(&[Acme, Web], &abouts, &[None, Some(ANN), Some(STAFF)]);
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let each = above(asked).iter().map(|p| {
            let of = [Tagged::NotRead, Tagged::No, Tagged::Prod, Tagged::Dev];
            of.map(|tagged| (*p, tagged)).to_vec()
        });
        let each: Vec<_> = each.collect();
        for tags in choose(&each, each.len()) {
            let case = Case {
                tags,
                ..Case::new(asked, Vec::new())
            };
            let mut counts = Ok(Tagged::No);
            for place in case.path() {
                counts = match (counts, case.tagged(*place)) {
                    (Err(first), _) => Err(first),
                    (_, Tagged::NotRead) => Err(Undecided::TagsNotRead(place.node())),
                    (above, Tagged::No) => above,
                    (_, own) => Ok(own),
                };
            }
            let counts = counts.map(|t| t.stored().unwrap());
            assert_eq!(case.facts().tags(), counts, "{case:#?}");
            let sets = rules.iter().map(|r| (everybody(), vec![*r]));
            RULED.ask_of(case, &states(asked, 0, 0), sets, &mut compared);
        }
    }
    compared.end(145_112, 55_024);
}

const WHENS: [When; 5] = [
    When::Always,
    When::True,
    When::False,
    When::NoTag,
    When::Open,
];

fn when(g: &Grant, when: When) -> Grant {
    Grant { when, ..*g }
}

/// A condition that is true, one that is false, one that needs a tag that is not there and one without an
/// answer, on every grant there can be:
/// only the first allows, and only where the same grant without one would.
#[test]
fn every_question_with_a_condition() {
    let mut compared = Compared::default();
    for asked in PLACES {
        let grants = ONE.grants(above(asked));
        let sets = grants.iter().flat_map(|g| WHENS.map(|w| vec![when(g, w)]));
        let sets = sets.map(|g| (g, vec![]));
        ONE.ask(asked, &states(asked, 0, 0), sets, &mut compared);
    }
    compared.end(545_870, 42_422);
}

/// With two grants, each with a condition or without: one that is false or has no answer takes nothing
/// from what the other gives, and one without decides alone.
#[test]
fn every_question_with_two_conditions() {
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let mut grants = TWO.grants(above(asked));
        grants.retain(|g| !g.before);
        let sets = twos(&grants).flat_map(|two| {
            let each = |a| WHENS.map(|b| vec![when(&two[0], a), when(&two[1], b)]);
            WHENS.map(each).concat()
        });
        let sets = sets.map(|g| (g, vec![]));
        TWO.ask(asked, &states(asked, 0, 0), sets, &mut compared);
    }
    compared.end(625_000, 58_400);
}

/// With a rule: whom it refuses is refused whatever the condition, and is told of the rule only once
/// the condition is known to be true.
#[test]
fn every_question_with_a_condition_and_a_rule() {
    let abouts = [Whom::All, Whom::Users, STAFF, ACME_S_APP];
    let rules = rules(&[Acme, Web], &abouts, &[None, Some(ANN), Some(STAFF)]);
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let sets = rules.iter().flat_map(|r| {
            let all = |w| everybody().iter().map(|g| when(g, w)).collect();
            WHENS.map(|w| (all(w), vec![*r]))
        });
        RULED.ask(asked, &states(asked, 0, 0), sets, &mut compared);
    }
    compared.end(21_340, 4_256);
}

/// A rule with a condition refuses as one without does, unless the condition is false: with one that
/// has no answer nothing is decided for whom it would refuse, whatever the condition of their grant.
#[test]
fn every_question_with_a_rule_that_has_a_condition() {
    let abouts = [Whom::All, Whom::Users, STAFF, ACME_S_APP];
    let rules = rules(&[Acme, Web], &abouts, &[None, Some(ANN), Some(STAFF)]);
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let sets = rules.iter().flat_map(|r| {
            let all = |w| everybody().iter().map(|g| when(g, w)).collect::<Vec<_>>();
            let each = |g| WHENS.map(|w| (all(g), vec![Rule { when: w, ..*r }]));
            WHENS.map(each).into_iter().flatten()
        });
        RULED.ask(asked, &states(asked, 0, 0), sets, &mut compared);
    }
    compared.end(106_700, 21_556);
}

/// With two rules, each with a condition or without: one that is false or has no answer takes nothing
/// from what the other refuses, and one without decides alone.
#[test]
fn every_question_with_two_rules_that_have_conditions() {
    let rules = rules(&[Acme, Web], &[Whom::All, STAFF], &[None]);
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let sets = twos(&rules).flat_map(|two| {
            let with = |n: usize, when| Rule { when, ..two[n] };
            let each = |a| WHENS.map(|b| (everybody(), vec![with(0, a), with(1, b)]));
            WHENS.map(each).concat()
        });
        RULED.ask(asked, &states(asked, 0, 0), sets, &mut compared);
    }
    compared.end(317_900, 76_228);
}

/// I10: whatever the answer to a condition, what is held under it is not given to another.
#[test]
fn a_role_is_not_given_by_who_holds_it_under_a_condition() {
    let mut compared = Compared::default();
    for asked in [Platform, Web] {
        let grants = ONE.grants(above(asked));
        let cases = grants.iter().flat_map(|g| WHENS.map(|w| when(g, w)));
        let cases = cases.map(|g| Case::new(asked, vec![g]));
        ask_giving(asked, ONE.callers, cases, &mut compared);
    }
    compared.end(786_695, 32_219);
}

/// Q759 a: the condition of a rule counts as it is, where the role is given: one that is false takes
/// nothing from what they give, one that is true does what a rule without does.
#[test]
fn a_role_is_given_as_the_condition_of_a_rule_says() {
    let rules = rules(
        &[Acme, Web],
        &[Whom::All, STAFF, ACME_S_APP],
        &[None, Some(ANN)],
    );
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let with = |when| rules.iter().map(move |r| Rule { when, ..*r });
        let cases = WHENS.into_iter().flat_map(with).map(|r| Case {
            rules: vec![r],
            ..Case::new(asked, everybody())
        });
        ask_giving(asked, RULED.callers, cases, &mut compared);
    }
    compared.end(37_730, 8_125);
}

/// The people of `umbrella` and of `acme`, and those who are never guests.
const GUESTS: &[Caller] = &[
    Caller::Key,
    Caller::Ann(Acme, true),
    Caller::AnnBefore,
    Caller::Ann(Umbrella, false),
    Caller::Ann(Umbrella, true),
    Caller::AnnSilent(Umbrella),
    Caller::Ann(Platform, true),
    Caller::SuperAdmin(Umbrella, false),
    Caller::App(Acme, false),
    Caller::App(Umbrella, false),
];

/// I3: with one grant of every form to `ann` of either organization, to the group of the name or to
/// somebody else, said to be of `umbrella` or not; where the two agree and where they do not. Without the
/// agreement each answer is a stranger's.
#[test]
fn every_question_with_one_grant_and_guests() {
    let of = Size {
        to: &[
            To::User(10, "ann"),
            To::User(20, "ann"),
            To::Group(20, "staff"),
            To::TheirUser(20, "ann"),
            To::TheirUser(20, "bob"),
            To::TheirUser(20, "staff"),
            To::TheirUser(10, "ann"),
            To::TheirUser(30, "ann"),
            To::TheirGroup(20, "staff"),
            To::TheirGroup(20, "ann"),
            To::TheirGroup(10, "staff"),
        ],
        callers: GUESTS,
        ..ONE
    };
    let mut compared = Compared::default();
    for asked in PLACES {
        // At most one node that is not active, and the provider of `umbrella` as it should be, disabled
        // and deleted; the others are enabled.
        let lives = [states(asked, 0, 0), states(asked, 1, 0)].concat();
        let states = lives.into_iter().flat_map(|(lives, _)| {
            let theirs = [Health::Enabled, Health::Disabled, Health::Deleted];
            theirs.map(|h| (lives.clone(), vec![(20, h)]))
        });
        let states: Vec<_> = states.collect();
        for agreed in [false, true] {
            let case = Case {
                agreed,
                ..Case::new(asked, Vec::new())
            };
            let one = of.grants(above(asked)).into_iter().map(|g| vec![g]);
            let sets = one.map(|g| (g, vec![]));
            of.ask_of(case, &states, sets, &mut compared);
        }
    }
    compared.end(1_698_840, 171_624);
}

/// I15: with one rule about guests, about others or about both, and an exception of each kind.
#[test]
fn every_question_with_one_rule_and_guests() {
    let abouts = [
        Whom::All,
        Whom::Users,
        Whom::Accounts,
        Whom::Outside,
        ANN,
        Whom::One(To::User(20, "ann")),
        Whom::One(To::Group(20, "staff")),
        Whom::One(To::TheirUser(20, "ann")),
        Whom::One(To::TheirUser(20, "bob")),
        Whom::One(To::TheirUser(10, "ann")),
        Whom::One(To::TheirGroup(20, "staff")),
        Whom::One(To::TheirGroup(20, "other")),
    ];
    let but_for = abouts[1..].iter().map(|a| Some(*a));
    let excepts: Vec<_> = [None].into_iter().chain(but_for).collect();
    let rules = rules(&[Acme, Web], &abouts, &excepts);
    let of = Size {
        callers: GUESTS,
        ..RULED
    };
    let admin = |to| Grant {
        to,
        ..everybody()[0]
    };
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        for agreed in [false, true] {
            for to in [To::TheirUser(20, "ann"), To::TheirGroup(20, "staff")] {
                let grants = [&everybody()[..], &[admin(to)]].concat();
                let sets = rules.iter().map(|r| (grants.clone(), vec![*r]));
                let case = Case {
                    agreed,
                    ..Case::new(asked, Vec::new())
                };
                of.ask_of(case, &states(asked, 0, 0), sets, &mut compared);
            }
        }
    }
    compared.end(184_480, 56_896);
}

/// I10, Q818: a guest gives each role that they hold all of, and no other.
#[test]
fn a_guest_gives_the_roles_they_hold() {
    let of = Size {
        to: &[To::TheirUser(20, "ann"), To::TheirGroup(20, "staff")],
        ..ONE
    };
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        for agreed in [false, true] {
            let grants = of.grants(above(asked)).into_iter();
            let cases = grants.map(|g| Case {
                agreed,
                ..Case::new(asked, vec![g])
            });
            ask_giving(asked, GUESTS, cases, &mut compared);
        }
    }
    compared.end(29_120, 1_900);
}

/// As which a service of `umbrella` acts, and the same accounts themselves.
const SERVICES: &[Caller] = &[
    Caller::App(Acme, false),
    Caller::App(Web, false),
    Caller::Service(Platform, false),
    Caller::Service(Acme, false),
    Caller::Service(Acme, true),
    Caller::Service(Web, false),
    Caller::Service(Web, true),
    Caller::Service(Db, false),
    Caller::Service(Umbrella, false),
];

/// S-R22, I3: a service of `umbrella` has what the account has as which it acts, while the two agree, and
/// nothing without that; nor does a grant to anybody of `umbrella` give it anything.
#[test]
fn every_question_with_one_grant_and_services() {
    let of = Size {
        to: &[
            To::Account(Platform, APP),
            To::Account(Acme, APP),
            To::Account(Acme, APP_BEFORE),
            To::Account(Web, APP),
            To::Account(Db, APP),
            To::Account(Umbrella, APP),
            To::TheirUser(20, "ann"),
        ],
        callers: SERVICES,
        ..ONE
    };
    let mut compared = Compared::default();
    for asked in PLACES {
        let states = [states(asked, 0, 0), states(asked, 1, 0)].concat();
        for agreed in [false, true] {
            let case = Case {
                agreed,
                ..Case::new(asked, Vec::new())
            };
            let one = of.grants(above(asked)).into_iter().map(|g| vec![g]);
            let sets = one.map(|g| (g, vec![]));
            of.ask_of(case, &states, sets, &mut compared);
        }
    }
    compared.end(324_324, 612);
}

/// I15: a rule about the accounts, about `umbrella` or about the account itself refuses it to a service, and
/// so does one about all; an exception for the accounts lets no service through.
#[test]
fn every_question_with_one_rule_and_services() {
    let abouts = [
        Whom::All,
        Whom::Users,
        Whom::Accounts,
        Whom::Outside,
        Whom::One(To::Account(Acme, APP)),
        Whom::One(To::Account(Web, APP)),
        Whom::One(To::Account(Acme, APP_BEFORE)),
        Whom::One(To::TheirUser(20, "ann")),
    ];
    let but_for = abouts[1..].iter().map(|a| Some(*a));
    let excepts: Vec<_> = [None].into_iter().chain(but_for).collect();
    let rules = rules(&[Acme, Web], &abouts, &excepts);
    let of = Size {
        callers: SERVICES,
        ..RULED
    };
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        for agreed in [false, true] {
            let sets = rules.iter().map(|r| (everybody(), vec![*r]));
            let case = Case {
                agreed,
                ..Case::new(asked, Vec::new())
            };
            of.ask_of(case, &states(asked, 0, 0), sets, &mut compared);
        }
    }
    compared.end(36_936, 6_132);
}

/// A condition counts for a service as for the account: on what the account has, and on a rule about the
/// accounts or about `umbrella`.
#[test]
fn every_question_with_a_condition_and_a_rule_and_services() {
    let abouts = [Whom::Accounts, Whom::Outside];
    let rules = rules(&[Acme, Web], &abouts, &[None]);
    let of = Size {
        callers: SERVICES,
        ..RULED
    };
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        for agreed in [false, true] {
            let sets = rules.iter().flat_map(|r| {
                let all = |w| everybody().iter().map(|g| when(g, w)).collect::<Vec<_>>();
                let each = |g| WHENS.map(|w| (all(g), vec![Rule { when: w, ..*r }]));
                WHENS.map(each).into_iter().flatten()
            });
            let case = Case {
                agreed,
                ..Case::new(asked, Vec::new())
            };
            of.ask_of(case, &states(asked, 0, 0), sets, &mut compared);
        }
    }
    compared.end(30_600, 1_840);
}

/// I10: a service gives what the account may that it acts as, and never `admin`.
#[test]
fn a_service_gives_the_roles_its_account_holds() {
    let of = Size {
        to: &[To::Account(Acme, APP), To::Account(Web, APP)],
        ..ONE
    };
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        for agreed in [false, true] {
            let grants = of.grants(above(asked)).into_iter();
            let cases = grants.map(|g| Case {
                agreed,
                ..Case::new(asked, vec![g])
            });
            ask_giving(asked, SERVICES, cases, &mut compared);
        }
    }
    compared.end(26_208, 105);
}

/// Asks in each of these cases, about `asked`, of each caller whether they may give each role there.
fn ask_giving(
    asked: Place,
    callers: &[Caller],
    cases: impl Iterator<Item = Case>,
    compared: &mut Compared,
) {
    let on_platform = asked == Platform;
    let catalogue = catalogue(asked, &[WRITES[usize::from(on_platform)]]);
    let node = asked.node();
    let roles = PREDEFINED.map(|r| {
        let of_it = |p: &&Permission| means(r, p.name(), node.kind());
        let of_it = Permission::ALL.iter().filter(of_it).copied();
        (r, of_it.collect::<Vec<_>>())
    });
    for mut case in cases {
        let facts = case.facts();
        // What is held under a condition is as if it was not there, unless an approval gave it.
        let to_give = |g: &Grant| g.when.to_give().map(|w| when(g, w));
        case.grants = case.grants.iter().filter_map(to_give).collect();
        for caller in callers {
            case.caller = *caller;
            let who = caller.who();
            for (called, permissions) in &roles {
                let (mut lacks, mut is_open) = (Vec::new(), false);
                for p in permissions {
                    case.permission = *p;
                    if case.is_open() {
                        is_open = true;
                    } else if !case.expected() {
                        lacks.push(p);
                    }
                }
                let of_this_side = !permissions.is_empty();
                // What is lacking in any case is told, before that an answer is missing.
                let expected = of_this_side && lacks.is_empty() && !is_open;
                let got = may_give(&catalogue, &facts, &who, &role(called), scope(&node));
                // No role of the other side is given, not by the key either.
                // The answers to what is asked for it are all that it needs, for who may make one.
                let given = Given::Role(role(called), None, Reach::Others);
                let make = Permission::IamRoleBindingsCreate;
                let on = scope(&node);
                let asked = formulas_asked(&catalogue, &facts, &who, make, Some(&given), on);
                let mut fewer = facts.clone();
                fewer
                    .answers
                    .retain(|f, _| asked.as_ref().is_ok_and(|a| a.contains_key(f)));
                let makes = decide(&catalogue, &fewer, &who, make, on);
                let is_asked = !matches!(makes, Ok(Outcome::Allow { .. }))
                    || may_give(&catalogue, &fewer, &who, &role(called), on) == got;
                let agrees = is_asked
                    && match &got {
                        Ok(Give::Yes) => expected,
                        Ok(Give::NoSuchRole) => !of_this_side,
                        Ok(Give::NotHeld(Some(p))) => lacks.contains(&p) && !case.stops(),
                        Err(Undecided::UnreadableDenyRule) => of_this_side && case.stops(),
                        Err(Undecided::NoAnswer) => is_open && lacks.is_empty() && !case.stops(),
                        _ => false,
                    };
                compared.one(case.size(), agrees, expected, || {
                    format!("{case:#?}\nto give {called}: {expected}\ngot: {got:?}")
                });
            }
        }
    }
}

/// I10: whoever may give a role holds all of it there, and whoever holds all of it may.
#[test]
fn a_role_is_given_by_who_holds_all_of_it() {
    let mut compared = Compared::default();
    for asked in [Platform, Web] {
        let one = ONE.grants(above(asked)).into_iter();
        let one = one.map(|g| Case::new(asked, vec![g]));
        ask_giving(asked, ONE.callers, one, &mut compared);
    }
    compared.end(157_339, 6_531);
}

/// Every two grants to `ann`, of approvals and others, before the end and after it.
fn approved(asked: Place) -> impl Iterator<Item = Case> {
    let of = Size {
        gives: &[
            Gives::Predefined("viewer"),
            Gives::Predefined("editor"),
            Gives::Predefined("auditor"),
            Gives::Predefined("admin"),
        ],
        to: &[To::User(10, "ann")],
        ..TWO
    };
    let mut grants = of.grants(above(asked));
    grants.retain(|g| !g.before);
    const EACH: [When; 5] = [
        When::Always,
        When::True,
        When::Approved,
        When::Ended,
        When::ApprovedOpen,
    ];
    let sets = twos(&grants).collect::<Vec<_>>().into_iter();
    sets.flat_map(move |two| {
        let each = |a| EACH.map(|b| Case::new(asked, vec![when(&two[0], a), when(&two[1], b)]));
        EACH.map(each).concat()
    })
}

/// I10: what an approval gave somebody they give too, until its end, and what another condition gave them
/// they do not.
#[test]
fn a_role_is_given_by_who_holds_it_by_an_approval() {
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        ask_giving(asked, TWO.callers, approved(asked), &mut compared);
    }
    compared.end(56_000, 5_756);
}

/// What can come back to who gives it, they give only when they would hold all of it, and could give it,
/// without any approval. A move they make only by what they hold without any condition.
#[test]
fn what_an_approval_gave_does_not_come_back() {
    let make = Permission::IamRoleBindingsCreate;
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let catalogue = catalogue(asked, &[WRITES[0]]);
        let node = asked.node();
        let ann = Caller::Ann(Acme, true);
        let who = ann.who();
        let gives = |called, reach| Given::Role(role(called), None, reach);
        for mut case in approved(asked) {
            let facts = case.facts();
            case.caller = ann;
            let stored = case.grants.clone();
            // A move counts only what they hold under no condition at all.
            let go = Permission::TenancyProjectsMove;
            let moves = may_give_this(&catalogue, &facts, &who, go, &Given::Place, scope(&node));
            case.grants.retain(|g| g.when == When::Always);
            case.permission = go;
            let lasting = match case.expected() {
                true => Give::Yes,
                false => Give::OnlyForATime(go, Reach::Place),
            };
            for called in PREDEFINED {
                let ask = |reach| {
                    let gives = gives(called, reach);
                    may_give_this(&catalogue, &facts, &who, make, &gives, scope(&node))
                };
                let plain = may_give(&catalogue, &facts, &who, &role(called), scope(&node));
                case.grants = (stored.iter().copied())
                    .filter(|g| g.when == When::Always)
                    .collect();
                let mut holds = |p: &Permission| {
                    case.permission = *p;
                    !means(called, p.name(), node.kind()) || case.expected()
                };
                let holds_all = Permission::ALL.iter().all(&mut holds);
                case.grants = (stored.iter().copied())
                    .filter(|g| !g.when.is_an_approval_s())
                    .collect();
                case.permission = make;
                let keeps = holds_all && case.expected();
                let mut agrees = ask(Reach::Others) == plain && moves == Ok(lasting);
                for reach in [Reach::PerhapsGiver, Reach::Giver, Reach::StoredRole] {
                    agrees &= match (&plain, ask(reach)) {
                        (Ok(Give::Yes), Ok(Give::Yes)) => keeps,
                        (Ok(Give::Yes), Ok(Give::OnlyForATime(_, of))) => !keeps && of == reach,
                        (Ok(Give::Yes), _) => false,
                        (plain, got) => *plain == got,
                    };
                }
                let allowed = keeps && plain == Ok(Give::Yes);
                compared.one(case.size(), agrees, allowed, || {
                    format!("{stored:#?}\nto give {called} on {asked:?}: {allowed}\nto others: {plain:?}")
                });
            }
        }
    }
    compared.end(28_000, 1_679);
}

/// The same of what is held by two grants together, as `editor` and `auditor`: each has what the other
/// lacks.
#[test]
fn a_role_is_given_by_who_holds_all_of_it_by_two_grants() {
    let of = Size {
        gives: &[
            Gives::Predefined("viewer"),
            Gives::Predefined("editor"),
            Gives::Predefined("auditor"),
            Gives::Predefined("admin"),
            Gives::Ops,
        ],
        ..TWO
    };
    let mut compared = Compared::default();
    for asked in [Acme, Web] {
        let mut grants = of.grants(above(asked));
        grants.retain(|g| !g.before);
        let cases = twos(&grants).map(|g| Case::new(asked, g));
        ask_giving(asked, of.callers, cases, &mut compared);
    }
    compared.end(87_500, 10_706);
}

/// I10 with I15: what a rule refuses someone, they do not give to another.
#[test]
fn a_role_is_not_given_by_who_a_rule_refuses_some_of_it() {
    let abouts = [Whom::All, Whom::Users, Whom::Accounts, STAFF, ACME_S_APP];
    let rules = rules(&[Acme, Web], &abouts, &[None, Some(ANN), Some(STAFF)]);
    let cases = rules.iter().map(|r| Case {
        rules: vec![*r],
        ..Case::new(Web, everybody())
    });
    let mut compared = Compared::default();
    ask_giving(Web, RULED.callers, cases, &mut compared);
    compared.end(9_317, 1_866);
}

/// I12: a node has at most 256 grants. One more on any node of the chain, not only on the last, and
/// nothing is decided on it, but for the key; who belongs elsewhere is refused before any is counted.
#[test]
fn more_grants_than_a_node_can_have_are_an_error_wherever_they_are() {
    let mut asked_with = 0;
    for asked in PLACES {
        let catalogue = catalogue(asked, &[WRITES[usize::from(asked == Platform)]]);
        let node = asked.node();
        for on in above(asked) {
            let gives = if asked == Platform {
                "platform.viewer"
            } else {
                "viewer"
            };
            let grant = Grant {
                on: *on,
                before: false,
                gives: Gives::Predefined(gives),
                to: To::User(asked.home().first_provider(), "ann"),
                when: When::Always,
            };
            for (count, is_over) in [(256, false), (257, true)] {
                let case = Case::new(asked, vec![grant; count]);
                let ask = |caller: Caller| {
                    let (facts, who) = (case.facts(), caller.who());
                    decide(&catalogue, &facts, &who, case.permission, scope(&node))
                };
                let told = format!("{count} on {on:?}, asked about {asked:?}");
                match ask(Caller::Ann(asked.home(), false)) {
                    Ok(Outcome::Allow { .. }) => assert!(!is_over, "{told}"),
                    got => {
                        let over = Err(Undecided::TooManyBindings(on.node()));
                        assert!(is_over && got == over, "{told}: {got:?}");
                    }
                }
                let key = ask(Caller::Key);
                assert!(matches!(key, Ok(Outcome::Allow { .. })), "{told}: {key:?}");
                let other = ask(Caller::Ann(Umbrella, false));
                assert!(
                    matches!(other, Ok(Outcome::Deny { .. })),
                    "{told}: {other:?}"
                );
                asked_with += 1;
            }
        }
    }
    assert_eq!(asked_with, 18);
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

/// Every row of up to three nodes, of these seven and in these three states, whole or not: one that is
/// not the whole chain of the node asked about is an error, and one that is, is decided on (I12). And
/// every row of four of `acme`'s, all active, as a folder is in a folder only there.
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
        when: When::Always,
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
    let is_active = |s: StateKey| s.state == State::Active;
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
            rules: Some(Vec::new()),
            suspended: torngat_iam::Suspended::No,
            outside: Vec::new(),
            now: None,
            answers: Default::default(),
        };
        for asked in [&nodes[0], &nodes[1], &nodes[2], &nodes[4]] {
            let whole = is_whole(asked, &facts.chain);
            let top = facts.chain.first();
            let in_acme =
                top.is_some_and(|n| n.node == org("acme") && n.state.is_some_and(is_active));
            let got = decide(&catalogue, &facts, &ann, READS[0], scope(asked));
            assert_explained((&catalogue, &facts), &ann, READS[0], asked, &got);
            let agrees = match &got {
                Ok(Outcome::Allow { .. }) => whole && in_acme,
                Ok(Outcome::Deny { .. }) => whole && !in_acme,
                // Nothing is suspended here.
                Ok(Outcome::Suspended) => false,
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
    let of_acme = |n: &&NodeFacts| nodes[1..5].contains(&n.node) && n.state.is_some_and(is_active);
    let links: Vec<_> = links.iter().filter(of_acme).collect();
    for a in &links {
        for b in &links {
            for c in &links {
                for d in &links {
                    ask(vec![a, b, c, d]);
                }
            }
        }
    }
    compared.end(836_944, 27);
}

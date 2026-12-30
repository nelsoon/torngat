//! What the gate reads for a decision ([`crate::auth`]): the state keys of the nodes in the
//! request's path and, for a user, the role bindings on them and the tags of those nodes, the
//! identity providers and custom roles of their organization (or of the platform), and the
//! organization's deny rules, all in one view of the store ([`torngat_store::ReadSet`]).
//! For the administrator's key, whose rule needs no fact, the state keys alone, and nothing on the
//! platform. For everyone the suspensions of these nodes (#552), of which only that there is one
//! decides. With them, what the check of the caller rested on (for the administrator's key the
//! list of the keys), so that the caller and the facts are of one moment.
//!
//! For a user in a project that is in a folder, a second read finds the folders above it, in one view
//! with the first ([`folders`]).
//!
//! What cannot be read whole refuses: a state key, a project's record or a provider's that this
//! version does not read, a node's tags, a read over a bound or past [`LOAD_WITHIN`]. A role binding or a custom
//! role that does not decode is the one exception: it is given to the evaluator as such, which
//! passes it over. A deny rule that does not is given to it too, and refuses. The rules are left out
//! for a permission that none can deny: what repairs them must not need them.
//!
//! For an organization's super admin (#557), which is there for when the rest is wrong: the states,
//! the suspensions, the account and its newest code, and nothing that others of the organization write.
//! For a local user of one ([`crate::local_users`]) also their own record: it says of their session what
//! a provider's record says of anybody else's.
//!
//! For the platform's support (#552), which only a role binding serves: what is read for a user, without the
//! providers, the custom roles and the deny rules, as none of these is about it.
//!
//! At most [`SETS`] of these reads run at once in one program for users, [`FOLDER_SETS`] of the second
//! ones beside them, and [`KEY_SETS`] for the administrator's keys, whose reads users therefore cannot
//! hold up. A decision that waits for the
//! formula program has none of them ([`crate::formulas`]). The places of
//! [`crate::places`] do not bound them, as a request that is sent on has none.

use std::collections::BTreeSet;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use serde::de::DeserializeOwned;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;
use torngat_accounts::{Account, CodeRecord};
use torngat_api::deny::MAX_DENY_RULES_PER_ORGANIZATION;
use torngat_api::iam::{MAX_CUSTOM_ROLES_PER_OWNER, Node, NotApplied};
use torngat_api::identity::IdentityProvider;
use torngat_api::tenancy::{Project, StateKey};
use torngat_api::{Name, Scope};
use torngat_iam::{
    CustomOwner, Facts, Formula, NodeFacts, Owner, Permission, Provider, StoredBinding,
    StoredDenyRule, StoredRoles, Suspended, Tags, Undecided, Who, decode_node_tags, decode_roles,
    folder_tree_path, super_admin_code_path, super_admin_path, unusable_rules,
};
use torngat_seam::Seam;
use torngat_seam::holds::{Hold, Terms};
use torngat_store::{Key, Prefix, ReadSet, Rows, SetRead, StoreError, Versioned};
use uuid::Uuid;

use crate::conditions::Unanswered;
use crate::handlers::{last_segment, store_key};
use crate::identity_providers::whole_record;
use crate::local_users::{self, Found};
use crate::platform::state;
use crate::tags::tags_at;
use crate::tenancy::delete::suspension_key;
use crate::tenancy::{read_state, record_key, state_key};
use crate::{ApiError, suspensions};

pub(crate) mod folders;
pub(crate) mod switched;

use folders::Above;
use switched::{AtHome, CheckedBy};

/// Reads for a user's decision at once in one program, both listeners together. What each found
/// counts until its decision is made, or waits for the formula program
/// ([`crate::formulas`]), so together they hold at most this many times
/// [`torngat_store::MAX_SET_BYTES`], as stored.
pub const SETS: usize = 32;
/// The same for the administrator's keys, whose reads are five small records at most.
pub const KEY_SETS: usize = 32;
/// The second reads of users' decisions at once, of the folders above a node. One is asked for while the
/// place of the first read is held, and never the other way.
pub const FOLDER_SETS: usize = 16;
/// How often both reads are made for one decision while what the first finds keeps changing.
const VIEWS: usize = 3;
/// Reads at once of what the routes of role bindings answer and change ([`Loads::given`]).
const GIVEN: usize = 16;
/// Organizations searched at once for the role bindings that name something ([`Loads::search`]).
const SEARCHES: usize = 4;
/// How long a decision waits for its read, the wait for its turn included.
pub const LOAD_WITHIN: Duration = Duration::from_secs(3);
/// How often one damaged role binding or custom role is logged, at most, or one organization's deny
/// rules that cannot be used, and how many of each kind in that time.
const DAMAGED_EVERY: Duration = Duration::from_secs(60);
const DAMAGED_LOGGED: usize = 32;
/// What the name of a role begins with there, and that of an organization with such rules; no node
/// does.
const OF_A_ROLE: &str = "role ";
const OF_RULES: &str = "rules ";
/// The same of a role binding or a deny rule whose condition has no answer.
const OF_A_CONDITION: &str = "condition ";
/// The same of the index of a folder's projects, where it does not agree with their records.
const OF_AN_ENTRY: &str = "entry ";

/// The bound on the reads for decisions, shared by its clones.
#[derive(Debug, Clone)]
pub struct Loads {
    sets: Arc<Semaphore>,
    key_sets: Arc<Semaphore>,
    folder_sets: Arc<Semaphore>,
    given: Arc<Semaphore>,
    /// Whose role bindings are being searched: the platform, and [`SEARCHES`] organizations at most.
    search: Arc<Mutex<BTreeSet<Option<Name>>>>,
    within: Duration,
    /// The damaged role bindings and roles logged since the time beside them.
    damaged: Arc<Mutex<(Instant, BTreeSet<String>)>>,
}

impl Default for Loads {
    fn default() -> Self {
        Self::with(SETS, KEY_SETS, LOAD_WITHIN)
    }
}

/// A search of the organization `1`, or of the platform, until it is dropped.
#[derive(Debug)]
pub(crate) struct SearchTurn(Arc<Mutex<BTreeSet<Option<Name>>>>, Option<Name>);

impl Drop for SearchTurn {
    fn drop(&mut self) {
        let mut searched = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        searched.remove(&self.1);
    }
}

/// A key as a request read it, for the write that must find it unchanged.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Stamp {
    pub(crate) key: Key,
    /// `None`: nothing was there.
    pub(crate) revision: Option<u64>,
}

/// A node of the request's path as its decision saw it. The platform has a stamp and no state.
#[derive(Debug, Clone)]
pub(crate) struct NodeRead {
    pub(crate) of: Node,
    pub(crate) stamp: Stamp,
    /// `None`: there is none of the name, or it is the platform.
    pub(crate) state: Option<StateKey>,
}

/// What was read for one decision.
#[derive(Debug, Default)]
pub(crate) struct Loaded {
    pub(crate) facts: Facts,
    /// The records of the custom roles of the first node of the facts, for a user who belongs to it:
    /// see [`Loaded::roles`].
    roles: Rows,
    /// The nodes of the facts, in their order.
    pub(crate) nodes: Vec<NodeRead>,
    /// The nodes with a record of tags that were attached to an earlier object of the name.
    earlier_tags: Vec<Node>,
    /// The providers' records that cannot be read and were passed over ([`Plan::stops_a_provider`]).
    damaged_providers: Vec<Key>,
    /// What the caller was checked against, as it is now; `None` when it was not looked at.
    pub(crate) checked: Option<Stamp>,
    /// The nodes of the chain that are suspended, each with its suspension's record if that can be read.
    pub(crate) suspensions: Vec<(Scope, Option<Hold>)>,
    /// The generation that the caller's session must be of: that of the record of their provider, or of a
    /// local user's own. `None`: there is no such record, or it lets the user in no more.
    pub(crate) provider_generation: Option<u64>,
    /// Of a guest, what was found of their own organization. `None`: the caller is none.
    pub(crate) at_home: Option<AtHome>,
    /// For the super admin, the id of the code that it has answered; `None`: it is not open, or
    /// is not there.
    pub(crate) opened_by: Option<String>,
    /// The folders above the node, which are not among the nodes yet.
    above: Option<Above>,
    /// Given back with the facts: the memory they take is bounded too. While a decision waits for the
    /// formula program they are others than those of the reads ([`crate::conditions::judge`]).
    pub(crate) places: Vec<OwnedSemaphorePermit>,
}

/// What a suspension says whose record is `hold` if it can be read.
fn terms_of(hold: Option<&Hold>) -> Terms {
    hold.map_or(Terms::UNREADABLE, Hold::terms)
}

/// What `suspensions` refuse together.
fn suspended_by(suspensions: &[(Scope, Option<Hold>)]) -> Suspended {
    let mut says = suspensions.iter().map(|(_, h)| terms_of(h.as_ref()));
    if suspensions.is_empty() {
        Suspended::No
    } else if says.all(Terms::allows_deletes) {
        Suspended::ExceptDeletes
    } else {
        Suspended::Whole
    }
}

impl Loaded {
    /// The suspension that a refusal names, of a `delete` or of another change: the strictest, and the
    /// first of the chain among equals. Of a delete it is one that refuses deletes, if there is one,
    /// so that it is a suspension that makes the refusal.
    /// A guest is held by their own organization's too.
    pub(crate) fn named_suspension(self, delete: bool) -> Option<(Scope, Option<Hold>)> {
        let strictness = |(_, hold): &(Scope, Option<Hold>)| {
            let Terms { level, deletes } = terms_of(hold.as_ref());
            (delete.then_some(deletes), level, deletes)
        };
        let theirs = self.at_home.and_then(|home| home.suspension);
        // The last of equals is taken: from the end, that is the first.
        let all = self.suspensions.into_iter().chain(theirs);
        all.rev().max_by_key(strictness)
    }

    /// Whether a suspension is on where it is asked or above.
    pub(crate) fn is_suspended(&self) -> bool {
        !self.suspensions.is_empty()
    }

    /// No suspension of where it is asked refuses it ([`crate::routes::Needs::past_a_suspension`]), and none is
    /// named. That of a guest's own organization still does: it holds them in all they change elsewhere.
    pub(crate) fn pass_suspensions(&mut self) {
        self.facts.suspended = Suspended::No;
        self.suspensions.clear();
    }

    /// Of a guest, what a write by them needs unchanged in their own organization.
    pub(crate) fn stamps_at_home(&self) -> Vec<Stamp> {
        let home = self.at_home.as_ref();
        home.map(|home| home.stamps.clone()).unwrap_or_default()
    }

    /// The custom roles of these names. What allows a request reads those that a role binding names,
    /// and only a refusal all of them: a record is long.
    pub(crate) fn roles(&self, named: impl Fn(&str) -> bool) -> StoredRoles {
        let Some(root) = self.nodes.first() else {
            return StoredRoles::default();
        };
        let rows = self.roles.iter();
        custom_roles(&root.of, rows.filter(|(key, _)| named(last_segment(key))))
    }

    /// Whether a role binding that was read names a custom role of this name.
    pub(crate) fn binds(&self, role: &str) -> bool {
        let mut bindings = self.facts.chain.iter().flat_map(|on| &on.bindings);
        bindings.any(|b| {
            let binding = b.binding.as_ref();
            binding.is_some_and(|b| b.role_owner.is_some() && b.role.as_str() == role)
        })
    }
}

/// What a read is for ([`Loads::read`]).
pub(crate) struct AskedFor {
    pub(crate) permission: Option<Permission>,
    /// [`Plan::stops_a_provider`].
    pub(crate) stops_a_provider: bool,
}

impl From<Option<Permission>> for AskedFor {
    fn from(permission: Option<Permission>) -> Self {
        Self {
            permission,
            stops_a_provider: false,
        }
    }
}

impl Loads {
    fn with(sets: usize, key_sets: usize, within: Duration) -> Self {
        Self {
            sets: Arc::new(Semaphore::new(sets)),
            folder_sets: Arc::new(Semaphore::new(FOLDER_SETS)),
            key_sets: Arc::new(Semaphore::new(key_sets)),
            given: Arc::new(Semaphore::new(GIVEN)),
            search: Arc::default(),
            within,
            damaged: Arc::new(Mutex::new((Instant::now(), BTreeSet::new()))),
        }
    }

    /// What a decision about `who` on `on` needs, and the key that their check rested on
    /// (`checked`); or `503` with the reason in the log. Where the decision needs nothing, that key
    /// is read only when this is `later` than right after the check. `asked`: the permission it is
    /// about, `None` when it is only whether they belong there.
    pub(crate) async fn read(
        &self,
        seam: &Seam,
        who: &Who,
        on: impl Into<Node>,
        checked: impl Into<CheckedBy<'_>>,
        later: bool,
        asked: impl Into<AskedFor>,
    ) -> Result<Loaded, ApiError> {
        let (on, checked, asked) = (&on.into(), checked.into(), asked.into());
        let plan = || {
            let mut plan = Plan::new(who, on, checked, asked.permission)?;
            plan.stops_a_provider = asked.stops_a_provider;
            Ok::<_, ApiError>(plan)
        };
        let mut first = plan()?;
        if first.nodes.is_empty() && !(later && checked.record.is_some()) {
            return Ok(Loaded::default());
        }
        let by = self.by();
        let sets = match who {
            Who::Key => &self.key_sets,
            Who::User(_) | Who::Account(_) | Who::Support => &self.sets,
        };
        let mut place = turn(on, sets, by).await?;
        let mut second_place = None;
        let mut views = 1;
        let refused = |key: Key| unreadable(on, format!("{} cannot be read", key.as_str()));
        let mut found = loop {
            let read;
            (read, place) = read_in(seam, on, first.set()?, by, place).await?;
            let mut found = first.found(read).map_err(refused)?;
            let Some(above) = found.above.take() else {
                break found;
            };
            let its_place = match second_place.take() {
                Some(place) => place,
                None => turn(on, &self.folder_sets, by).await?,
            };
            let (read, its_place) = read_in(seam, on, above.set(&found)?, by, its_place).await?;
            second_place = Some(its_place);
            if above.found(read, &mut found).map_err(refused)? {
                break found;
            }
            if views == VIEWS {
                return Err(unavailable(
                    on,
                    "it changed while the folders above were read",
                ));
            }
            views += 1;
            first = plan()?;
        };
        // Nothing makes so many. Counted before any is decoded.
        if found.roles.len() > MAX_CUSTOM_ROLES_PER_OWNER {
            let why = format!("more than {MAX_CUSTOM_ROLES_PER_OWNER} custom roles");
            return Err(unreadable(on, why));
        }
        for of in &found.earlier_tags {
            if self.first_seen(format!("tags {of}")) {
                tracing::warn!(%of, "tags of an earlier object of the name are stored: they do not count");
            }
        }
        for key in &found.damaged_providers {
            let key = key.as_str();
            if self.first_seen(format!("provider {key}")) {
                tracing::warn!(
                    key,
                    "the record of an identity provider cannot be read: passed over in deciding \
                     the stop of a provider"
                );
            }
        }
        found.places = [Some(place), second_place].into_iter().flatten().collect();
        Ok(found)
    }

    /// What [`Loads::read`] finds for `who` on `on` where nothing of `on` is stored, without a read.
    pub(crate) fn absent(who: &Who, on: &Node, asked: Permission) -> Result<Loaded, ApiError> {
        let nothing = SetRead {
            keys: Vec::new(),
            prefixes: Vec::new(),
            index: 0,
        };
        let found = Plan::new(who, on, CheckedBy::default(), Some(asked))?.found(nothing);
        found.map_err(|key| ApiError::Internal(format!("{}: read as absent", key.as_str())))
    }

    /// By when a read that begins now must be over.
    pub(crate) fn by(&self) -> Instant {
        Instant::now() + self.within
    }

    /// A turn to read the role bindings on `on`, held for as long as what was read, and by when the
    /// read must be over.
    pub(crate) async fn given(
        &self,
        on: &Node,
    ) -> Result<(OwnedSemaphorePermit, Instant), ApiError> {
        let by = self.by();
        let waited = tokio::time::timeout_at(by, self.given.clone().acquire_owned()).await;
        match waited {
            Ok(Ok(turn)) => Ok((turn, by)),
            _ => Err(unavailable(on, "too many reads of role bindings at once")),
        }
    }

    /// The one turn there is to search `root`, an organization or the platform, for the role bindings
    /// that name a provider or a custom role, a read of all of them; `None` while another search there
    /// has it, or while [`SEARCHES`] other organizations have theirs. No organization holds up the
    /// platform.
    pub(crate) fn search(&self, root: &Scope) -> Option<SearchTurn> {
        let root = match root {
            Scope::Platform => None,
            Scope::Organization { org } | Scope::Project { org, .. } => Some(org.clone()),
        };
        let mut searched = self.search.lock().unwrap_or_else(PoisonError::into_inner);
        let organizations = searched.iter().flatten().count();
        let free = (root.is_none() || organizations < SEARCHES) && searched.insert(root.clone());
        free.then(|| SearchTurn(self.search.clone(), root))
    }

    /// Logs the role bindings a decision passed over, each at most once every [`DAMAGED_EVERY`],
    /// and at most [`DAMAGED_LOGGED`] in that time.
    pub(crate) fn log_damaged(&self, damaged: &[(&Node, &str, NotApplied)]) {
        for (node, id, reason) in damaged {
            if self.first_seen(format!("{node} {id}")) {
                tracing::warn!(%node, ?id, ?reason,
                    "a stored role binding gives nothing: revoke it by its id");
            }
        }
    }

    /// The same for the custom roles that cannot be used, and for those with permissions that are
    /// set aside, within a bound of their own.
    pub(crate) fn log_damaged_roles(&self, stored: &StoredRoles) {
        for role in &stored.damaged {
            let of = &role.owner;
            if self.first_seen(format!("{OF_A_ROLE}{of:?} {}", role.name)) {
                tracing::warn!(?of, name = ?role.name, why = %role.why,
                    "a stored custom role gives nothing: remove the role bindings that name it, \
                     delete it, make it again and give it again");
            }
        }
        for role in &stored.roles {
            let Some(custom) = role.custom.as_ref().filter(|c| !c.inactive.is_empty()) else {
                continue;
            };
            let of = &custom.owner;
            if self.first_seen(format!("{OF_A_ROLE}{of:?} {}", role.name)) {
                tracing::warn!(?of, name = %role.name, permissions = ?custom.inactive,
                    "a stored custom role has permissions that give nothing here");
            }
        }
    }

    /// Logs that the deny rules of an organization let nothing be decided there, at most once every
    /// [`DAMAGED_EVERY`] for each organization, with the names that delete them.
    pub(crate) fn log_unusable_rules(&self, facts: &Facts, why: &Undecided) {
        let Some(root) = facts.chain.first() else {
            return;
        };
        let of = &root.node;
        if self.first_seen(format!("{OF_RULES}{of}")) {
            let rules = unusable_rules(facts);
            tracing::error!(%of, ?rules, error = %why,
                "the deny rules of an organization cannot be used: everybody there is refused, but \
                 its super admin");
        }
    }

    /// Logs that `formula` had no answer when a decision needed one, for each role binding and deny
    /// rule of `facts` that has it, as [`Loads::log_damaged`] does. Never the formula, nor a tag's value.
    pub(crate) fn log_unanswered(&self, facts: &Facts, formula: &Formula, why: &Unanswered) {
        let bindings = facts.chain.iter().flat_map(|on| {
            let bindings = on.bindings.iter().filter_map(|b| b.binding.as_ref());
            let with_it = bindings.filter(|b| b.formula() == Some(formula));
            with_it.map(|b| format!("{}/roleBindings/{}", on.node, b.uid))
        });
        let rules = facts
            .rules
            .iter()
            .flatten()
            .filter_map(|r| r.rule.as_ref().ok());
        let rules = rules.filter(|r| r.formula() == Some(formula)).map(|r| {
            let rule = r.record();
            format!("{}/denyRules/{}", rule.node, rule.name)
        });
        for of in bindings.chain(rules) {
            if self.first_seen(format!("{OF_A_CONDITION}{of}")) {
                tracing::warn!(%of, error = %why,
                    "a condition had no answer: who it could let in, or hold back, is refused");
            }
        }
    }

    /// Logs `what` is wrong with the entry at `key` of the index of a folder's projects, as
    /// [`Loads::log_damaged`] does.
    pub(crate) fn log_entry(&self, key: &Key, what: &str) {
        let entry = key.as_str();
        if self.first_seen(format!("{OF_AN_ENTRY}{entry} {what}")) {
            tracing::error!(entry, "{what}");
        }
    }

    /// Whether this is to be logged now. Role bindings, roles, deny rules, conditions and entries of
    /// folders are counted apart: none hides another. The tags of an earlier object, and a provider that
    /// a stop passes over, share the places of the role bindings.
    fn first_seen(&self, what: String) -> bool {
        let mut logged = self.damaged.lock().unwrap_or_else(PoisonError::into_inner);
        if logged.0.elapsed() >= DAMAGED_EVERY {
            *logged = (Instant::now(), BTreeSet::new());
        }
        let kind = |l: &str| {
            [OF_A_ROLE, OF_RULES, OF_A_CONDITION, OF_AN_ENTRY].map(|of| l.starts_with(of))
        };
        let same = logged.1.iter().filter(|l| kind(l) == kind(&what));
        same.count() < DAMAGED_LOGGED && logged.1.insert(what)
    }
}

/// One of the places `of` the reads, waited for until it is `by`.
async fn turn(
    on: &Node,
    of: &Arc<Semaphore>,
    by: Instant,
) -> Result<OwnedSemaphorePermit, ApiError> {
    match tokio::time::timeout_at(by, of.clone().acquire_owned()).await {
        Ok(Ok(place)) => Ok(place),
        _ => Err(unavailable(on, "too many reads for decisions at once")),
    }
}

/// Reads `set` in `place`, which is given back with what was read. In a task of its own, with its place:
/// a caller that goes away does not end the read, so it must not give back the place of one that still
/// runs.
async fn read_in(
    seam: &Seam,
    on: &Node,
    set: ReadSet,
    by: Instant,
    place: OwnedSemaphorePermit,
) -> Result<(SetRead, OwnedSemaphorePermit), ApiError> {
    let seam = seam.clone();
    let read = tokio::spawn(async move { (seam.read_set(set, by).await, place) });
    let (read, place) = read.await.map_err(|e| unavailable(on, e))?;
    let read = read.map_err(|e| match e {
        // Asking again does not help until the store holds less: still "not now", since
        // nothing the caller sent is wrong and nothing was decided.
        e @ StoreError::SetTooLarge(_) => unreadable(on, e),
        e => unavailable(on, e),
    })?;
    Ok((read, place))
}

/// Nothing decided for want of an answer in time. Logged at most once every few seconds: every
/// request finds it so while it lasts.
fn unavailable(on: &Node, why: impl std::fmt::Display) -> ApiError {
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    if crate::auth::due(&LAST) {
        let on = on.to_string();
        tracing::error!(on, error = %why, "what a decision needs was not read in time: refused");
    }
    ApiError::PermissionUnread
}

/// Nothing decided because of what is stored. Logged apart from [`unavailable`]: neither hides the
/// other.
fn unreadable(on: &Node, why: impl std::fmt::Display) -> ApiError {
    static LAST: Mutex<Option<std::time::Instant>> = Mutex::new(None);
    if crate::auth::due(&LAST) {
        let on = on.to_string();
        tracing::error!(on, error = %why, "what a decision needs cannot be used: refused");
    }
    ApiError::PermissionUnchecked
}

/// What a decision reads.
struct Plan {
    /// Whose the caller is, for a guest the organization they switch, and for a person the uid of the provider that vouched for them; `None` for
    /// the administrator's key. What is read for a person is read for a service account too: it is
    /// one of the users here.
    user_of: Option<(Owner, Option<Uuid>)>,
    /// The nodes from the root down, each with its state key.
    nodes: Vec<(Node, Key)>,
    /// For a user in a project: its record, which says the folder it is in.
    record: Option<Key>,
    /// For a user in a project or on a folder: the tree of the organization's folders. That of an
    /// organization with none is not there; whatever is there does not matter to a project in no folder.
    tree: Option<Key>,
    /// For a user: the tags of each node, in their order; none of the platform, nor of a folder.
    tags: Vec<Key>,
    /// What the caller was checked against.
    checked: Option<Key>,
    /// The key of the suspension of each organization and project, in their order.
    holds: Vec<(Scope, Key)>,
    /// Whether that is one of the providers that are read. It is then not read by itself too: twice,
    /// the longest record would not fit [`torngat_store::MAX_SET_BYTES`] beside all the rest.
    checked_is_provider: bool,
    /// For a user: the role bindings of each node, in their order, then the providers and the custom
    /// roles of the first, then its deny rules, if they are read ([`Plan::rules`]).
    prefixes: Vec<Prefix>,
    /// Whether the deny rules of the organization are read.
    rules: bool,
    /// Whether it is for the platform's support: of the prefixes, the role bindings alone.
    support: bool,
    /// For an organization's super admin ([`torngat_iam::User::emergency`]), where it and its newest
    /// code are stored. Of the rest that is read for a user it needs nothing, and nothing of that can
    /// refuse it: no role binding, provider, tag or deny rule. Custom roles are read when it gives a role.
    super_admin: Option<[Key; 2]>,
    /// For a local user who is no guest, their uid and where their record is.
    local: Option<(Uuid, Key)>,
    /// Whether it is for the stop of an identity provider, and nothing else (Q762 a). A provider whose
    /// record cannot be read is then left out, and gives nobody anything. A person whose own provider is
    /// not among those that can be read is refused as for all else.
    stops_a_provider: bool,
    /// For a guest, what is read of their own organization, after everything else. The providers of
    /// the one they switch are not read then: none of them vouches for the guest, and beside the
    /// guest's own the longest would not fit [`torngat_store::MAX_SET_BYTES`].
    at_home: Option<switched::Keys>,
}

impl Plan {
    fn new<'a>(
        who: &Who,
        on: impl Into<Node>,
        checked: impl Into<CheckedBy<'a>>,
        asked: Option<Permission>,
    ) -> Result<Self, ApiError> {
        let (on, checked) = (&on.into(), checked.into());
        let at_home = checked.guest.map(switched::Keys::new).transpose()?;
        let user_of = match who {
            Who::Key | Who::Support => None,
            Who::User(user) => {
                let switched_to = checked.guest.map(|v| Owner::Organization(v.at_uid));
                Some((switched_to.unwrap_or(user.owner), Some(user.provider_uid)))
            }
            // The platform's have no uid of an owner: the gate refuses them before this.
            Who::Account(account) => {
                let uid = account.owner_uid;
                uid.map(|uid| (Owner::Organization(uid), None))
            }
        };
        let is_super_admin = matches!(who, Who::User(user) if user.super_admin);
        let super_admin = match on.org() {
            Some(org) if is_super_admin => {
                let (in_account, account) = super_admin_path(org);
                let (in_code, code) = super_admin_code_path(org);
                Some([store_key(in_account, &account)?, store_key(in_code, &code)?])
            }
            _ => None,
        };
        let local = match (who, on.org()) {
            (Who::User(user), Some(org)) if at_home.is_none() => {
                let at = |uid| local_users::user_key(org, uid).map(|key| (uid, key));
                user.local_uid().map(at).transpose()?
            }
            _ => None,
        };
        // What is read for a user, and not for the super admin.
        let user = user_of.is_some() && super_admin.is_none();
        // Whom a role binding serves.
        let support = *who == Who::Support;
        let by_binding = user || support;
        let mut plan = Self {
            user_of,
            nodes: Vec::new(),
            record: None,
            tree: None,
            tags: Vec::new(),
            checked: checked.record.map(|s| s.key.clone()),
            holds: Vec::new(),
            checked_is_provider: false,
            prefixes: Vec::new(),
            rules: user && on.org().is_some() && asked.is_some_and(Permission::deniable),
            support,
            super_admin,
            local,
            stops_a_provider: false,
            at_home,
        };
        match on {
            Node::Platform {} if user => {
                plan.nodes.push((on.clone(), state::key()?));
            }
            Node::Platform {} => {}
            Node::Organization { .. } => plan.nodes.push((on.clone(), state_key(on)?)),
            Node::Folder { org, .. } | Node::Project { org, .. } => {
                let root = Node::Organization { org: org.clone() };
                let above = state_key(&root)?;
                plan.nodes = vec![(root, above), (on.clone(), state_key(on)?)];
                if by_binding {
                    let is_project = matches!(on, Node::Project { .. });
                    plan.record = is_project.then(|| record_key(on)).transpose()?;
                    let (keyspace, at) = folder_tree_path(org);
                    plan.tree = Some(store_key(keyspace, &at)?);
                }
            }
        }
        let scopes = plan.nodes.iter().filter_map(|(of, _)| of.scope());
        let suspended = scopes.filter(|of| *of != Scope::Platform);
        let holds = suspended.map(|of| suspension_key(&of).map(|key| (of, key)));
        plan.holds = holds.collect::<Result<_, _>>()?;
        if by_binding && on.org().is_some() {
            let with_tags = plan.nodes.iter().filter(|(of, _)| of.scope().is_some());
            let tags = with_tags.map(|(of, _)| tags_at(of));
            plan.tags = tags.collect::<Result<_, _>>()?;
        }
        let root = plan.nodes.iter().take(1);
        let of_root = root.flat_map(|(r, _)| [given_on(r, "providers"), given_on(r, "roles")]);
        if by_binding {
            let bindings = plan.nodes.iter().map(|(of, _)| given_on(of, "bindings"));
            let none_of_root = if support { 2 } else { 0 };
            let of_root = of_root.skip(none_of_root + usize::from(plan.at_home.is_some()));
            plan.prefixes = bindings.chain(of_root).collect::<Result<_, _>>()?;
        } else if plan.super_admin.is_some() && asked.is_some_and(Permission::gives_a_role) {
            plan.prefixes = of_root.skip(1).collect::<Result<_, _>>()?;
        }
        if let (Some(key), Some(providers)) = (&plan.checked, plan.prefixes.get(plan.nodes.len())) {
            let below = key.as_str().strip_prefix(providers.as_str());
            plan.checked_is_provider = below.is_some_and(|name| name.starts_with('/'));
        }
        if let Some((root, _)) = plan.nodes.first().filter(|_| plan.rules) {
            plan.prefixes.push(given_on(root, "denyrules")?);
        }
        Ok(plan)
    }

    fn set(&self) -> Result<ReadSet, StoreError> {
        let states = self.nodes.iter().map(|(_, key)| key);
        let holds = self.holds.iter().map(|(_, key)| key);
        let keys = states.chain(&self.record).chain(&self.tree);
        let keys = keys.chain(&self.tags);
        let keys = keys.chain(self.checked.iter().filter(|_| !self.checked_is_provider));
        let keys = keys.chain(holds).chain(self.super_admin.iter().flatten());
        let keys = keys.chain(self.local.iter().map(|(_, key)| key));
        let keys = keys.chain(self.at_home.iter().flat_map(switched::Keys::all));
        let keys = keys.cloned().collect();
        ReadSet::new(keys, self.prefixes.clone())
    }

    /// What [`Plan::set`] found, or the key whose value refuses the decision.
    ///
    /// Nothing here can give a user anything who does not belong to the root. For them only the
    /// root's own state is judged, and that only when their organization could be the one; the rest,
    /// damaged or not, is left out of the facts, so that their refusal is always the same.
    fn found(self, mut read: SetRead) -> Result<Loaded, Key> {
        let mut found = Loaded::default();
        let is_guest = self.at_home.is_some();
        if let Some(keys) = self.at_home {
            let mut at_home = keys.found(&mut read.keys)?;
            found.facts.outside.extend(at_home.outside.take());
            found.at_home = Some(at_home);
        }
        let mut values = read.keys.into_iter();
        let mut rows = read.prefixes.into_iter();
        let on_platform = matches!(self.nodes.first(), Some((Node::Platform {}, _)));
        let owner = self.user_of.map(|(owner, _)| owner);
        let provider = self.user_of.and_then(|(_, uid)| uid);
        let mut stranger = owner.is_some_and(|o| (o == Owner::Platform) != on_platform);
        // Every state first: when one cannot be read, nothing else is looked at.
        for (of, key) in self.nodes {
            let value = values.next().flatten();
            let state = match (&of, value.as_ref().filter(|_| !stranger)) {
                (_, None) => None,
                (Node::Platform {}, Some(v)) => match state::is_whole(&v.value) {
                    true => None,
                    false => return Err(key),
                },
                (of, Some(v)) => match read_state(of, v) {
                    Ok(state) => Some(state),
                    Err(_) => return Err(key),
                },
            };
            if let (Some(Owner::Organization(uid)), Node::Organization { .. }) = (owner, &of) {
                stranger |= state.is_none_or(|s| s.uid != uid);
            }
            let revision = value.map(|v| v.revision);
            let stamp = Stamp { key, revision };
            found.nodes.push(NodeRead { of, stamp, state });
        }
        let mut in_folder = None;
        if let (Some(key), Some(project)) = (self.record, found.nodes.last()) {
            let record = values.next().flatten();
            if !stranger {
                in_folder = folder_of(record, project.state).ok_or(key)?;
            }
        }
        if let (Some(key), Some(node)) = (self.tree, found.nodes.last()) {
            let tree = values.next().flatten();
            if !stranger {
                found.above = Above::of(node, in_folder.as_ref(), key, tree)?;
            }
        }
        let mut tags = Vec::new();
        for (key, n) in self.tags.into_iter().zip(&found.nodes) {
            let stored = values.next().flatten();
            tags.push(match (stored, n.state.filter(|_| !stranger)) {
                (Some(v), Some(state)) => match decode_node_tags(&v.value) {
                    Ok((uid, tags)) if uid == state.uid => tags,
                    Ok(_) => {
                        found.earlier_tags.push(n.of.clone());
                        Tags::new()
                    }
                    Err(_) => return Err(key),
                },
                _ => Tags::new(),
            });
        }
        let mut tags = tags.into_iter();
        if let Some(key) = self.checked {
            let revision = if self.checked_is_provider {
                let providers = rows.as_slice().get(found.nodes.len());
                let mut providers = providers.into_iter().flatten();
                providers.find(|(k, _)| *k == key).map(|(_, v)| v.revision)
            } else {
                // Taken: the suspensions come after it.
                values.next().flatten().map(|v| v.revision)
            };
            found.checked = Some(Stamp { key, revision });
        }
        // A stranger is refused without it.
        let holds: Vec<_> = self.holds.into_iter().zip(values.by_ref()).collect();
        let suspended = holds.into_iter().filter(|_| !stranger);
        let suspended = suspended.filter_map(|((of, _), v)| Some((of, suspensions::read(&v?))));
        found.suspensions = suspended.collect();
        found.facts.suspended = suspended_by(&found.suspensions);
        if stranger {
            rows = Vec::new().into_iter();
        }
        let is_super_admin = self.super_admin.is_some();
        if let (true, Some(Owner::Organization(uid))) = (is_super_admin && !stranger, owner) {
            let mut stored = || values.next().flatten().map(|v| v.value);
            let account = stored().and_then(|v| Account::decode(uid, &v));
            let code = stored().and_then(|v| CodeRecord::decode(uid, &v));
            let by = account.and_then(|a| a.opened_by(code.as_ref()).map(str::to_owned).ok());
            found.opened_by = by;
            found.roles = rows.next().unwrap_or_default();
        }
        for n in &found.nodes {
            found.facts.chain.push(NodeFacts {
                node: n.of.clone(),
                parent: None,
                state: n.state,
                bindings: decoded(rows.next().unwrap_or_default()),
                // The platform has none, nor has a folder. For the administrator's key and the
                // super admin they are not read.
                tags: ((owner.is_some() || self.support) && !is_super_admin)
                    .then(|| tags.next().unwrap_or_default()),
            });
        }
        let providers = (!is_guest).then(|| rows.next()).flatten();
        for (key, v) in providers.unwrap_or_default() {
            let root = found.nodes.first().and_then(|n| n.of.scope());
            let read = root.and_then(|of| whole_record(&of, last_segment(&key), &v.value));
            let Some(IdentityProvider { metadata, spec, .. }) = read else {
                found.damaged_providers.push(key);
                continue;
            };
            let (uid, disabled) = (metadata.uid, spec.disabled);
            if Some(uid) == provider {
                found.provider_generation = Some(metadata.generation);
            }
            found.facts.providers.push(Provider { uid, disabled });
        }
        if let (Some((user, _)), Some(Owner::Organization(org))) = (self.local, owner) {
            let stored = values.next().flatten().filter(|_| !stranger);
            let user = Found::decode(org, user, stored.as_ref());
            found.provider_generation = user.generation();
            let there = found
                .provider_generation
                .map(|_| local_users::provider(org));
            found.facts.providers.extend(there);
        }
        // A service account has no provider: its own record vouched for it.
        let is_vouched = provider.is_none() || found.provider_generation.is_some();
        if let Some(key) = found.damaged_providers.first()
            && !(self.stops_a_provider && is_vouched)
        {
            return Err(key.clone());
        }
        if !is_super_admin {
            found.roles = rows.next().unwrap_or_default();
        }
        // One over the bound is enough to say so. Whoever does not belong there has nothing that a
        // rule could take, and "not read" says more than "none" of what was left out.
        if self.rules && !stranger {
            let rules = rows.next().unwrap_or_default().into_iter();
            let rules = rules.take(MAX_DENY_RULES_PER_ORGANIZATION + 1);
            let decode =
                |(key, v): (Key, Versioned)| StoredDenyRule::decode(last_segment(&key), &v.value);
            found.facts.rules = Some(rules.map(decode).collect());
        }
        Ok(found)
    }
}

/// The prefix of what is given on a node: its role bindings, its providers and the secrets of their
/// clients, its custom roles or its deny rules (`what`), for a decision to read and for a delete to clear. Each is written out for
/// the scan of what the serving program touches (`crates/torngatd/tests/store_sides.rs`).
pub(crate) fn given_on(of: impl Into<Node>, what: &str) -> Result<Prefix, ApiError> {
    let prefix = match &of.into() {
        Node::Platform {} => Prefix::new("iam", ["platform", what]),
        Node::Organization { org } => Prefix::new("iam", ["orgs", org.as_str(), what]),
        Node::Folder { org, folder } => {
            let (org, folder) = (org.as_str(), folder.as_str());
            Prefix::new("iam", ["orgs", org, "folders", folder, what])
        }
        Node::Project { org, project } => {
            let (org, project) = (org.as_str(), project.as_str());
            Prefix::new("iam", ["orgs", org, "projects", project, what])
        }
    };
    prefix.map_err(|e| ApiError::Internal(e.to_string()))
}

/// A stored value that is a JSON object: serde alone reads an array too, as the fields in order.
fn object<T: DeserializeOwned>(value: &[u8]) -> Option<T> {
    let object = value.starts_with(b"{");
    object.then(|| serde_json::from_slice(value).ok()).flatten()
}

/// The folder that a project is in by its record, `Some(None)` when it is directly under its
/// organization or not there; `None` when the record cannot be read, or it and `state` are not of one
/// project.
fn folder_of(record: Option<Versioned>, state: Option<StateKey>) -> Option<Option<Name>> {
    match (record, state) {
        (None, None) => Some(None),
        (Some(record), Some(state)) => object::<Project>(&record.value)
            .filter(|p| p.metadata.uid == state.uid)
            .map(|p| p.spec.parent),
        _ => None,
    }
}

/// The custom roles in `rows`, which are those of `root`: an organization, or the platform.
pub(crate) fn custom_roles<'a>(
    root: impl Into<Node>,
    rows: impl IntoIterator<Item = &'a (Key, Versioned)>,
) -> StoredRoles {
    let owner = match root.into().org() {
        None => CustomOwner::Platform,
        Some(org) => CustomOwner::Organization(org.clone()),
    };
    let rows = rows.into_iter();
    decode_roles(&owner, rows.map(|(k, v)| (last_segment(k), &v.value[..])))
}

/// The role bindings in `rows`, each with the id in its key; one that does not decode too.
pub(crate) fn decoded(rows: Rows) -> Vec<StoredBinding> {
    let decode = |(key, v): (Key, Versioned)| StoredBinding::decode(last_segment(&key), &v.value);
    rows.into_iter().map(decode).collect()
}

#[cfg(all(test, feature = "test-util"))]
pub(crate) mod tests;

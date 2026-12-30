//! Who may ask for a role for a time, and who may approve it (#557): the routes of an organization's
//! eligibilities and their writes.
//!
//! In the keyspace `iam`, `orgs/<org>/eligible/<uid>` ([`EligibilityRecord`]), those on a folder or a
//! project of it among them: one stays when its place is deleted, and does not count any more. One is made
//! and deleted, never changed, and gives nothing by itself. Both put the organization's state key again, as
//! it is, on the condition that it is the one that was read before the eligibilities were, so their number is
//! exact.
//!
//! Whoever makes one holds all of its role in its place, as whoever gives the role: any one of its
//! approvers can hand it out from then on.

use std::collections::BTreeMap;

use axum::extract::{Extension, Path, State};
use torngat_api::access::{
    AccessError, CreateEligibilityRequest, Eligibility, EligibilityMeta, EligibilitySpec,
    EligibilityStatus, MAX_ELIGIBILITIES_PER_ORGANIZATION, Member,
};
use torngat_api::iam::{Node, NotApplied, Origin, Principal as Grantee, RoleBindingStatus};
use torngat_api::tenancy::StateKey;
use torngat_api::view::Empty;
use torngat_api::{Name, Scope};
use torngat_iam::{
    BindingRecord, EligibilityRecord, Format, Gives, NodeFacts, Permission, Principal, Reach,
    StoredBinding, Who, gives_admin,
};
use torngat_store::{Condition, Key, Operation, Prefix, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::custom_roles::as_read;
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, last_segment, name, now, query};
use crate::load::NodeRead;
use crate::merge::Tagged;
use crate::pages;
use crate::role_bindings::{
    Given, named_to, role_as, shown_as, shown_author, still_there, write_on,
};
use crate::tenancy::{Body, changed, log_change, path, resolved, state_key, state_now};
use crate::{ApiError, AppState};

impl From<AccessError> for ApiError {
    fn from(e: AccessError) -> Self {
        invalid(e)
    }
}

// Both written out from the keyspace on, for the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`).

/// `id` is any that a key can have, not a uid alone: what another program stored is deleted too.
pub(crate) fn eligibility_key(org: &Name, id: &str) -> Result<Key, ApiError> {
    Key::new("iam", ["orgs", org.as_str(), "eligible", id])
        .map_err(|_| invalid("invalid eligibility id"))
}

pub(crate) fn eligibilities_of(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "eligible"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn eligibility_path(org: &Name, id: &str) -> String {
    format!("orgs/{org}/eligibilities/{id}")
}

const KIND: &str = "eligibility";

/// `on`, a folder or a project that an eligibility or a request is on; `None`: it is on the organization
/// itself.
pub(crate) fn below(on: &Node) -> Option<&Node> {
    Some(on).filter(|on| !matches!(on, Node::Organization { .. }))
}

/// Those whom `spec` names: who may ask, and who approves.
fn members(spec: &EligibilitySpec) -> impl Iterator<Item = &Member> {
    std::iter::once(&spec.principal).chain(&spec.approvers)
}

/// [`members`], as a role binding names them.
fn named(spec: &EligibilitySpec) -> Vec<Grantee> {
    members(spec).cloned().map(Grantee::from).collect()
}

/// The role binding, never stored, that gives who may ask by `record` its role for good.
fn as_given(record: &EligibilityRecord) -> BindingRecord {
    BindingRecord {
        v: Format,
        uid: record.uid,
        node: record.node.clone(),
        node_uid: Some(record.node_uid),
        role: record.spec.role.clone(),
        role_owner: record.spec.role_owner,
        role_uid: record.spec.role_uid,
        principal: record.spec.principal.clone().into(),
        create_time: record.create_time,
        created_by: record.created_by.clone(),
        origin: Origin::Direct,
        request: None,
        condition: None,
    }
}

/// What says of eligibilities whether those whom they name count.
pub(crate) struct Judge<'a> {
    st: &'a AppState,
    given: Given,
    /// The folders and projects looked at, each once: `None`, its state cannot be read.
    places: BTreeMap<Node, Option<Option<StateKey>>>,
}

impl<'a> Judge<'a> {
    /// `given`: with the local users whom the eligibilities to be judged name, asked for.
    fn new(st: &'a AppState, given: Given) -> Self {
        Self {
            st,
            given,
            places: BTreeMap::new(),
        }
    }

    /// To judge `these`, by what there is now of the organization `on`.
    pub(crate) async fn of(
        st: &'a AppState,
        on: &NodeRead,
        these: impl IntoIterator<Item = &EligibilityRecord>,
    ) -> Result<Self, ApiError> {
        let mut given = Given::read(st, on, false).await?;
        let all: Vec<_> = these.into_iter().flat_map(|r| named(&r.spec)).collect();
        given.ask_users(st, &all, st.loads.by()).await?;
        Ok(Self::new(st, given))
    }

    async fn state_of(&mut self, place: &Node) -> Option<Option<StateKey>> {
        if let Some(read) = self.places.get(place) {
            return *read;
        }
        let now = state_now(self.st, place).await.ok();
        let read = now.map(|now| now.map(|(state, _)| state));
        self.places.insert(place.clone(), read);
        read
    }

    /// Whether each of those that `record` names counts: who may ask, as a role binding that gives them
    /// the role would; an approver, who needs no role, while their provider does, or a local user while they
    /// are there and not disabled.
    pub(crate) async fn status(&mut self, record: &EligibilityRecord) -> EligibilityStatus {
        let as_if_given = StoredBinding {
            id: record.uid.to_string(),
            binding: Some(as_given(record)),
        };
        let principal = match below(&record.node) {
            None => self.given.status(&as_if_given),
            Some(place) => match self.state_of(place).await {
                Some(state) => {
                    let on = NodeFacts {
                        node: record.node.clone(),
                        parent: None,
                        state,
                        bindings: Vec::new(),
                        tags: None,
                    };
                    self.given.status_on(&on, &as_if_given)
                }
                // Not said when it cannot be read, which is in the log: that holds up no list.
                None => RoleBindingStatus::default(),
            },
        };
        let approvers = record.spec.approvers.iter();
        EligibilityStatus {
            principal,
            approvers: approvers
                .map(|m| self.given.vouched(m.identity()))
                .collect(),
        }
    }

    /// The eligibility `id` as it is answered. Of one that cannot be read, that alone is said, with the
    /// id, which deletes it.
    async fn shown(&mut self, id: &str, record: Option<EligibilityRecord>) -> Eligibility {
        let mut metadata = EligibilityMeta {
            uid: id.to_owned(),
            node: None,
            node_uid: None,
            create_time: None,
            created_by: None,
        };
        let Some(record) = record else {
            let principal = RoleBindingStatus {
                applies: Some(false),
                reason: Some(NotApplied::Unreadable),
            };
            return Eligibility {
                metadata,
                spec: None,
                status: EligibilityStatus {
                    principal,
                    approvers: Vec::new(),
                },
            };
        };
        let status = self.status(&record).await;
        metadata.node = Some(record.node);
        metadata.node_uid = Some(record.node_uid);
        metadata.create_time = Some(record.create_time);
        metadata.created_by = Some(shown_author(record.created_by));
        Eligibility {
            metadata,
            spec: Some(record.spec),
            status,
        }
    }
}

// ---------- the routes ----------

/// What a caller sees of the eligibilities of the organization, or of the requests by them.
pub(crate) enum Sees {
    All,
    /// Those that concern them: without the permission, why not.
    Theirs(ApiError),
}

impl Sees {
    pub(crate) async fn of(
        authorized: &Authorized,
        permission: Permission,
        org: &Name,
    ) -> Result<Self, ApiError> {
        let on = Scope::Organization { org: org.clone() };
        match authorized.lacks(permission, &on).await? {
            None => Ok(Self::All),
            // None names anybody of another organization.
            Some(refused) if authorized.is_a_guest_s() => Err(authorized.denied(refused)),
            Some(refused) => Ok(Self::Theirs(refused)),
        }
    }

    /// Whether `record` is shown to `who`. One that cannot be read names nobody.
    fn includes(&self, who: &Who, record: Option<&EligibilityRecord>) -> bool {
        matches!(self, Self::All) || record.is_some_and(|r| r.names(who))
    }
}

/// All of them for who may list them. Anyone else who belongs to the organization gets those that name
/// them, and is told of no other: a page has all of them that fit in it, and its token names its last one.
pub async fn list_eligibilities(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<Eligibility>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let after = q.page_token.map(|t| eligibility_key(&org, &t));
    let after = after.transpose()?;
    let sees = Sees::of(&authorized, Permission::IamEligibilitiesList, &org).await?;
    let (who, all) = (authorized.who(), eligibilities_of(&org)?);
    let take = |id: &str, v: &Versioned| {
        let record = EligibilityRecord::decode(org.as_str(), id, &v.value).ok();
        sees.includes(&who, record.as_ref()).then_some(record)
    };
    let all_of_them = matches!(sees, Sees::All);
    let found = pages::picked(&st, &all, after, (q.page_size, all_of_them), take);
    let (found, next) = found.await?;
    let mut items = Vec::with_capacity(found.len());
    if !found.is_empty() {
        let these = found.iter().filter_map(|(_, record)| record.as_ref());
        let mut judge = Judge::of(&st, authorized.node()?, these).await?;
        for (id, record) in found {
            let shown = judge.shown(&id, record).await;
            items.push((id, shown));
        }
    }
    Ok(Show(pages::of(q.page_size, items, next)))
}

pub async fn get_eligibility(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, id)): Path<(String, String)>,
) -> Result<Show<Eligibility>, ApiError> {
    let org = name("organization", &org)?;
    authorized.there()?;
    let sees = Sees::of(&authorized, Permission::IamEligibilitiesGet, &org).await?;
    let found = st.seam.get(&eligibility_key(&org, &id)?).await?;
    let record = found.as_ref();
    let record = record.and_then(|v| EligibilityRecord::decode(org.as_str(), &id, &v.value).ok());
    // Whether there is one that does not name them is not said either.
    if !sees.includes(&authorized.who(), record.as_ref())
        && let Sees::Theirs(refused) = sees
    {
        return Err(authorized.denied(refused));
    }
    if found.is_none() {
        return Err(ApiError::NotFound(eligibility_path(&org, &id)));
    }
    let mut judge = Judge::of(&st, authorized.node()?, &record).await?;
    Ok(Show(judge.shown(&id, record).await))
}

pub async fn create_eligibility(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<Tagged<CreateEligibilityRequest>>,
) -> Result<Show<Eligibility>, ApiError> {
    let org = name("organization", &org)?;
    let Tagged(asked) = body(b)?;
    asked.validate()?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    if asked.node.org() != Some(&org) {
        return Err(invalid("node: it is not in this organization"));
    }
    in_own_task(async move { create_in(&st, &by, &within.by, &on, &org, asked).await }).await
}

/// The rest of [`create_eligibility`].
async fn create_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    org: &Name,
    asked: CreateEligibilityRequest,
) -> Result<Show<Eligibility>, ApiError> {
    let place = below(&asked.node).cloned();
    let named = named(&asked.spec);
    let reach = Reach::of(by, org, &named);
    let gives = Gives::Role(asked.spec.role.clone(), asked.spec.role_owner, reach);
    match &place {
        None => authorized.giving(gives.clone()).await?,
        Some(of) => {
            let now = state_now(st, of).await?;
            resolved(of, now.map(|(state, _)| state))?;
            let create = Permission::IamEligibilitiesCreate;
            authorized.giving_in(create, of, gives.clone()).await?;
        }
    }
    // It lets others give the role there, so whoever may give none there, by a deny rule for one, makes
    // none of these either.
    let give = Permission::IamRoleBindingsCreate;
    authorized.giving_in(give, &asked.node, gives).await?;
    let uid = Uuid::now_v7();
    let id = uid.to_string();
    let (key, what) = (eligibility_key(org, &id)?, eligibility_path(org, &id));
    let mut record = EligibilityRecord {
        v: Format,
        uid,
        node: asked.node,
        node_uid: Uuid::nil(),
        spec: asked.spec,
        create_time: now(),
        created_by: by.author(),
    };
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let mut given = Given::read(st, on, false).await?;
        record.node_uid = resolved(&on.of, Some(given.state))?;
        given.ask_users(st, &named, st.loads.by()).await?;
        // Each that is stored counts, whether it can be read or not.
        let most = MAX_ELIGIBILITIES_PER_ORGANIZATION;
        let rows = st.seam.list(&eligibilities_of(org)?, None, most).await?;
        if rows.len() >= most {
            return Err(ApiError::FailedPrecondition(format!(
                "{} has {most} eligibilities, the most there can be: remove one",
                path(&on.of)
            )));
        }
        let mut was = vec![Condition::Absent { key: key.clone() }];
        if let Some(of) = &place {
            let now = state_now(st, of).await?;
            record.node_uid = resolved(of, now.map(|(state, _)| state))?;
            let key = state_key(of)?;
            was.extend(now.map(|(_, at)| as_read(key, at)));
        }
        let (role_uid, role) = given.role(&record.spec.role, record.spec.role_owner)?;
        record.spec.role_uid = role_uid;
        was.extend(role);
        // One condition for each provider, as the store takes no two on one key.
        let mut providers = BTreeMap::new();
        let approvers = record.spec.approvers.iter_mut();
        for member in [&mut record.spec.principal].into_iter().chain(approvers) {
            let is_group = matches!(member, Member::Group(_));
            let who = member.identity_mut();
            let (uid, at) = given.named(who, is_group)?;
            who.provider_uid = Some(uid);
            providers.extend(at.map(|at| (uid, at)));
        }
        was.extend(providers.into_values());
        let same = rows.iter().find_map(|(key, v)| {
            let stored = EligibilityRecord::decode(org.as_str(), last_segment(key), &v.value);
            stored.ok().filter(|r| r.lets_as(&record))
        });
        if let Some(same) = same {
            // Gives back its turn: what is asked now can wait for the formula program.
            drop(given);
            return Err(twice(authorized, &on.of, &same).await?);
        }
        let value = record.encode().map_err(invalid)?;
        let put = Operation::Put {
            key: key.clone(),
            value,
        };
        let mut judge = Judge::new(st, given);
        let shown = judge.shown(&id, Some(record.clone())).await;
        let log = |done: &_| log_change(by, KIND, &what, uid, &made(&record), done);
        if judge.given.write(authorized, was, vec![put], log).await? {
            return Ok(Show(shown));
        }
    }
    Err(changed(&on.of))
}

/// The refusal of one that says the same as `same`, whose id is told to who may list them.
async fn twice(
    authorized: &Authorized,
    on: &Node,
    same: &EligibilityRecord,
) -> Result<ApiError, ApiError> {
    let which = match authorized.lacks(Permission::IamEligibilitiesList, on).await {
        Ok(None) => format!(" ({})", same.uid),
        Ok(Some(_)) | Err(ApiError::ConditionUnanswered) => String::new(),
        Err(e) => return Err(e),
    };
    let spec = &same.spec;
    Ok(ApiError::AlreadyExists(format!(
        "an eligibility{which} of {} for the role {} in the same place",
        shown_as(&spec.principal.clone().into()),
        role_as(&spec.role, spec.role_owner)
    )))
}

/// What the log says of a new one: all that it lets somebody have, and on whose word.
fn made(record: &EligibilityRecord) -> String {
    let spec = &record.spec;
    let shown = |m: &Member| shown_as(&m.clone().into());
    let approvers: Vec<_> = spec.approvers.iter().map(shown).collect();
    format!(
        "made: {} may ask for {} on {}, {} seconds at most, and one of these approves: {}",
        shown(&spec.principal),
        role_as(&spec.role, spec.role_owner),
        record.node_uid,
        spec.max_seconds,
        approvers.join(", ")
    )
}

pub async fn delete_eligibility(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, id)): Path<(String, String)>,
) -> Result<Show<Empty>, ApiError> {
    let org = name("organization", &org)?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { delete_in(&st, &by, &within.by, &on, (&org, &id)).await }).await
}

/// The rest of [`delete_eligibility`]: of any that is stored, whether it can be read or not. What was
/// approved by it stays to its end.
async fn delete_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    (org, id): (&Name, &str),
) -> Result<Show<Empty>, ApiError> {
    let (key, what) = (eligibility_key(org, id)?, eligibility_path(org, id));
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        resolved(&on.of, Some(at.0))?;
        let old = st.seam.get(&key).await?;
        let old = old.ok_or_else(|| ApiError::NotFound(what.clone()))?;
        let read = EligibilityRecord::decode(org.as_str(), id, &old.value);
        let uid = read.map_or(Uuid::nil(), |r| r.uid);
        let was = vec![as_read(key.clone(), old.revision)];
        let gone = Operation::Delete { key: key.clone() };
        let log = |done: &_| log_change(by, KIND, &what, uid, "deleted", done);
        let done = write_on(authorized, &on.of, at, was, vec![gone], log).await?;
        if done.is_some() {
            return Ok(Show(Empty {}));
        }
    }
    Err(changed(&on.of))
}

/// The eligibilities of `org` that name one of `users`, local users of it, as who may ask or as an approver,
/// each by its id. One that cannot be read, `None`, could name them.
async fn naming(
    st: &AppState,
    (org, uid): (&Name, Uuid),
    users: &[Uuid],
) -> Result<Vec<(String, Option<EligibilityRecord>)>, ApiError> {
    let ids: Vec<String> = users.iter().map(Uuid::to_string).collect();
    let is_one = |member: &Member| match member {
        Member::User(who) => who.provider_uid == Some(uid) && ids.contains(&who.id),
        Member::Group(_) => false,
    };
    let most = MAX_ELIGIBILITIES_PER_ORGANIZATION;
    let rows = st.seam.list(&eligibilities_of(org)?, None, most).await?;
    let read = rows.iter().map(|(key, v)| {
        let id = last_segment(key);
        let record = EligibilityRecord::decode(org.as_str(), id, &v.value);
        (id.to_owned(), record.ok())
    });
    let names = |r: &EligibilityRecord| members(&r.spec).any(is_one);
    let found = read.filter(|(_, record)| record.as_ref().is_none_or(names));
    Ok(found.collect())
}

/// Refuses the delete of the local users `users`, `what`, of the organization `org` with the `uid`, while an
/// eligibility names one, also one whose place is gone: it would name nobody. One that cannot be read lets
/// nobody ask or approve, and does not hold them back.
///
/// The order of a delete and a create is as for a role binding ([`crate::role_bindings::none_names_user`]).
pub(crate) async fn none_names_user(
    st: &AppState,
    by: &Authorized,
    (org, uid): (&Name, Uuid),
    users: &[Uuid],
    what: &str,
) -> Result<(), ApiError> {
    let found = naming(st, (org, uid), users).await?.into_iter();
    let (found, damaged): (Vec<_>, Vec<_>) = found.partition(|(_, record)| record.is_some());
    if !damaged.is_empty() {
        tracing::warn!(owner = %org, damaged = damaged.len(),
            "eligibilities that cannot be read do not hold back a delete");
    }
    let found: Vec<_> = found
        .into_iter()
        .map(|(id, _)| eligibility_path(org, &id))
        .collect();
    if found.is_empty() {
        return Ok(());
    }
    let these = named_to(by, Permission::IamEligibilitiesList, org, found).await?;
    Err(ApiError::FailedPrecondition(format!(
        "{what} may ask for a role or approve one, remove these eligibilities first{these}"
    )))
}

/// Whether an eligibility on the organization `org` with the `uid` itself names its local user `user`, as who
/// may ask or as an approver, for the predefined role `admin`. `None`: none does; `Some(false)`: one cannot be
/// read, and could.
pub(crate) async fn may_lead_to_admin(
    st: &AppState,
    home: (&Name, Uuid),
    user: Uuid,
) -> Result<Option<bool>, ApiError> {
    let is_admin = |r: &EligibilityRecord| below(&r.node).is_none() && gives_admin(&as_given(r));
    let found = naming(st, home, &[user]).await?.into_iter();
    let mut found = found.filter(|(_, record)| record.as_ref().is_none_or(is_admin));
    Ok(found.next().map(|(_, record)| record.is_some()))
}

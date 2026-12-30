//! An organization's groups of local users, as its administrators see and change them (#557):
//! `/v1/orgs/{org}/groups`. What a group's record says is of `torngat-accounts`; who is in it is in the
//! record of each user, from which their sign-in takes it.
//!
//! In the keyspace `iam`, below `orgs/<org>/local`: the uid at the group's name, and by the uid its record.
//! There are few of them and few users, so every request reads all of both in one view.
//!
//! The writes are as those on the users ([`crate::users`]): one transaction each, on the organization's state
//! key as it was read before all else, active, which is put again. So two changes of one group or user come one
//! after the other. A change of a user's groups ends their sessions, as each has the groups of its sign-in. An
//! act that changes nothing writes nothing.
//!
//! Who adds a member gives them what the group has. That is held against the permission to add alone: nobody
//! has it but in a role that Torngat defines, which holds all that a group can have. Who has it only for a time,
//! by an approval, does not add themself ([`Reach::Giver`]).

use std::collections::{BTreeMap, BTreeSet};
use std::ops::Bound;

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_accounts::{Group as Stored, MAX_GROUPS, Refused, User};
use torngat_api::group::{
    AddGroupMemberRequest, CreateGroupRequest, Group, GroupError, GroupMember, GroupMeta,
    GroupSpec, GroupStatus, MAX_GROUPS_PER_ORGANIZATION, RemoveGroupMemberRequest,
    RenameGroupRequest,
};
use torngat_api::view::{Empty, List};
use torngat_api::{Etag, Name};
use torngat_iam::{Gives, Permission, Reach, local_group_name_path, local_group_path};
use torngat_store::{Key, Operation, Prefix, ReadSet, StoreError, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{
    DeleteQuery, ListQuery, body, in_own_task, last_segment, name, now, query, store_key,
};
use crate::local_users::{These, named_by, refuse_without, user_key};
use crate::merge::{Only, Update};
use crate::revision::{check_etag, etag};
use crate::role_bindings::{is_only_administrator, shown_author, still_there};
use crate::routes::Target;
use crate::tenancy::delete::state_as;
use crate::tenancy::{Body, changed, log_change, resolved, unreadable, write_at};
use crate::users::{is_caller, names as user_names, put, uid_there, users};
use crate::{ApiError, AppState, pages};

/// The custom method that gives a group another name: `{group}:rename`.
pub(crate) const RENAME: &str = ":rename";
/// The custom method that puts a user into it.
pub(crate) const ADD_MEMBER: &str = ":addMember";
/// The custom method that takes one out.
pub(crate) const REMOVE_MEMBER: &str = ":removeMember";

const KIND: &str = "group of local users";

impl From<GroupError> for ApiError {
    fn from(e: GroupError) -> Self {
        invalid(e)
    }
}

/// A group by the names of its organization and its own.
struct GroupName {
    org: Name,
    name: Name,
}

impl GroupName {
    fn parse(org: &str, group: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            name: name("group", group)?,
        })
    }

    fn path(&self) -> String {
        format!("orgs/{}/groups/{}", self.org, self.name)
    }

    fn not_found(&self) -> ApiError {
        ApiError::NotFound(self.path())
    }
}

fn below(org: &Name, kind: &str) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "local", kind])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// Where the groups of the organization `org` are.
pub(crate) fn groups(org: &Name) -> Result<Prefix, ApiError> {
    below(org, "groups")
}

fn name_key(org: &Name, group: &Name) -> Result<Key, ApiError> {
    let (keyspace, path) = local_group_name_path(org, group);
    store_key(keyspace, &path)
}

pub(crate) fn group_key(org: &Name, uid: Uuid) -> Result<Key, ApiError> {
    let uid = uid.to_string();
    let (keyspace, path) = local_group_path(org, &uid);
    store_key(keyspace, &path)
}

/// The groups and the users of an organization, in one view.
pub(crate) struct View {
    /// The organization's uid.
    of: Uuid,
    /// What is stored at each name.
    names: BTreeMap<String, Versioned>,
    /// By their uid, with the revision; `None`: the record cannot be read.
    groups: BTreeMap<Uuid, (u64, Option<Stored>)>,
    /// By their name. One whose record cannot be read is in no group, as nothing says in which.
    users: BTreeMap<String, User>,
    has_unread_user: bool,
    /// The names that a user has, those of whom no record can be read too.
    user_names: BTreeSet<String>,
}

impl View {
    /// Of the organization `org`, which has the `uid`.
    pub(crate) async fn read(st: &AppState, org: &Name, uid: Uuid) -> Result<Self, ApiError> {
        let of = vec![
            below(org, "groupnames")?,
            groups(org)?,
            users(org)?,
            user_names(org)?,
        ];
        let set = ReadSet::new(Vec::new(), of)?;
        let read = match st.seam.read_set(set, st.loads.by()).await {
            // As only records that this server did not write are.
            Err(e @ StoreError::SetTooLarge(_)) => {
                return Err(unreadable(&format!("orgs/{org}/groups"), e));
            }
            read => read?,
        };
        let mut rows = read.prefixes.into_iter();
        let mut next = || rows.next().unwrap_or_default().into_iter();
        let (names, groups, users, user_names) = (next(), next(), next(), next());
        let by_uid = |(key, v): (Key, Versioned)| Some((last_segment(&key).parse().ok()?, v));
        let stored = users.len();
        let users: BTreeMap<_, _> = users
            .filter_map(by_uid)
            .filter_map(|(id, v)| User::decode(uid, id, &v.value))
            .map(|user| (user.name().to_owned(), user))
            .collect();
        Ok(Self {
            of: uid,
            names: names
                .map(|(key, v)| (last_segment(&key).to_owned(), v))
                .collect(),
            groups: groups
                .filter_map(by_uid)
                .map(|(id, v)| (id, (v.revision, Stored::decode(uid, id, &v.value))))
                .collect(),
            has_unread_user: users.len() < stored,
            users,
            user_names: user_names
                .map(|(key, _)| last_segment(&key).to_owned())
                .collect(),
        })
    }

    /// The group that has the name `name`; `None`: nothing is stored at it.
    fn find(&self, name: &str) -> Option<Read> {
        let at_name = self.names.get(name)?;
        let uid = Stored::uid_at_name(&at_name.value);
        let stored = uid.and_then(|uid| self.groups.get(&uid));
        let group = stored.and_then(|(_, group)| group.clone());
        let all = self.uids(name, uid);
        Some(Read {
            uid,
            revision: stored.map_or(at_name.revision, |(revision, _)| *revision),
            group: group.filter(|group| group.name() == name),
            members: all.iter().map(|uid| self.members(*uid).count()).sum(),
        })
    }

    /// Whether there is a user whose record cannot be read, who may be in any group.
    pub(crate) fn has_unread_user(&self) -> bool {
        self.has_unread_user
    }

    pub(crate) fn members(&self, group: Uuid) -> impl Iterator<Item = &User> {
        let users = self.users.values();
        users.filter(move |user| user.groups().contains(&group))
    }

    /// The group that has the name `name`, at which `at_name` is stored. Where that is no readable group of the
    /// name, what goes with it: the group `at_name`, unless its record is that of one with another name, and the
    /// one whose record has this name.
    fn uids(&self, name: &str, at_name: Option<Uuid>) -> BTreeSet<Uuid> {
        let read = |uid: Uuid| self.groups.get(&uid)?.1.as_ref();
        let has_the_name = |uid: &Uuid| read(*uid).is_some_and(|group| group.name() == name);
        if let Some(uid) = at_name.filter(has_the_name) {
            return BTreeSet::from([uid]);
        }
        let damaged = at_name.filter(|uid| read(*uid).is_none());
        let named = self.groups.keys().copied().filter(has_the_name);
        damaged.into_iter().chain(named).collect()
    }
}

/// What is stored of the group that a name is of.
struct Read {
    /// `None`: what is at the name cannot be read.
    uid: Option<Uuid>,
    /// Of the group's record, or of what is at the name where there is none.
    revision: u64,
    /// `None`: it is not the record of the group of that name.
    group: Option<Stored>,
    members: usize,
}

impl Read {
    /// Refuses when `sent` is not the etag of what was read. None goes with whatever is there.
    fn is_as_sent(&self, st: &AppState, sent: Option<&Etag>) -> Result<(), ApiError> {
        let now = Versioned {
            value: Vec::new(),
            revision: self.revision,
        };
        check_etag(st.cluster, sent, &now)
    }

    /// The group as an administrator is shown it, under the name `name`.
    fn shown(&self, st: &AppState, name: Name) -> Group {
        let group = self.group.as_ref();
        Group {
            metadata: GroupMeta {
                name,
                uid: self.uid,
                etag: etag(st.cluster, self.revision),
                create_time: group.map(Stored::create_time),
                created_by: group.map(|g| shown_author(g.created_by().to_owned())),
            },
            spec: group.map(|g| GroupSpec {
                display_name: g.display_name().to_owned(),
            }),
            status: GroupStatus {
                member_count: u32::try_from(self.members).unwrap_or(u32::MAX),
            },
        }
    }
}

// ---------- the routes ----------

/// The page of `all` that `q` asks for, each item as `shown` makes it; the token is the last one's name.
fn page_of<T, U: serde::Serialize>(
    q: &ListQuery,
    all: &BTreeMap<String, T>,
    shown: impl Fn(&str, &T) -> Result<Option<U>, ApiError>,
) -> Result<List<U>, ApiError> {
    let after = q.page_token.as_deref().map(|t| name("page_token", t));
    let after = after.transpose()?;
    let from = after
        .as_ref()
        .map_or(Bound::Unbounded, |after| Bound::Excluded(after.as_str()));
    let mut items = Vec::new();
    for (of, one) in all.range::<str, _>((from, Bound::Unbounded)) {
        items.extend(shown(of, one)?.map(|item| (of.clone(), item)));
    }
    Ok(pages::of(q.page_size, items, None))
}

pub(crate) async fn list_groups(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<List<Group>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    let view = View::read(&st, &org, uid_there(&by)?).await?;
    let shown = |of: &str, _: &Versioned| {
        let name = name("group", of)?;
        Ok(view.find(of).map(|read| read.shown(&st, name)))
    };
    Ok(Show(page_of(&q, &view.names, shown)?))
}

pub(crate) async fn get_group(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, group)): Path<(String, String)>,
) -> Result<Show<Group>, ApiError> {
    let a = GroupName::parse(&org, &group)?;
    let view = View::read(&st, &a.org, uid_there(&by)?).await?;
    let read = view.find(a.name.as_str()).ok_or_else(|| a.not_found())?;
    Ok(Show(read.shown(&st, a.name)))
}

/// `GET /v1/orgs/{org}/groups/{group}/members`: the users who are in it, by their names.
pub(crate) async fn list_group_members(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, group)): Path<(String, String)>,
    q: Params<ListQuery>,
) -> Result<Show<List<GroupMember>>, ApiError> {
    let q = query(q)?;
    let a = GroupName::parse(&org, &group)?;
    let view = View::read(&st, &a.org, uid_there(&by)?).await?;
    let read = view.find(a.name.as_str()).ok_or_else(|| a.not_found())?;
    let all = view.uids(a.name.as_str(), read.uid);
    let shown = |of: &str, user: &User| {
        let is_in = user.groups().iter().any(|uid| all.contains(uid));
        let (name, uid) = (name("user", of)?, user.uid());
        Ok(is_in.then_some(GroupMember { name, uid }))
    };
    Ok(Show(page_of(&q, &view.users, shown)?))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateGroupQuery {
    group_id: String,
}

/// `POST /v1/orgs/{org}/groups?group_id=`.
pub(crate) async fn create_group(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateGroupQuery>,
    b: Body<Only<CreateGroupRequest>>,
) -> Result<Show<Group>, ApiError> {
    let a = GroupName::parse(&org, &query(q)?.group_id)?;
    refuse_without(&a.org)?;
    let Only(asked) = body(b)?;
    asked.spec.validate()?;
    act_on(st, by, a, Act::Create(asked.spec)).await
}

/// `PATCH /v1/orgs/{org}/groups/{group}`.
pub(crate) async fn update_group(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, group)): Path<(String, String)>,
    b: Body<Update<GroupSpec>>,
) -> Result<Show<Group>, ApiError> {
    let a = GroupName::parse(&org, &group)?;
    let sent = body(b)?;
    if sent.relabel(&mut BTreeMap::new()) {
        return Err(invalid("a group of local users has no labels"));
    }
    act_on(st, by, a, Act::Update(sent)).await
}

/// `POST /v1/orgs/{org}/groups/{group}:rename`.
pub(crate) async fn rename_group(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(group)): Extension<Target>,
    b: Body<RenameGroupRequest>,
) -> Result<Show<Group>, ApiError> {
    let a = GroupName::parse(&org, &group)?;
    let act = Act::Rename(body(b)?);
    act_on(st, by, a, act).await
}

/// `POST /v1/orgs/{org}/groups/{group}:addMember`.
pub(crate) async fn add_group_member(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(group)): Extension<Target>,
    b: Body<AddGroupMemberRequest>,
) -> Result<Show<Group>, ApiError> {
    let a = GroupName::parse(&org, &group)?;
    let act = Act::Add(body(b)?);
    act_on(st, by, a, act).await
}

/// `POST /v1/orgs/{org}/groups/{group}:removeMember`.
pub(crate) async fn remove_group_member(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, _)): Path<(String, String)>,
    Extension(Target(group)): Extension<Target>,
    b: Body<RemoveGroupMemberRequest>,
) -> Result<Show<Group>, ApiError> {
    let a = GroupName::parse(&org, &group)?;
    let act = Act::Remove(body(b)?);
    act_on(st, by, a, act).await
}

/// `DELETE /v1/orgs/{org}/groups/{group}`: of a group that has no members, so that nobody's session ends by it
/// and no user's record has the uid of one that is gone.
pub(crate) async fn delete_group(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, group)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let a = GroupName::parse(&org, &group)?;
    let act = Act::Delete(query(q)?.etag.map(Etag));
    in_own_task(async move { act_in(&st, &by, a, &act).await }).await?;
    Ok(Show(Empty {}))
}

// ---------- the acts ----------

enum Act {
    Create(GroupSpec),
    Update(Update<GroupSpec>),
    Rename(RenameGroupRequest),
    Add(AddGroupMemberRequest),
    Remove(RemoveGroupMemberRequest),
    /// If the group is still as this names it.
    Delete(Option<Etag>),
}

/// An act as decided on what was read.
struct Decided {
    /// The group after it; `None`: there is none.
    after: Option<Read>,
    /// What the log says was changed: its kind, its path and its uid.
    of: (&'static str, String, Uuid),
    /// How.
    said: String,
    writes: Vec<Operation>,
}

/// The group after `act`, which is made in a task of its own.
async fn act_on(
    st: AppState,
    by: Authorized,
    a: GroupName,
    act: Act,
) -> Result<Show<Group>, ApiError> {
    let done = in_own_task(async move { act_in(&st, &by, a, &act).await }).await?;
    let gone = || ApiError::Internal("an act that left no group".into());
    done.map(Show).ok_or_else(gone)
}

/// Makes `act`: the group after it, if there is one.
async fn act_in(
    st: &AppState,
    by: &Authorized,
    a: GroupName,
    act: &Act,
) -> Result<Option<Group>, ApiError> {
    let compares = match act {
        Act::Update(sent) => sent.compares(by).await?,
        _ => false,
    };
    let within = by.within()?;
    let (of, by) = (&within.of, &within.by);
    // Another group that has the name by now is not the one that was asked for.
    let mut first = None;
    // Who was asked about when they were to be added: the decision on it holds for each round.
    let mut asked = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (state, at) = still_there(st, by.node()?).await?;
        let organization = resolved(of, Some(state))?;
        let view = View::read(st, &a.org, organization).await?;
        let read = view.find(a.name.as_str());
        let decided = if let Act::Create(spec) = act {
            if read.is_some() {
                return Err(ApiError::AlreadyExists(a.path()));
            }
            create(by, &a, organization, &view, spec)?
        } else {
            let read = read.ok_or_else(|| a.not_found())?;
            if *first.get_or_insert(read.uid) != read.uid {
                return Err(ApiError::Aborted(format!("{} changed: retry", a.path())));
            }
            if let (Act::Update(sent), true) = (act, compares) {
                sent.compare(&read.shown(st, a.name.clone()))?;
            }
            match decide(st, (by, &mut asked), &a, &view, &read, act).await? {
                Some(decided) => decided,
                None => return Ok(Some(read.shown(st, a.name))),
            }
        };
        let (kind, what, uid) = decided.of;
        let mut writes = decided.writes;
        writes.push(state_as(of, organization, state.state)?);
        let done = write_at(by, of, Some(at), [], writes).await?;
        log_change(by.principal(), kind, &what, uid, &decided.said, &done);
        match done {
            Ok(revision) => {
                let Some(mut read) = decided.after else {
                    return Ok(None);
                };
                // Who is in it is not in its record.
                if !matches!(act, Act::Add(_) | Act::Remove(_)) {
                    read.revision = revision;
                }
                let name = match &read.group {
                    Some(group) => name("group", group.name())?,
                    None => a.name,
                };
                return Ok(Some(read.shown(st, name)));
            }
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(changed(of))
}

fn not_written(e: Refused) -> ApiError {
    ApiError::Internal(format!("a group of local users is not written: {e:?}"))
}

fn create(
    by: &Authorized,
    a: &GroupName,
    organization: Uuid,
    view: &View,
    spec: &GroupSpec,
) -> Result<Decided, ApiError> {
    // Each that is stored counts, whether it can be read or not.
    if view.groups.len() >= MAX_GROUPS_PER_ORGANIZATION {
        return Err(ApiError::FailedPrecondition(format!(
            "orgs/{} has {MAX_GROUPS_PER_ORGANIZATION} groups of local users, the most it can have",
            a.org
        )));
    }
    let (uid, author) = (Uuid::now_v7(), by.principal().author());
    let (name, shown) = (a.name.as_str(), &spec.display_name);
    let group = Stored::new(organization, uid, name, shown, &author, now()).map_err(not_written)?;
    let at_name = group.at_name().map_err(not_written)?;
    Ok(Decided {
        of: (KIND, a.path(), uid),
        said: "created".to_owned(),
        writes: vec![
            put(
                group_key(&a.org, uid)?,
                group.encode().map_err(not_written)?,
            ),
            put(name_key(&a.org, &a.name)?, at_name),
        ],
        after: Some(Read {
            uid: Some(uid),
            revision: 0,
            group: Some(group),
            members: 0,
        }),
    })
}

/// What `act` does to the group of which `read` was read; `None`: nothing.
async fn decide(
    st: &AppState,
    (by, asked): (&Authorized, &mut Option<Uuid>),
    a: &GroupName,
    view: &View,
    read: &Read,
    act: &Act,
) -> Result<Option<Decided>, ApiError> {
    if let Act::Delete(sent) = act {
        read.is_as_sent(st, sent.as_ref())?;
        return delete(st, by, a, view, read).await.map(Some);
    }
    let group = read.group.as_ref();
    if let Act::Remove(RemoveGroupMemberRequest {
        user,
        acknowledge_lock_out,
    }) = act
    {
        // A group that cannot be read is emptied as another is: it is deleted then.
        let all = view.uids(a.name.as_str(), read.uid);
        let of = view.users.get(user.as_str()).map_or(&[][..], User::groups);
        let is_in = of.iter().copied().find(|uid| all.contains(uid));
        if let Some(uid) = is_in.or(group.map(Stored::uid)) {
            let change = change_member(a, view, (read, uid), (user, false))?;
            if let (Some(change), false) = (&change, acknowledge_lock_out) {
                leaves_an_administrator(st, by, change, uid).await?;
            }
            return Ok(change);
        }
    }
    let group =
        group.ok_or_else(|| unreadable(&a.path(), "it is not a record this version writes"))?;
    let uid = group.uid();
    let mut writes = Vec::new();
    let (after, said) = match act {
        Act::Add(AddGroupMemberRequest { user }) => {
            let change = change_member(a, view, (read, uid), (user, true))?;
            if let Some(change) = &change {
                let user = change.of.2;
                if *asked != Some(user) {
                    may_add(by, is_caller(by, user)).await?;
                    *asked = Some(user);
                }
            }
            return Ok(change);
        }
        Act::Update(sent) => {
            read.is_as_sent(st, sent.etag())?;
            let stored = GroupSpec {
                display_name: group.display_name().to_owned(),
            };
            let Some(spec) = sent.spec_on(&stored)? else {
                return Ok(None);
            };
            spec.validate()?;
            let after = group.renamed(group.name(), &spec.display_name);
            (after, "changed".to_owned())
        }
        Act::Rename(RenameGroupRequest { name, etag }) => {
            let is_other = *name != a.name;
            if is_other && view.names.contains_key(name.as_str()) {
                let (org, name) = (a.org.clone(), name.clone());
                return Err(ApiError::AlreadyExists(GroupName { org, name }.path()));
            }
            read.is_as_sent(st, etag.as_ref())?;
            if is_other {
                let at_name = group.at_name().map_err(not_written)?;
                writes.extend([
                    put(name_key(&a.org, name)?, at_name),
                    Operation::Delete {
                        key: name_key(&a.org, &a.name)?,
                    },
                ]);
            }
            let after = group.renamed(name.as_str(), group.display_name());
            (after, format!("renamed to {name}"))
        }
        // Not asked here.
        Act::Create(_) | Act::Remove(_) | Act::Delete(_) => return Ok(None),
    };
    let Some(after) = after.map_err(not_written)? else {
        return Ok(None);
    };
    let value = after.encode().map_err(not_written)?;
    writes.push(put(group_key(&a.org, uid)?, value));
    Ok(Some(Decided {
        after: Some(Read {
            group: Some(after),
            ..*read
        }),
        of: (KIND, a.path(), uid),
        said,
        writes,
    }))
}

/// Puts the user into the group `uid`, of which `read` was read, or takes them out.
fn change_member(
    a: &GroupName,
    view: &View,
    (read, uid): (&Read, Uuid),
    (user, is_added): (&Name, bool),
) -> Result<Option<Decided>, ApiError> {
    let who = format!("orgs/{}/users/{user}", a.org);
    let user = match view.users.get(user.as_str()) {
        Some(user) => user,
        None if view.user_names.contains(user.as_str()) => {
            return Err(unreadable(&who, "it is not a record this version writes"));
        }
        None => return Err(invalid(format!("there is no local user {who}"))),
    };
    let after = if is_added {
        user.added_to(uid).map_err(|why| match why {
            Refused::Full => ApiError::FailedPrecondition(format!(
                "{who} is in {MAX_GROUPS} groups, the most that a local user can be in"
            )),
            why => not_written(why),
        })?
    } else {
        user.removed_from(uid)
    };
    let Some(after) = after else {
        return Ok(None);
    };
    let (members, how) = if is_added {
        (read.members + 1, "added to")
    } else {
        (read.members - 1, "removed from")
    };
    let value = after.encode().map_err(not_written)?;
    Ok(Some(Decided {
        after: Some(Read {
            group: read.group.clone(),
            members,
            ..*read
        }),
        of: ("local user", who, user.uid()),
        said: format!("changed, {how} the group {} ({uid})", a.name),
        writes: vec![put(user_key(&a.org, user.uid())?, value)],
    }))
}

/// Refuses to take the user of `change` out of the group `uid` when nobody would have the role `admin` on the
/// organization then, and somebody has it.
async fn leaves_an_administrator(
    st: &AppState,
    by: &Authorized,
    change: &Decided,
    uid: Uuid,
) -> Result<(), ApiError> {
    let (_, who, user) = &change.of;
    if !is_only_administrator(st, by.node()?, *user, Some(uid)).await? {
        return Ok(());
    }
    Err(ApiError::WouldLockOut(format!(
        "{who}: nobody would have the role admin on the organization then, so nobody but its emergency account \
         could administer it. To take them out all the same, send acknowledge_lock_out"
    )))
}

/// Refuses who has the permission to add only under a condition, and who has it only by an approval when they
/// add themself.
async fn may_add(by: &Authorized, is_themself: bool) -> Result<(), ApiError> {
    let reach = if is_themself {
        Reach::Giver
    } else {
        Reach::Others
    };
    let adds = BTreeSet::from([Permission::IamGroupsAddMember]);
    let given = by.giving(Gives::Permissions(adds, reach)).await;
    given.map_err(|refused| match refused {
        // Which speaks of a role that is made.
        ApiError::PermissionNotHeld {
            permission,
            resource,
            roles,
        } => ApiError::PermissionDenied {
            permission,
            resource,
            roles,
        },
        refused => refused,
    })
}

/// The end of the group that the name `a` is of, once nobody is in it and nothing names it. One whose name or
/// record cannot be read is deleted as it is: no other act is done to it but to take its members out.
async fn delete(
    st: &AppState,
    by: &Authorized,
    a: &GroupName,
    view: &View,
    read: &Read,
) -> Result<Decided, ApiError> {
    let gone = view.uids(a.name.as_str(), read.uid);
    let (what, members) = (a.path(), read.members);
    let mut held = Vec::new();
    if members > 0 {
        held.push(format!(
            "{what} has {members} member{}: {REMOVE_MEMBER} takes each out first",
            if members == 1 { "" } else { "s" }
        ));
    }
    held.extend(named_by(st, by, &a.org, &These::new(view.of, [], &gone), &what).await?);
    if !held.is_empty() {
        return Err(ApiError::FailedPrecondition(held.join("; ")));
    }
    let mut keys = vec![name_key(&a.org, &a.name)?];
    for uid in &gone {
        keys.push(group_key(&a.org, *uid)?);
    }
    let deletes = keys.into_iter().map(|key| Operation::Delete { key });
    Ok(Decided {
        after: None,
        of: (KIND, what, gone.first().copied().unwrap_or_default()),
        said: "deleted".to_owned(),
        writes: deletes.collect(),
    })
}

//! The tag keys of an organization and their values (#559): their routes and their writes. Those that
//! attach one are in [`crate::tag_bindings`]. Conditions read them ([`crate::conditions`]).
//!
//! In the keyspace `iam`, `orgs/<org>/tag-keys/<name>` ([`StoredTagKey`]): a key with its values, in
//! one record. They are the organization's administrator's: each permission is asked on the
//! organization. Every write puts the organization's state key again, on the condition that it is
//! the one that was read before the keys were ([`write_on`]), so that the number of keys is exact.
//!
//! A key whose record cannot be read is listed as that; it can be deleted by its name, and is never
//! changed, as nobody can say which values it has.

use std::collections::BTreeSet;

use axum::extract::{Extension, Path, State};
use torngat_api::tag::{
    CreateTagKeyRequest, MAX_TAG_KEYS_PER_ORGANIZATION, MAX_TAG_VALUES_PER_KEY, NewTagValue,
    TagError, TagKey, TagValue,
};
use torngat_api::tenancy::State as Life;
use torngat_api::view::Empty;
use torngat_api::{Etag, Name, Scope};
use torngat_iam::{
    Format, Formula, Permission, Principal, StoredTagKey, StoredTagValue, TagDamage, Tags,
    decode_node_tags,
};
use torngat_store::{Condition, Key, Operation, Prefix, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{
    DEFAULT_PAGE, DeleteQuery, ListQuery, ListResponse, MAX_PAGE, body, in_own_task, last_segment,
    name, now, query, store_key,
};
use crate::load::NodeRead;
use crate::merge::Only;
use crate::revision::{check_etag, etag};
use crate::role_bindings::{NAMED, SEARCH, named_to, still_there, turn, write_on};
use crate::tenancy::{Body, changed, log_change, path, resolved, state_now};
use crate::{ApiError, AppState, deny_rules, role_bindings};

impl From<TagError> for ApiError {
    fn from(e: TagError) -> Self {
        invalid(e)
    }
}

/// A record that would not be read again is not written: what was asked for is out of bounds.
impl From<TagDamage> for ApiError {
    fn from(e: TagDamage) -> Self {
        invalid(e)
    }
}

/// A tag key, as a path names it.
pub(crate) struct Named {
    org: Name,
    key: Name,
}

impl Named {
    fn parse(org: &str, key: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            key: name("tag key", key)?,
        })
    }

    /// The key `key` of the organization `root`.
    pub(crate) fn of(root: &Scope, key: Name) -> Result<Self, ApiError> {
        match root {
            Scope::Organization { org } => {
                let org = org.clone();
                Ok(Self { org, key })
            }
            _ => Err(ApiError::Internal("not an organization".into())),
        }
    }

    /// The key as `stored`; refused when it cannot be read.
    pub(crate) fn read(&self, stored: &Versioned) -> Result<StoredTagKey, ApiError> {
        StoredTagKey::decode(self.key.as_str(), &stored.value).map_err(|_| self.unreadable())
    }

    fn unreadable(&self) -> ApiError {
        ApiError::FailedPrecondition(format!(
            "{} has a record that cannot be read: it cannot be changed or attached, only deleted",
            self.path()
        ))
    }

    pub(crate) fn path(&self) -> String {
        format!("orgs/{}/tagKeys/{}", self.org, self.key)
    }

    pub(crate) fn value_path(&self, value: &Name) -> String {
        format!("{}/values/{value}", self.path())
    }

    // This and the next three written out from the keyspace on, for the scan of what a program may touch
    // (`crates/torngatd/tests/store_sides.rs`).
    pub(crate) fn stored_at(&self) -> Result<Key, ApiError> {
        let (org, key) = (self.org.as_str(), self.key.as_str());
        store_key("iam", &["orgs", org, "tag-keys", key])
    }
}

/// The record of the tags attached to an organization or a project.
pub(crate) fn tags_at(of: &Scope) -> Result<Key, ApiError> {
    match of {
        Scope::Platform => Err(ApiError::Internal("the platform has no tags".into())),
        Scope::Organization { org } => store_key("iam", &["orgs", org.as_str(), "tags"]),
        Scope::Project { org, project } => {
            let (org, project) = (org.as_str(), project.as_str());
            store_key("iam", &["orgs", org, "projects", project, "tags"])
        }
    }
}

/// The node, in the organization `org`, whose tags are at `key`; `None`: they are no node's.
fn node_of(org: &Name, key: &Key) -> Option<Scope> {
    let org = org.clone();
    match key.as_str().split('/').collect::<Vec<_>>()[..] {
        ["iam", "orgs", _, "tags"] => Some(Scope::Organization { org }),
        ["iam", "orgs", _, "projects", project, "tags"] => {
            let project = Name::new(project).ok()?;
            Some(Scope::Project { org, project })
        }
        _ => None,
    }
}

pub(crate) fn keys_of(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "tag-keys"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

/// The key `name` as whoever may list them reads it: not who made it, which can name an
/// administrator.
fn shown(st: &AppState, name: Name, v: &Versioned) -> TagKey {
    let etag = Some(etag(st.cluster, v.revision));
    let Ok(stored) = StoredTagKey::decode(name.as_str(), &v.value) else {
        return TagKey {
            name,
            uid: None,
            etag,
            description: String::new(),
            values: Vec::new(),
            create_time: None,
            unreadable: true,
        };
    };
    let value = |v: StoredTagValue| TagValue {
        name: v.name,
        uid: v.uid,
        description: v.description,
    };
    TagKey {
        name,
        uid: Some(stored.uid),
        etag,
        description: stored.description,
        values: stored.values.into_iter().map(value).collect(),
        create_time: Some(stored.create_time),
        unreadable: false,
    }
}

const KIND: &str = "tag key";

// ---------- the routes ----------

pub async fn list_tag_keys(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<TagKey>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let after = q.page_token.map(|token| {
        let key = name("page_token", &token)?;
        let org = org.clone();
        Named { org, key }.stored_at()
    });
    let after = after.transpose()?;
    let size = q.page_size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let rows = st.seam.list(&keys_of(&org)?, after.as_ref(), size).await?;
    let mut items = Vec::with_capacity(rows.len());
    for (key, v) in &rows {
        items.push(shown(&st, name("tag key", last_segment(key))?, v));
    }
    let last = items.last().filter(|_| items.len() == size);
    let next_page_token = last.map(|k| k.name.to_string());
    Ok(Show(ListResponse {
        items,
        next_page_token,
    }))
}

pub async fn get_tag_key(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, key)): Path<(String, String)>,
) -> Result<Show<TagKey>, ApiError> {
    let named = Named::parse(&org, &key)?;
    authorized.there()?;
    let stored = stored(&st, &named).await?;
    Ok(Show(shown(&st, named.key, &stored)))
}

async fn stored(st: &AppState, named: &Named) -> Result<Versioned, ApiError> {
    let found = st.seam.get(&named.stored_at()?).await?;
    found.ok_or_else(|| ApiError::NotFound(named.path()))
}

/// A value that a request asks for, with a uid of its own.
fn new_value(asked: NewTagValue) -> StoredTagValue {
    StoredTagValue {
        uid: Uuid::now_v7(),
        name: asked.name,
        description: asked.description,
    }
}

pub async fn create_tag_key(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<Only<CreateTagKeyRequest>>,
) -> Result<Show<TagKey>, ApiError> {
    let Only(asked) = body(b)?;
    asked.validate()?;
    let named = Named::parse(&org, asked.name.as_str())?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { create_in(&st, &by, &within.by, &on, named, asked).await }).await
}

/// The rest of [`create_tag_key`].
async fn create_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    named: Named,
    asked: CreateTagKeyRequest,
) -> Result<Show<TagKey>, ApiError> {
    let new = StoredTagKey {
        v: Format,
        uid: Uuid::now_v7(),
        name: asked.name,
        description: asked.description,
        values: asked.values.into_iter().map(new_value).collect(),
        create_time: now(),
        created_by: by.author(),
    };
    let (key, value) = (named.stored_at()?, new.encode()?);
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        resolved(&on.of, Some(at.0))?;
        // Each that is stored counts, and has its name, whether it can be read or not.
        let most = MAX_TAG_KEYS_PER_ORGANIZATION;
        let rows = st.seam.list(&keys_of(&named.org)?, None, most + 1).await?;
        if rows.iter().any(|(k, _)| *k == key) {
            return Err(ApiError::AlreadyExists(named.path()));
        }
        if rows.len() >= most {
            return Err(ApiError::FailedPrecondition(format!(
                "{} has {most} tag keys, the most there can be: delete one",
                path(&on.of)
            )));
        }
        let was = vec![Condition::Absent { key: key.clone() }];
        let put = Operation::Put {
            key: key.clone(),
            value: value.clone(),
        };
        let log = |done: &_| log_change(by, KIND, &named.path(), new.uid, "made", done);
        if let Some(revision) = write_on(authorized, &on.of, at, was, vec![put], log).await? {
            let made = Versioned { value, revision };
            return Ok(Show(shown(st, named.key, &made)));
        }
    }
    Err(changed(&on.of))
}

/// What a request changes of the values of a key.
enum Edit {
    Add(NewTagValue),
    Remove(Name),
}

pub async fn create_tag_value(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, key)): Path<(String, String)>,
    b: Body<Only<NewTagValue>>,
) -> Result<Show<TagKey>, ApiError> {
    let named = Named::parse(&org, &key)?;
    let Only(asked) = body(b)?;
    asked.validate()?;
    let key = named.key.clone();
    let made = change(&st, by, &authorized, named, None, Some(Edit::Add(asked))).await?;
    let made = made.ok_or_else(|| ApiError::Internal("a value was added to no key".into()))?;
    Ok(Show(shown(&st, key, &made)))
}

pub async fn delete_tag_key(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, key)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let named = Named::parse(&org, &key)?;
    let etag = query(q)?.etag.map(Etag);
    change(&st, by, &authorized, named, etag, None).await?;
    Ok(Show(Empty {}))
}

/// The etag that a request can give is the key's: a value has none of its own.
pub async fn delete_tag_value(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, key, value)): Path<(String, String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let named = Named::parse(&org, &key)?;
    let gone = Edit::Remove(name("tag value", &value)?);
    let etag = query(q)?.etag.map(Etag);
    change(&st, by, &authorized, named, etag, Some(gone)).await?;
    Ok(Show(Empty {}))
}

/// Makes `edit` of the key `named`, or deletes it (`None`), if its etag is the one given; answers
/// the key as it is from then on, `None` once it is deleted.
///
/// What is attached is not deleted ([`none_has`]), nor what a condition names ([`none_reads`]). Those
/// searches are safe only after [`still_there`], and if every attach, a project's too, and whatever
/// stores a condition put the organization's state key again: one made after the search then fails
/// this write, and it looks again. A role binding on a project puts the project's key alone: that is
/// enough only while none is made with a condition.
async fn change(
    st: &AppState,
    by: Principal,
    authorized: &Authorized,
    named: Named,
    etag: Option<Etag>,
    edit: Option<Edit>,
) -> Result<Option<Versioned>, ApiError> {
    let on = authorized.node()?.clone();
    let (st, within) = (st.clone(), authorized.within()?);
    in_own_task(async move {
        for failed in 0..CAS_RETRIES {
            if failed > 0 {
                retry_wait(failed).await;
            }
            let at = still_there(&st, &on).await?;
            resolved(&on.of, Some(at.0))?;
            let old = stored(&st, &named).await?;
            check_etag(st.cluster, etag.as_ref(), &old)?;
            let read = StoredTagKey::decode(named.key.as_str(), &old.value).ok();
            let uid = read.as_ref().map(|k| k.uid).unwrap_or_default();
            let left = edit.as_ref().map(|edit| edited(&named, read.clone(), edit));
            let (value, change) = match left.transpose()? {
                Some((left, change)) => (Some(left.encode()?), change),
                None => (None, "deleted".to_owned()),
            };
            if let Some(gone) = Gone::by(&st, &named, read.as_ref(), edit.as_ref()).await? {
                let what = match &edit {
                    Some(Edit::Remove(value)) => named.value_path(value),
                    _ => named.path(),
                };
                none_has(&st, &within.by, &named.org, &gone, &what).await?;
                none_reads(&st, &within.by, &named, &gone, &what).await?;
            }
            let key = named.stored_at()?;
            let was = vec![Condition::Revision {
                key: key.clone(),
                revision: old.revision,
            }];
            let write = match value.clone() {
                Some(value) => Operation::Put { key, value },
                None => Operation::Delete { key },
            };
            let log = |done: &_| log_change(&by, KIND, &named.path(), uid, &change, done);
            if let Some(revision) = write_on(&within.by, &on.of, at, was, vec![write], log).await? {
                return Ok(value.map(|value| Versioned { value, revision }));
            }
        }
        Err(changed(&on.of))
    })
    .await
}

/// What a request takes away, by the uids that a node's tags name it by.
enum Gone {
    Key(Uuid),
    Value(Uuid, Uuid),
    /// A key that cannot be read. Any tag of a key that is none of these, the organization's that can
    /// be, may be of it.
    NoneOf(BTreeSet<Uuid>),
}

impl Gone {
    /// What `edit` takes away of the key that was `read` (`None`: it cannot be).
    async fn by(
        st: &AppState,
        named: &Named,
        read: Option<&StoredTagKey>,
        edit: Option<&Edit>,
    ) -> Result<Option<Self>, ApiError> {
        Ok(match (read, edit) {
            (_, Some(Edit::Add(_))) => None,
            (Some(key), Some(Edit::Remove(name))) => {
                let value = key.values.iter().find(|v| v.name == *name);
                value.map(|v| Self::Value(key.uid, v.uid))
            }
            (Some(key), None) => Some(Self::Key(key.uid)),
            (None, _) => {
                let most = MAX_TAG_KEYS_PER_ORGANIZATION;
                let rows = st.seam.list(&keys_of(&named.org)?, None, most).await?;
                let read = |(key, v): &(Key, Versioned)| {
                    StoredTagKey::decode(last_segment(key), &v.value).ok()
                };
                Some(Self::NoneOf(
                    rows.iter().filter_map(read).map(|k| k.uid).collect(),
                ))
            }
        })
    }

    fn is_in(&self, tags: &Tags) -> bool {
        match self {
            Self::Key(key) => tags.contains_key(key),
            Self::Value(key, value) => tags.get(key) == Some(value),
            Self::NoneOf(others) => tags.keys().any(|key| !others.contains(key)),
        }
    }

    /// Whether `formula` names it. Of a key that cannot be read, `name` is all that is known.
    fn is_named_in(&self, formula: &Formula, name: &Name) -> bool {
        formula.tags.iter().any(|tag| match self {
            Self::Key(key) => tag.key_uid == *key,
            Self::Value(key, value) => {
                tag.key_uid == *key && tag.values.iter().any(|v| v.uid == *value)
            }
            Self::NoneOf(_) => tag.key == *name,
        })
    }
}

/// Refuses to delete `what`, of `org`, while an organization or a project has a tag of it: a rule
/// that reads the tag would change with it. One whose tags cannot be read may have it. What an
/// earlier object of the name had does not count, nor what one that is gone left. Which they are is
/// said to who may read the tags.
async fn none_has(
    st: &AppState,
    by: &Authorized,
    org: &Name,
    gone: &Gone,
    what: &str,
) -> Result<(), ApiError> {
    let found = {
        let _turn = turn(st, &Scope::Organization { org: org.clone() })?;
        attached(st, org, gone).await?
    };
    if found.is_empty() {
        return Ok(());
    }
    let these = named_to(by, Permission::IamTagKeysList, org, found).await?;
    // The tag of a key that cannot be read has no name to take it off by.
    let how = match gone {
        Gone::NoneOf(_) => {
            ". A GET of .../tagBindings there shows the key_uid of a tag without a key: \
             DELETE .../tagBindings?key_uid=<uid> takes it off"
        }
        _ => "",
    };
    Err(ApiError::FailedPrecondition(format!(
        "{what} is attached to something, take it off first{these}{how}"
    )))
}

/// Refuses to delete `what`, of the key `named`, while the condition of a deny rule or a role binding
/// names it: made again under its name it would be another, which the formula does not mean. A rule
/// that cannot be read may name it. Which they are is said to who may list them.
async fn none_reads(
    st: &AppState,
    by: &Authorized,
    named: &Named,
    gone: &Gone,
    what: &str,
) -> Result<(), ApiError> {
    let (org, reads) = (&named.org, |f: &Formula| gone.is_named_in(f, &named.key));
    let mut found = deny_rules::that_read(st, org, reads).await?;
    let (mut list, mut kind) = (Permission::IamDenyRulesList, "deny rules");
    if found.is_empty() {
        found = role_bindings::that_read(st, org, reads).await?;
        (list, kind) = (Permission::IamRoleBindingsList, "role bindings");
    }
    if found.is_empty() {
        return Ok(());
    }
    let these = named_to(by, list, org, found).await?;
    Err(ApiError::FailedPrecondition(format!(
        "{what} is named in the conditions of {kind}, delete those first{these}"
    )))
}

/// Who has a tag of `gone`, or may have it: one more than [`NAMED`] at most.
///
/// Beside the tags it reads all the role bindings of the organization's projects, a page at a time,
/// and [`change`] starts it again each time the organization's state key moved, ten times at most.
async fn attached(st: &AppState, org: &Name, gone: &Gone) -> Result<Vec<String>, ApiError> {
    let projects = Prefix::new("iam", ["orgs", org.as_str(), "projects"])
        .map_err(|e| ApiError::Internal(e.to_string()))?;
    let own = tags_at(&Scope::Organization { org: org.clone() })?;
    let mut rows: Vec<_> = st
        .seam
        .get(&own)
        .await?
        .map(|v| (own, v))
        .into_iter()
        .collect();
    let (mut found, mut after, mut more) = (Vec::new(), None, true);
    loop {
        for (key, v) in &rows {
            let Some(of) = node_of(org, key) else {
                continue;
            };
            let tags = decode_node_tags(&v.value);
            if tags.as_ref().is_ok_and(|(_, tags)| !gone.is_in(tags)) {
                continue;
            }
            let state = state_now(st, &of).await?.map(|(state, _)| state);
            let there = state.filter(|s| !matches!(s.state, Life::Gone(_)));
            match (there, tags) {
                (Some(there), Ok((uid, _))) if there.uid == uid => found.push(path(&of)),
                (Some(_), Err(_)) => {
                    found.push(format!("{} (its tags cannot be read)", path(&of)));
                }
                _ => {}
            }
            if found.len() > NAMED {
                return Ok(found);
            }
        }
        if !more {
            return Ok(found);
        }
        rows = st.seam.list(&projects, after.as_ref(), SEARCH).await?;
        more = rows.len() == SEARCH;
        after = rows.last().map(|(key, _)| key.clone());
    }
}

/// The key that was `read` (`None`: it cannot be) once `edit` is made of it, and what the log says.
fn edited(
    named: &Named,
    read: Option<StoredTagKey>,
    edit: &Edit,
) -> Result<(StoredTagKey, String), ApiError> {
    let mut key = read.ok_or_else(|| named.unreadable())?;
    let at = |name: &Name| key.values.iter().position(|v| v.name == *name);
    let change = match edit {
        Edit::Add(new) if at(&new.name).is_some() => {
            return Err(ApiError::AlreadyExists(named.value_path(&new.name)));
        }
        Edit::Add(_) if key.values.len() >= MAX_TAG_VALUES_PER_KEY => {
            return Err(ApiError::FailedPrecondition(format!(
                "{} has {MAX_TAG_VALUES_PER_KEY} values, the most there can be: delete one",
                named.path()
            )));
        }
        Edit::Add(new) => {
            key.values.push(new_value(new.clone()));
            format!("changed: added the value {}", new.name)
        }
        Edit::Remove(gone) => {
            let at = at(gone).ok_or_else(|| ApiError::NotFound(named.value_path(gone)))?;
            key.values.remove(at);
            format!("changed: removed the value {gone}")
        }
    };
    Ok((key, change))
}

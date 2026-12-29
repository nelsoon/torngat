//! The roles that an organization makes for itself (#559, R3-13b): their routes and their writes.
//!
//! In the keyspace `iam`, `orgs/<org>/roles/<name>` ([`StoredRole`]). Every write of one puts the
//! organization's state key again, as it is, on the condition that it is the one that was read
//! before the roles were ([`write`], the only place that writes there). So the number of roles is
//! exact, and whatever was decided by a role, or by its absence, is decided again
//! ([`crate::auth::proof`]).
//!
//! Nobody makes a role of more than they hold on the organization, nor adds more to one
//! ([`Gives::Permissions`]). Everyone of the organization reads its roles, with no permission, and
//! beside them the predefined ones that can be given there: who made one is not said to them. One whose record cannot be read is listed as that; it is deleted by
//! its name, and never changed, as nobody can say what a change would add to it.

use std::collections::BTreeSet;

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::iam::{
    CreateRoleRequest, MAX_CUSTOM_ROLES_PER_OWNER, MAX_ROLE_RECORD_LEN, NodeKind, Role, RoleError,
    RoleName, RoleOwner, UpdateRoleRequest,
};
use torngat_api::view::Empty;
use torngat_api::{Etag, Name};
use torngat_iam::{
    Catalogue, Custom, CustomOwner, Format, Gives, Permission, Principal, Reach, StoredRole,
    decode_roles,
};
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{
    DeleteQuery, ListResponse, body, in_own_task, last_segment, name, now, query, store_key,
};
use crate::load::NodeRead;
use crate::merge::{Flat, Only};
use crate::pages;
use crate::revision::{check_etag, etag};
use crate::role_bindings::{none_gives, still_there, write_on};
use crate::tenancy::{Body, changed, log_change, path, resolved};
use crate::{ApiError, AppState};

impl From<RoleError> for ApiError {
    fn from(e: RoleError) -> Self {
        invalid(e)
    }
}

/// One of an organization's own roles, as a path names it.
struct Named {
    org: Name,
    role: RoleName,
}

impl Named {
    fn parse(org: &str, role: String) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("organization", org)?,
            // A `Name`, so that it is one of a key: a role of the platform has a dot in its own.
            role: RoleName::new(name("role", &role)?.to_string()).map_err(invalid)?,
        })
    }

    fn path(&self) -> String {
        format!("orgs/{}/roles/{}", self.org, self.role)
    }

    /// The key of the organization's own.
    fn stored_at(&self) -> Result<Key, ApiError> {
        role_key(&self.org, self.role.as_str())
    }

    /// The predefined role of this name that someone can be given in an organization.
    fn predefined(&self) -> Option<torngat_iam::Role> {
        let catalogue = Catalogue::predefined();
        let role = catalogue.role(&self.role).cloned();
        role.filter(|r| r.is_for(NodeKind::Organization))
    }

    /// The role stored as `value`; `None`: it cannot be read, and gives nothing.
    fn read(&self, value: &[u8]) -> Option<(torngat_iam::Role, StoredRole)> {
        readable(&self.org, self.role.as_str(), value)
    }
}

// Both written out from the keyspace on, for the scan of what a program may touch
// (`crates/torngatd/tests/store_sides.rs`).

fn role_key(org: &Name, role: &str) -> Result<Key, ApiError> {
    store_key("iam", &["orgs", org.as_str(), "roles", role])
}

fn roles_of(org: &Name) -> Result<Prefix, ApiError> {
    Prefix::new("iam", ["orgs", org.as_str(), "roles"])
        .map_err(|e| ApiError::Internal(e.to_string()))
}

fn readable(org: &Name, name: &str, value: &[u8]) -> Option<(torngat_iam::Role, StoredRole)> {
    let owner = CustomOwner::Organization(org.clone());
    let role = decode_roles(&owner, [(name, value)]).roles.pop()?;
    Some((role, StoredRole::decode(name, value).ok()?))
}

/// The role `name` of `org` as everyone there reads it: not who made or changed it, which can name
/// the organization's administrators.
fn shown(st: &AppState, org: &Name, name: RoleName, v: &Versioned) -> Role {
    let etag = Some(etag(st.cluster, v.revision));
    let same_name_as_predefined = Catalogue::predefined().role(&name).is_some();
    let Some((role, stored)) = readable(org, name.as_str(), &v.value) else {
        return Role {
            name,
            owner: Some(RoleOwner::Organization),
            uid: None,
            etag,
            title: String::new(),
            description: String::new(),
            granted_on: Vec::new(),
            permissions: Vec::new(),
            inactive_permissions: Vec::new(),
            create_time: None,
            created_by: None,
            update_time: None,
            updated_by: None,
            unreadable: true,
            same_name_as_predefined,
        };
    };
    Role {
        etag,
        create_time: Some(stored.create_time),
        update_time: Some(stored.update_time),
        same_name_as_predefined,
        ..crate::roles::shown(&role)
    }
}

/// The permissions of these names, if each is one that a role of `named` can hold. A name that is
/// none is told by its place in the list: what was sent is not repeated.
fn holdable(named: &Named, names: &[String]) -> Result<BTreeSet<Permission>, ApiError> {
    let known = names.iter().enumerate().map(|(at, name)| {
        let known = Permission::from_name(name);
        known.ok_or_else(|| invalid(format!("permissions[{at}]: there is no such permission")))
    });
    let permissions = known.collect::<Result<BTreeSet<_>, _>>()?;
    let role = torngat_iam::Role {
        name: named.role.clone(),
        title: String::new(),
        description: String::new(),
        permissions: permissions.clone(),
        custom: Some(Custom {
            owner: CustomOwner::Organization(named.org.clone()),
            uid: Uuid::nil(),
            inactive: BTreeSet::new(),
        }),
    };
    Catalogue::default().with([role]).map_err(invalid)?;
    Ok(permissions)
}

/// Whether a predefined role has this name, or this one after `platform.`: a custom role is never
/// made under it, so that people do not take one for the other.
fn is_predefined(name: &Name) -> bool {
    let predefined = Catalogue::predefined();
    let mut names = predefined.roles().iter().map(|r| r.name.as_str());
    names.any(|n| n.rsplit('.').next() == Some(name.as_str()))
}

fn encoded(role: &StoredRole) -> Result<Vec<u8>, ApiError> {
    role.encode()?.ok_or_else(|| {
        invalid(format!(
            "the role is longer than {MAX_ROLE_RECORD_LEN} bytes as stored"
        ))
    })
}

/// The one write under `roles/`: `change` of the role that `was` as the condition says, and the
/// organization's state key again, as it was read with `at` before the roles were. `None`: one of
/// the two moved, to be read again.
async fn write(
    by: &Authorized,
    on: &NodeRead,
    at: (torngat_api::tenancy::StateKey, u64),
    was: Condition,
    change: Operation,
    log: impl FnOnce(&Result<u64, StoreError>),
) -> Result<Option<u64>, ApiError> {
    write_on(by, &on.of, at, vec![was], vec![change], log).await
}

pub(crate) fn as_read(key: Key, revision: u64) -> Condition {
    Condition::Revision { key, revision }
}

/// `names` for the log: they are the catalogue's own.
fn listed<'a>(names: impl IntoIterator<Item = &'a String>) -> String {
    let names: Vec<_> = names.into_iter().map(String::as_str).collect();
    names.join(" ")
}

const KIND: &str = "custom role";
/// Before the name in a page token: a role of the organization's own.
const OWN: &str = "organization:";

// ---------- the routes ----------

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct RolesQuery {
    page_size: Option<usize>,
    page_token: Option<String>,
    /// Only the roles that give this permission. A page then has fewer than were read for it.
    permission: Option<String>,
}

/// The predefined roles that someone can be given in an organization, then its own by name: what a
/// member chooses from.
pub async fn list_custom_roles(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<RolesQuery>,
) -> Result<Show<ListResponse<Role>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    if let Some(asked) = &q.permission {
        Permission::from_name(asked).ok_or_else(|| invalid("permission is no permission"))?;
    }
    let predefined = Catalogue::predefined();
    let mut left: Vec<_> = predefined.roles().iter().collect();
    left.retain(|r| r.is_for(NodeKind::Organization));
    // The token is the last role's name, with its owner before it for one of the organization's.
    let mut after = None;
    if let Some(token) = &q.page_token {
        if let Some(own) = token.strip_prefix(OWN) {
            after = Some(role_key(&org, name("page_token", own)?.as_str())?);
            left.clear();
        } else {
            let at = left.iter().position(|r| r.name.as_str() == token);
            left.drain(..=at.ok_or_else(|| invalid("page_token is no role"))?);
        }
    }
    let size = pages::size(q.page_size);
    left.truncate(size);
    let role = |r: &torngat_iam::Role| (r.name.to_string(), crate::roles::shown(r));
    let mut items: Vec<_> = left.into_iter().map(role).collect();
    let mut next = items.last().map(|(token, _)| token.clone());
    let room = size - items.len();
    if room > 0 {
        let read = pages::rows(&st, &roles_of(&org)?, after.as_ref(), room).await?;
        for (key, v) in &read.rows {
            let name = RoleName::new(last_segment(key)).map_err(invalid)?;
            items.push((format!("{OWN}{name}"), shown(&st, &org, name, v)));
        }
        let last = items.last().filter(|_| read.more);
        next = last.map(|(token, _)| token.clone());
    }
    if let Some(asked) = &q.permission {
        // By what the role says that it holds. Once a permission is split (`torngat_iam`'s `IMPLIES`),
        // a role that holds a part by implication is missed here.
        items.retain(|(_, r)| r.permissions.contains(asked));
    }
    Ok(Show(pages::of(q.page_size, items, next)))
}

/// The organization's own role of this name, which is the one that a change or a delete here is of;
/// if it has none, the predefined one. Both have one name only when a release added a predefined role
/// under a name in use: the predefined one is then found in the list, with no owner.
pub async fn get_custom_role(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, role)): Path<(String, String)>,
) -> Result<Show<Role>, ApiError> {
    let named = Named::parse(&org, role)?;
    authorized.there()?;
    if let Some(stored) = st.seam.get(&named.stored_at()?).await? {
        return Ok(Show(shown(&st, &named.org, named.role, &stored)));
    }
    let role = named.predefined().map(|r| crate::roles::shown(&r));
    let role = role.ok_or_else(|| ApiError::NotFound(named.path()))?;
    Ok(Show(role))
}

/// The organization's own role, to change or to delete it.
async fn stored(st: &AppState, named: &Named) -> Result<Versioned, ApiError> {
    let found = st.seam.get(&named.stored_at()?).await?;
    found.ok_or_else(|| match named.predefined() {
        Some(r) => ApiError::FailedPrecondition(format!(
            "{} is a predefined role: it is the same everywhere, and nobody changes it",
            r.name
        )),
        None => ApiError::NotFound(named.path()),
    })
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateRoleQuery {
    role_id: String,
}

pub async fn create_custom_role(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateRoleQuery>,
    b: Body<Only<CreateRoleRequest>>,
) -> Result<Show<Role>, ApiError> {
    let id = name("role", &query(q)?.role_id)?;
    let named = Named::parse(&org, id.to_string())?;
    let Only(asked) = body(b)?;
    asked.validate()?;
    let holds = holdable(&named, &asked.permissions)?;
    if is_predefined(&id) {
        let taken = format!("a predefined role of the name {id}");
        return Err(ApiError::AlreadyExists(taken));
    }
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move {
        within
            .by
            .giving(Gives::Permissions(holds, Reach::Others))
            .await?;
        create_in(&st, &by, &within.by, &on, &named, asked).await
    })
    .await
}

/// The rest of [`create_custom_role`], once its caller holds all of the role.
async fn create_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    named: &Named,
    asked: CreateRoleRequest,
) -> Result<Show<Role>, ApiError> {
    let time = now();
    let role = StoredRole {
        v: Format,
        uid: Uuid::now_v7(),
        name: named.role.clone(),
        title: asked.title,
        description: asked.description,
        permissions: asked.permissions.into_iter().collect(),
        create_time: time,
        created_by: by.author(),
        update_time: time,
        updated_by: by.author(),
    };
    let (key, value) = (named.stored_at()?, encoded(&role)?);
    let change = format!("made: {}", listed(&role.permissions));
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        resolved(&on.of, Some(at.0))?;
        // Each that is stored counts, and has its name, whether it can be read or not.
        let most = MAX_CUSTOM_ROLES_PER_OWNER;
        let rows = st.seam.list(&roles_of(&named.org)?, None, most + 1).await?;
        if rows.iter().any(|(k, _)| *k == key) {
            return Err(ApiError::AlreadyExists(named.path()));
        }
        if rows.len() >= most {
            return Err(ApiError::FailedPrecondition(format!(
                "{} has {most} roles of its own, the most there can be: delete one",
                path(&on.of)
            )));
        }
        let was = Condition::Absent { key: key.clone() };
        let put = Operation::Put {
            key: key.clone(),
            value: value.clone(),
        };
        let log = |done: &_| log_change(by, KIND, &named.path(), role.uid, &change, done);
        if let Some(revision) = write(authorized, on, at, was, put, log).await? {
            let made = Versioned { value, revision };
            return Ok(Show(shown(st, &named.org, named.role.clone(), &made)));
        }
    }
    Err(changed(&on.of))
}

pub async fn update_custom_role(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, role)): Path<(String, String)>,
    b: Body<Flat<UpdateRoleRequest, Role>>,
) -> Result<Show<Role>, ApiError> {
    let named = Named::parse(&org, role)?;
    let asked = body(b)?;
    asked.change.validate()?;
    let holds = asked.change.permissions.as_deref();
    let holds = holds.map(|names| holdable(&named, names)).transpose()?;
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { update_in(&st, &by, &within.by, &on, &named, (asked, holds)).await })
        .await
}

/// The rest of [`update_custom_role`]. A list that is sent replaces the whole one, and with it the
/// names that were set aside, which are none that a request can send: one that is known again by now
/// is added like any other. But they stay when the change says that they are what they are
/// (`inactive_permissions`), as a role does that is sent back as it was read. Without a list, the
/// stored one stays as it is, those names too. When nothing would change, nothing is written, as in
/// [`crate::crud::update_object`].
async fn update_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    named: &Named,
    (sent, holds): (Flat<UpdateRoleRequest, Role>, Option<BTreeSet<Permission>>),
) -> Result<Show<Role>, ApiError> {
    let compares = sent.compares(authorized).await?;
    let asked = &sent.change;
    // A role made again under the name is not the one asked for.
    let mut first: Option<Uuid> = None;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        resolved(&on.of, Some(at.0))?;
        let old = stored(st, named).await?;
        check_etag(st.cluster, asked.etag.as_ref(), &old)?;
        let Some((held, before)) = named.read(&old.value) else {
            return Err(ApiError::FailedPrecondition(format!(
                "{} has a record that cannot be read: it can only be deleted",
                named.path()
            )));
        };
        if *first.get_or_insert(before.uid) != before.uid {
            return Err(ApiError::Aborted("the object changed; retry".into()));
        }
        if compares {
            sent.compare(&shown(st, &named.org, named.role.clone(), &old))?;
        }
        let mut role = before.clone();
        let mut change = "changed".to_owned();
        if let (Some(holds), Some(names)) = (&holds, &asked.permissions) {
            let added = holds.difference(&held.permissions).copied().collect();
            let gives = Gives::Permissions(added, Reach::StoredRole);
            authorized.giving(gives).await?;
            let mut names: BTreeSet<_> = names.iter().cloned().collect();
            if sent.names("inactive_permissions") {
                let aside = held.custom.iter().flat_map(|c| &c.inactive);
                names.extend(aside.cloned());
            }
            let added = listed(names.difference(&role.permissions));
            // One that was set aside can be any text: how many is said, not what they are.
            let gone = role.permissions.difference(&names);
            let (gone, unknown): (Vec<_>, Vec<_>) =
                gone.partition(|n| Permission::from_name(n).is_some());
            change = format!("changed: added [{added}], removed [{}]", listed(gone));
            if !unknown.is_empty() {
                change += &format!(" and {} not known", unknown.len());
            }
            role.permissions = names;
        }
        role.title = asked.title.clone().unwrap_or(role.title);
        role.description = asked.description.clone().unwrap_or(role.description);
        if role == before {
            return Ok(Show(shown(st, &named.org, named.role.clone(), &old)));
        }
        (role.update_time, role.updated_by) = (now(), by.author());
        let (key, value) = (named.stored_at()?, encoded(&role)?);
        let was = as_read(key.clone(), old.revision);
        let put = Operation::Put {
            key,
            value: value.clone(),
        };
        let log = |done: &_| log_change(by, KIND, &named.path(), role.uid, &change, done);
        if let Some(revision) = write(authorized, on, at, was, put, log).await? {
            let made = Versioned { value, revision };
            return Ok(Show(shown(st, &named.org, named.role.clone(), &made)));
        }
    }
    Err(changed(&on.of))
}

pub async fn delete_custom_role(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, role)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let named = Named::parse(&org, role)?;
    let asked = query(q)?.etag.map(Etag);
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move { delete_in(&st, &by, &within.by, &on, &named, asked).await }).await
}

/// The rest of [`delete_custom_role`]: refused while a role binding gives the role. Of a role that
/// cannot be read, the uid is not known: then any that names it holds it back.
///
/// A role binding on a project can be made between that search and this write, as it does not move
/// the organization's state key. It gives nothing from then on: it has the uid of a role that is
/// gone, which no other role gets.
async fn delete_in(
    st: &AppState,
    by: &Principal,
    authorized: &Authorized,
    on: &NodeRead,
    named: &Named,
    asked: Option<Etag>,
) -> Result<Show<Empty>, ApiError> {
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let at = still_there(st, on).await?;
        resolved(&on.of, Some(at.0))?;
        let old = stored(st, named).await?;
        check_etag(st.cluster, asked.as_ref(), &old)?;
        let uid = named.read(&old.value).map(|(_, role)| role.uid);
        none_gives(
            st,
            authorized,
            &named.org,
            (&named.role, uid),
            &named.path(),
        )
        .await?;
        let key = named.stored_at()?;
        let was = as_read(key.clone(), old.revision);
        let log = |done: &_| {
            let uid = uid.unwrap_or_default();
            log_change(by, KIND, &named.path(), uid, "deleted", done);
        };
        let gone = Operation::Delete { key };
        if write(authorized, on, at, was, gone, log).await?.is_some() {
            return Ok(Show(Empty {}));
        }
    }
    Err(changed(&on.of))
}

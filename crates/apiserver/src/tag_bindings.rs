//! The tags attached to an organization and to its projects (#559): their routes and their writes.
//! Conditions read them ([`crate::conditions`]).
//!
//! A node's tags are one record in the keyspace `iam` ([`tags_at`]). Whoever attaches or takes off
//! one is asked for it on the organization, for a project's tags too: its own administrator could
//! otherwise lift a rule that rests on one.
//!
//! Every write puts the organization's state key again ([`write_on`]), a project's too. Every
//! decision in the organization rests on that key, and so does every delete of a tag key or a value,
//! which looks for who has it only after it read the key ([`crate::tags`]).

use std::collections::BTreeMap;

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::iam::Node;
use torngat_api::tag::{CreateTagBindingRequest, MAX_TAGS_PER_NODE, TagBinding};
use torngat_api::view::Empty;
use torngat_api::{Name, Scope};
use torngat_iam::{Permission, Principal, StoredTagKey, Tags, decode_tags, encode_tags};
use torngat_store::{Condition, Key, Operation};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, last_segment, name, now, query};
use crate::merge::Only;
use crate::pages;
use crate::role_bindings::{still_there, write_on};
use crate::tags::{Named, keys_of, tags_at};
use crate::tenancy::{Body, changed, log_change, path, resolved, state_key, state_now, unreadable};
use crate::{ApiError, AppState};

/// What the path of a request names, by the names of its parameters: there are the same routes for
/// an organization and for a project.
type PathOf = Path<BTreeMap<String, String>>;

/// The organization or project of the path.
fn target(Path(params): &PathOf) -> Result<Node, ApiError> {
    let of = |what: &str| params.get(what).map_or("", String::as_str);
    let org = name("organization", of("org"))?;
    Ok(match params.get("project") {
        None => Node::Organization { org },
        Some(project) => Node::Project {
            org,
            project: name("project", project)?,
        },
    })
}

// ---------- the routes, the same for an organization and a project ----------

/// The tags that count on a node: its own, and for a key that it has none of, its organization's.
/// Of a key or a value that is not there any more, or cannot be read, the uid alone is said. In the
/// order of the keys' uids, and a page's token is the last of them.
pub async fn list_tag_bindings(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    params: PathOf,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<TagBinding>>, ApiError> {
    let q = query(q)?;
    let after = q.page_token.as_deref().map(str::parse::<Uuid>).transpose();
    let after = after.map_err(|_| invalid("invalid page_token"))?;
    let of = target(&params)?;
    let no_tags = || ApiError::Internal("the platform has no tags".into());
    let org = of.org().ok_or_else(no_tags)?;
    authorized.there()?;
    let mut all: BTreeMap<Uuid, TagBinding> = BTreeMap::new();
    let on = authorized.above().iter().chain([authorized.node()?]);
    // A folder has no tags.
    for on in on.filter(|on| on.of.scope().is_some()) {
        let stored = st.seam.get(&tags_at(&on.of)?).await?;
        let Some((state, stored)) = on.state.zip(stored) else {
            continue;
        };
        let tags = decode_tags(state.uid, &stored.value);
        for (key_uid, value_uid) in tags.map_err(|e| unreadable(&path(&on.of), e))? {
            let tag = TagBinding {
                node: on.of.clone(),
                key: None,
                key_uid,
                value: None,
                value_uid,
            };
            all.insert(key_uid, tag);
        }
    }
    all.retain(|key_uid, _| Some(*key_uid) > after);
    let mut items: Vec<_> = all.into_values().collect();
    for (at, v) in st.seam.list(&keys_of(org)?, None, usize::MAX).await? {
        let Ok(key) = StoredTagKey::decode(last_segment(&at), &v.value) else {
            continue;
        };
        if let Some(tag) = items.iter_mut().find(|tag| tag.key_uid == key.uid) {
            let value = key.values.into_iter().find(|v| v.uid == tag.value_uid);
            (tag.key, tag.value) = (Some(key.name), value.map(|v| v.name));
        }
    }
    let items = items.into_iter().map(|t| (t.key_uid.to_string(), t));
    Ok(Show(pages::of(q.page_size, items, None)))
}

/// What a request changes of the tags of a node.
enum Edit {
    Attach(CreateTagBindingRequest),
    /// The tag of the key of this name, or of this uid.
    TakeOff(Name),
    TakeOffUid(Uuid),
}

/// Attaches a value, in the place of the one that the node has of that key.
pub async fn create_tag_binding(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    params: PathOf,
    b: Body<Only<CreateTagBindingRequest>>,
) -> Result<Show<TagBinding>, ApiError> {
    let of = target(&params)?;
    let Only(asked) = body(b)?;
    asked.validate_on(&of)?;
    let (key, value, on) = (asked.key.clone(), asked.value.clone(), of.clone());
    let done = change(st, by, &authorized, of, Some(Edit::Attach(asked))).await?;
    let (key_uid, value_uid) =
        done.ok_or_else(|| ApiError::Internal("no tag was attached".into()))?;
    Ok(Show(TagBinding {
        node: on,
        key: Some(key),
        key_uid,
        value: Some(value),
        value_uid,
    }))
}

pub async fn delete_tag_binding(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    params: PathOf,
) -> Result<Show<Empty>, ApiError> {
    let of = target(&params)?;
    let key = params.get("key").map_or("", String::as_str);
    let edit = Some(Edit::TakeOff(name("tag key", key)?));
    change(st, by, &authorized, of, edit).await?;
    Ok(Show(Empty {}))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct DeleteTagsQuery {
    key_uid: Option<Uuid>,
    #[serde(default)]
    all: bool,
}

/// Takes off the tag of the key `key_uid`, also when no key of that uid can be read; or `all` of the
/// node's, also when they cannot be read. That is for the administrator's key and the organization's
/// emergency account, as nobody can say which rules it lifts: no rule holds either of them. Tags that
/// cannot be read keep everybody else of the organization out.
pub async fn delete_tag_bindings(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    params: PathOf,
    q: Params<DeleteTagsQuery>,
) -> Result<Show<Empty>, ApiError> {
    let of = target(&params)?;
    let DeleteTagsQuery { key_uid, all } = query(q)?;
    let edit = match (key_uid, all) {
        (Some(uid), false) => Some(Edit::TakeOffUid(uid)),
        (None, true) => {
            if by.admin_key().is_none() && !by.is_emergency() {
                return Err(ApiError::KeyOrEmergencyOnly);
            }
            None
        }
        _ => return Err(invalid("give key_uid, or all=true, and not both")),
    };
    change(st, by, &authorized, of, edit).await?;
    Ok(Show(Empty {}))
}

/// The tags that count on `project`, of the organization `org`, by their names, for what is decided by
/// them; and the condition that they are still these: the organization's state key, read first, as
/// every write of a tag, a tag key or a value puts it again. A tag that cannot be named is an error,
/// never left out.
pub(crate) async fn tags_by_name(
    st: &AppState,
    org: &Name,
    project: &Scope,
) -> Result<(BTreeMap<Name, Name>, Condition), ApiError> {
    let root = Scope::Organization { org: org.clone() };
    let above = state_now(st, &root).await?;
    let as_read = as_read(state_key(&root)?, above.map(|(_, at)| at));
    let mut tags = Tags::new();
    for (of, state) in [(&root, above), (project, state_now(st, project).await?)] {
        let stored = st.seam.get(&tags_at(of)?).await?;
        if let Some(((state, _), stored)) = state.zip(stored) {
            let own = decode_tags(state.uid, &stored.value);
            tags.extend(own.map_err(|e| unreadable(&path(of), e))?);
        }
    }
    let mut named = BTreeMap::new();
    if tags.is_empty() {
        return Ok((named, as_read));
    }
    for (at, v) in st.seam.list(&keys_of(org)?, None, usize::MAX).await? {
        let Ok(key) = StoredTagKey::decode(last_segment(&at), &v.value) else {
            continue;
        };
        let value = tags.get(&key.uid);
        if let Some(value) = value.and_then(|uid| key.values.into_iter().find(|v| v.uid == *uid)) {
            tags.remove(&key.uid);
            named.insert(key.name, value.name);
        }
    }
    if !tags.is_empty() {
        return Err(unreadable(&path(project), "it has a tag without a name"));
    }
    Ok((named, as_read))
}

/// That `key` is as it was read.
pub(crate) fn as_read(key: Key, stored: Option<u64>) -> Condition {
    match stored {
        Some(revision) => Condition::Revision { key, revision },
        None => Condition::Absent { key },
    }
}

/// Makes `edit` of the tags of `of`, in the organization that the request was decided on, or takes
/// them all off (`None`); answers the uids of the key and the value that it attached.
///
/// Written on the organization's state key, read before all the rest, which it puts again; and on a
/// project's, which must be active. The record of the key that it names is no condition: whatever
/// writes one puts the organization's state key.
async fn change(
    st: AppState,
    by: Principal,
    authorized: &Authorized,
    of: Node,
    edit: Option<Edit>,
) -> Result<Option<(Uuid, Uuid)>, ApiError> {
    let on = authorized.node()?.clone();
    let within = authorized.within()?;
    in_own_task(async move {
        let mut first = None;
        for failed in 0..CAS_RETRIES {
            if failed > 0 {
                retry_wait(failed).await;
            }
            let at = still_there(&st, &on).await?;
            let mut uid = resolved(&on.of, Some(at.0))?;
            let mut more = Vec::new();
            if let Node::Project { .. } = of {
                let state = state_now(&st, &of).await?;
                uid = resolved(&of, state.map(|(state, _)| state))?;
                more.push(as_read(state_key(&of)?, state.map(|(_, at)| at)));
            }
            // Another project of the name is not the one that was asked about.
            if *first.get_or_insert(uid) != uid {
                return Err(changed(&of));
            }
            let key = tags_at(&of)?;
            let stored = st.seam.get(&key).await?;
            // Whatever writes tags puts the organization's state key too, and would fail this write by
            // it. In case a later writer does not: what it wrote is never overwritten unseen.
            more.push(as_read(key.clone(), stored.as_ref().map(|v| v.revision)));
            let mut made = Made::default();
            let left = match (&edit, stored) {
                (None, None) => return Ok(None),
                (None, Some(_)) => {
                    made.change = "all taken off".to_owned();
                    Tags::new()
                }
                (Some(edit), stored) => {
                    let tags = stored.map(|v| decode_tags(uid, &v.value)).transpose();
                    let tags = tags.map_err(|_| unreadable_tags(&of))?.unwrap_or_default();
                    let mut left = tags.clone();
                    made = edited(&st, &within.by, &of, edit, &mut left).await?;
                    if left == tags {
                        return Ok(made.attached);
                    }
                    left
                }
            };
            let write = if left.is_empty() {
                Operation::Delete { key }
            } else {
                let value = encode_tags(uid, &left, &by.author(), now())?;
                Operation::Put { key, value }
            };
            let object = format!("{}/tagBindings", path(&of));
            let log = |done: &_| log_change(&by, "tags", &object, uid, &made.change, done);
            let done = write_on(&within.by, &on.of, at, more, vec![write], log).await?;
            if done.is_some() {
                return Ok(made.attached);
            }
        }
        Err(changed(&of))
    })
    .await
}

/// What was made of a node's tags.
#[derive(Default)]
struct Made {
    /// The uids of the key and the value.
    attached: Option<(Uuid, Uuid)>,
    /// For the log.
    change: String,
}

/// Makes `edit` of `tags`, which are those of `of`.
async fn edited(
    st: &AppState,
    by: &Authorized,
    of: &Node,
    edit: &Edit,
    tags: &mut Tags,
) -> Result<Made, ApiError> {
    let root = &by.node()?.of;
    let missing =
        |key: &dyn std::fmt::Display| ApiError::NotFound(format!("{}/tagBindings/{key}", path(of)));
    let (attached, change) = match edit {
        Edit::Attach(asked) => {
            let named = Named::of(root, asked.key.clone())?;
            let stored = st.seam.get(&named.stored_at()?).await?;
            let none = |what: String| invalid(format!("there is no {what}"));
            let stored = stored.ok_or_else(|| none(named.path()))?;
            let key = named.read(&stored)?;
            let value = key.values.iter().find(|v| v.name == asked.value);
            let value = value
                .ok_or_else(|| none(named.value_path(&asked.value)))?
                .uid;
            let was = tags.insert(key.uid, value);
            // In the place of another, which it takes off.
            let was = was.filter(|was| *was != value);
            if was.is_some() {
                by.also_now(Permission::IamTagBindingsDelete, root).await?;
            }
            if tags.len() > MAX_TAGS_PER_NODE {
                return Err(ApiError::FailedPrecondition(format!(
                    "{} has {MAX_TAGS_PER_NODE} tags, the most there can be: take one off",
                    path(of)
                )));
            }
            let mut change = format!("attached: {}={} ({value})", asked.key, asked.value);
            if let Some(was) = was {
                let name = key.values.iter().find(|v| v.uid == was).map(|v| &v.name);
                let name = name.map_or("a value that is gone", Name::as_str);
                change += &format!(", in the place of {name} ({was})");
            }
            (Some((key.uid, value)), change)
        }
        Edit::TakeOff(key) => {
            let named = Named::of(root, key.clone())?;
            let stored = st.seam.get(&named.stored_at()?).await?;
            let uid = named.read(&stored.ok_or_else(|| missing(key))?)?.uid;
            tags.remove(&uid).ok_or_else(|| missing(key))?;
            (None, format!("taken off: {key} ({uid})"))
        }
        Edit::TakeOffUid(uid) => {
            tags.remove(uid).ok_or_else(|| missing(uid))?;
            (None, format!("taken off: {uid}"))
        }
    };
    Ok(Made { attached, change })
}

fn unreadable_tags(of: &Node) -> ApiError {
    ApiError::FailedPrecondition(format!(
        "{0} has tags that cannot be read: the organization's emergency account (in \
         `system`, an administrator's key) can take all of them off, with DELETE {0}/tagBindings?all=true",
        path(of)
    ))
}

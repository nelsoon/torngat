//! The delete of a project and of an organization (#555), and of a folder (#559).
//!
//! What is not empty is refused before anything is written, so a refused delete does not disturb a
//! project in use. Then it ends the object first and cleans up after, each step one write
//! conditioned on the state key:
//! 0. **refused while a suspension is on it** (#552): a suspension goes by the name, and must not be left for
//!    a later project of the name. A project's is refused too while a deny rule reads a tag of its
//!    own ([`kept_by_a_rule`]);
//! 1. **mark**: the state key says `deleting`, so nothing is made in the object any more;
//! 2. **empty**: what is in it is read. While the state key stays at the mark's revision, there can
//!    only be less of it, so this look is the proof, not the one before the mark;
//! 3. **put back** when something came between: the object is active again, and the answer names
//!    what remains, or the suspension; or **end**, on the mark's revision and while no suspension is on it:
//!    the object is gone, and a project's name free. An organization's state key says `gone` for
//!    ever, so its name never is. A project is ended by the controller program, with its key
//!    ([`end`]); its refusal puts the project back too, and an answer that was lost does not: the
//!    project may be gone. A folder's end takes it out of the organization's tree too;
//! 4. **clear**: what no longer belongs to anyone (role bindings, request records, operations, an
//!    organization's identity providers and custom roles) is removed, in pages. Nothing is removed before the
//!    end, so an object put back has everything it had.
//!
//! The mark is proved ([`crate::auth::proof`]). What follows it is not, also when an earlier delete
//! made it and this one goes on: the mark was made by someone who proved the right to it, and what
//! follows ends the object if it is empty or puts it back if not, whoever sends the delete again.
//! That one is decided at the gate alone. A project's end is made by the controller program ([`end`]),
//! which cannot carry this one's proof, and a new mark to carry it would stop an end still being made.
//!
//! The removal of a role binding on a project puts its state key again as it is, also while that
//! says `deleting` ([`crate::role_bindings`]): the delete then goes on from step 2, at the new
//! revision.
//!
//! A delete cut between two steps is sent again: one left `deleting` goes on from step 2, or puts a
//! project back when a deny rule reads a tag of it by then, as nothing is destroyed before the end;
//! where the object is gone, the clear goes on. A create of a project or a folder clears first too
//! ([`clear_before_create`]). Nothing deletes in the background, and no delete removes a resource.

use std::collections::BTreeSet;
use std::time::Duration;

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use tokio::time::Instant;
use torngat_api::iam::Node;
use torngat_api::operation::Operation as LongRunning;
use torngat_api::tenancy::{State as Life, StateKey};
use torngat_api::view::Deleted;
use torngat_api::{Etag, Name, Scope};
use torngat_iam::{DenyRule, NamedTag, Tags, decode_tags};
use torngat_seam::OpError;
use torngat_store::{Condition, Key, MAX_OPERATIONS, Operation, Prefix, StoreError, Versioned};
use uuid::Uuid;

use super::{
    changed, changed_text, empty, folders, in_folder, log_write, organization, path, record_key,
    refuse_for_the_platform_s, scope_of, state_key, state_now, unreadable, write_at,
};
use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{in_own_task, last_segment, now, project_scope, query};
use crate::load::given_on;
use crate::pages::DEFAULT_PAGE;
use crate::platform::organizations::CreateRequest;
use crate::revision::check_etag;
use crate::tag_bindings::as_read;
use crate::tags::tags_at;
use crate::{ApiError, AppState, deny_rules};

/// Where what is in a project is stored, under the project's path, in the order in which a delete
/// reads it. The owners of volumes come first: the scheduler makes a volume only on its owner's
/// record as read, so once no owner is found, none is made after the volumes are read.
const PROJECT_KEYSPACES: [&str; 4] = ["compute", "images", "storage", "network"];

/// Where what an object leaves is stored: the keyspace, and what is there before the object's path.
/// It keeps no object from being deleted, and goes after it, in this order: [`clear`]. A row is for
/// organizations and projects alike.
const LEFT: [(&str, &str); 4] = [
    ("ops", "imagerequests"),
    ("ops", "requests"),
    ("ops", "volumerequests"),
    ("ops", OPERATIONS),
];
const OPERATIONS: &str = "operations";
const RESUMED: &str = "ended";

/// What `iam` holds of `of`, and the entries of folders' lists that are of no project any more
/// ([`in_folder`]), each with what is there before the object's path. Of a project the role bindings on it
/// and its tags; of a folder the role bindings on it; of an organization everything: its identity
/// providers, the role bindings on it and in it, the names of its deleted providers, and its super
/// admin with the code. And of a project and an organization, of a keyspace of their own, the limits of
/// the quota. It keeps no object from being deleted, and goes after it, before the rows of [`LEFT`].
/// Written out for the scan of what the API touches (`crates/torngatd/tests/store_sides.rs`).
fn access_of(of: &Node) -> Result<Vec<(Prefix, &'static str)>, ApiError> {
    let org = match of {
        Node::Organization { org } => org,
        Node::Folder { org, folder } => {
            let entries = in_folder::entries(org, Some(folder))?;
            return Ok(vec![(given_on(of, "bindings")?, ""), (entries, "")]);
        }
        Node::Project { org, project } => {
            let limits = Prefix::new("quotas", ["projects", org.as_str(), project.as_str()]);
            let limits = limits.map_err(|e| ApiError::Internal(e.to_string()))?;
            // The tags are one record, whose key is the prefix itself; so are the limits.
            let (roles, tags) = (given_on(of, "bindings")?, given_on(of, "tags")?);
            return Ok(vec![(roles, ""), (tags, ""), (limits, "quota")]);
        }
        Node::Platform {} => {
            return Ok(vec![
                (given_on(of, "bindings")?, ""),
                (given_on(of, "tags")?, ""),
            ]);
        }
    };
    let entries = (in_folder::entries(org, None)?, "");
    let org = org.as_str();
    let kept = Prefix::new("iam", ["orgs", org]).map(|p| (p, ""));
    let gone = Prefix::new("iam", ["gone", "orgs", org]).map(|p| (p, "gone"));
    let code = Prefix::new("iam", ["emergency", "orgs", org]).map(|p| (p, "emergency"));
    let limits = Prefix::new("quotas", ["orgs", org]).map(|p| (p, "quota"));
    let all = [kept, gone, code, limits]
        .into_iter()
        .collect::<Result<_, _>>();
    let mut all: Vec<_> = all.map_err(|e| ApiError::Internal(e.to_string()))?;
    all.push(entries);
    Ok(all)
}

/// The suspensions on `org` and on its projects that were resumed. They go with the organization, as the
/// operator's notes are in them.
fn lifted_of(org: &Name) -> Result<Prefix, ApiError> {
    torngat_seam::holds::ended_of(org, None).map_err(|e| ApiError::Internal(e.to_string()))
}

/// How long a delete clears, looked at between pages. What is left then goes with the next delete
/// or create of the name.
const CLEAR_TIME: Duration = Duration::from_secs(10);
/// What a delete says when it stopped before all was cleared.
const UNFINISHED: &str = "deleted, but what it left is not all removed yet: send the same delete \
    again to go on, until it answers 404";
/// Most pages that a create clears before it answers "retry".
const CREATE_PAGES: usize = 64;

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct DeleteTenancyQuery {
    uid: Option<Uuid>,
    etag: Option<String>,
}

/// `DELETE` of a project. It must name the uid: the name may be another project's by the time a
/// delete is sent again.
pub async fn delete_project(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, p)): Path<(String, String)>,
    q: Params<DeleteTenancyQuery>,
) -> Result<Show<Deleted>, ApiError> {
    let of = Node::from(&project_scope(&org, &p)?);
    delete_named(st, by, of, "project", q).await
}

/// The delete of `of`, a `kind` of object whose name another can have later.
pub(super) async fn delete_named(
    st: AppState,
    by: Authorized,
    of: Node,
    kind: &str,
    q: Params<DeleteTenancyQuery>,
) -> Result<Show<Deleted>, ApiError> {
    let q = query(q)?;
    if q.uid.is_none() {
        return Err(invalid(format!(
            "uid: the delete of a {kind} names its metadata.uid, as another {kind} can have its \
             name later"
        )));
    }
    let done = in_own_task(async move { delete(&st, &by, &of, q).await }).await;
    done.map(Show)
}

/// The state key of the object to delete, active or already `deleting`, and its revision. One that
/// is gone is `NOT_FOUND`, once what it left is cleared ([`ApiError::NotCleared`] until then);
/// another object of the name is `ABORTED`.
async fn to_delete(
    st: &AppState,
    of: &Node,
    uid: Option<Uuid>,
) -> Result<(StateKey, u64), ApiError> {
    let gone = match state_now(st, of).await? {
        // Resources without a project, from before projects were objects: their records are theirs.
        None if !matches!(of, Node::Folder { .. })
            && !what_is_in(st, of, Look::First).await?.is_empty() =>
        {
            return Err(ApiError::NotFound(path(of)));
        }
        None => None,
        Some((state, at)) => match state.state {
            Life::Gone(_) => Some((state.uid, at)),
            _ if uid.is_some_and(|uid| uid != state.uid) => {
                let why = format!("{} has another uid: it is not the one to delete", path(of));
                return Err(ApiError::Aborted(why));
            }
            _ => return Ok((state, at)),
        },
    };
    Err(if clear_after_end(st, of, gone).await {
        ApiError::NotFound(path(of))
    } else {
        ApiError::NotCleared(path(of))
    })
}

/// The delete of `of`, a project, a folder or an organization, as `asked`.
pub(crate) async fn delete(
    st: &AppState,
    by: &Authorized,
    of: &Node,
    asked: DeleteTenancyQuery,
) -> Result<Deleted, ApiError> {
    if let Node::Organization { org } = of {
        refuse_for_the_platform_s(org, "it cannot be deleted")?;
    }
    let etag = asked.etag.map(Etag);
    let mut last = changed(of);
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (state, at) = to_delete(st, of, asked.uid).await?;
        let uid = state.uid;
        let as_asked = match &etag {
            Some(etag) => match record_at(st, of, etag).await? {
                Some(as_asked) => Some(as_asked),
                // Both go in one write: another delete ended it since the state key was read.
                None if state_now(st, of).await?.is_none_or(|(_, now)| now != at) => continue,
                None => return Err(unreadable(&path(of), "it has a state and no record")),
            },
            None => None,
        };
        let (org_as_read, kept) = kept_by_a_rule(st, of, uid).await?;
        let (mark, marked) = if state.state == Life::Active {
            if is_suspended(st, of).await? {
                // Unless the suspension is of another object, which got the name since.
                to_delete(st, of, Some(uid)).await?;
                return Err(suspended(of));
            }
            let left = what_is_in(st, of, Look::First).await?;
            if !left.is_empty() {
                // Unless it is in another object, which got the name since.
                to_delete(st, of, Some(uid)).await?;
                return Err(not_empty(of, &left));
            }
            if let Some(why) = &kept {
                return Err(ApiError::FailedPrecondition(why.clone()));
            }
            let mark = Life::Deleting(now());
            let put = vec![state_as(of, uid, mark)?];
            let more = as_asked.into_iter().chain(org_as_read);
            let done = write_at(by, of, Some(at), more, put).await?;
            log_write(by.principal(), of, uid, "marked for deletion", &done);
            match done {
                Err(StoreError::ConditionFailed { .. }) => continue,
                done => (mark, done?),
            }
        } else {
            (state.state, at)
        };
        // What follows only ends what the mark began, or takes it off. The right to that was proved
        // when the mark was made, also where an earlier delete made it.
        let by = by.finishing();
        // Of an earlier delete's mark. Nothing is lost yet: what destroys the project's key takes its
        // state key away in the same write, and this is on that key as it was read.
        if let Some(why) = kept {
            if put_back(st, &by, of, (uid, mark), marked, RULED).await? {
                return Err(ApiError::FailedPrecondition(why));
            }
            continue;
        }
        let left = match what_is_in(st, of, Look::Last).await {
            Err(e @ ApiError::ProjectUnreadable(_)) => {
                if put_back(st, &by, of, (uid, mark), marked, NOT_EMPTY).await? {
                    return Err(e);
                }
                continue;
            }
            left => left?,
        };
        if !left.is_empty() {
            if put_back(st, &by, of, (uid, mark), marked, NOT_EMPTY).await? {
                return Err(not_empty(of, &left));
            }
            continue;
        }
        let done = match end(st, &by, of, uid, marked).await? {
            Ok(gone_at) => Ok(gone_at),
            Err(OpError::Store(e)) => Err(e),
            Err(OpError::Refused(why)) => {
                if put_back(st, &by, of, (uid, mark), marked, REFUSED).await? {
                    return Err(ApiError::FailedPrecondition(why));
                }
                last = ApiError::FailedPrecondition(why);
                continue;
            }
            Err(OpError::NotFound(why) | OpError::Conflict(why)) => {
                let (now, _) = to_delete(st, of, Some(uid)).await?;
                if now.state != mark {
                    // Another delete ended it, or found something in it and put it back.
                    return Err(ApiError::Aborted(why));
                }
                if is_suspended(st, of).await?
                    && put_back(st, &by, of, (uid, mark), marked, SUSPENDED).await?
                {
                    return Err(suspended(of));
                }
                // The suspension that refused the write is resumed since, a role binding was removed, or
                // another end runs.
                last = ApiError::Aborted(why);
                continue;
            }
            Err(e) => return Err(e.into()),
        };
        log_write(by.principal(), of, uid, "deleted", &done);
        let gone = done?.map(|at| (uid, at));
        let cleared = clear_after_end(st, of, gone).await;
        let cleanup = (!cleared).then(|| UNFINISHED.to_owned());
        return Ok(Deleted { cleanup });
    }
    Err(last)
}

/// Why the project `of`, of `uid`, is kept, if it is: a tag of its own is named in the condition of a
/// deny rule on it or on its organization (#559, Q746). Made again under its name it would not have the
/// tag, and the rule could pass it over. Tags that it has from its organization do not count, as it
/// would have them again. A rule that cannot be read may name a tag.
///
/// With it, that the organization's state key is as it was before the tags and the rules were read:
/// whatever writes one of them puts that key again. The mark is made on it, so one written between
/// this and the mark is seen. A rule made after the mark does not stop that delete.
async fn kept_by_a_rule(
    st: &AppState,
    of: &Node,
    uid: Uuid,
) -> Result<(Option<Condition>, Option<String>), ApiError> {
    let Node::Project { org, .. } = of else {
        return Ok((None, None));
    };
    let root = organization(org.as_str())?;
    let at = state_now(st, &root).await?.map(|(_, at)| at);
    let why = its_tag_is_read(st, of, org, uid).await?;
    Ok((Some(as_read(state_key(&root)?, at)), why))
}

/// The reads of [`kept_by_a_rule`] after the organization's state key.
async fn its_tag_is_read(
    st: &AppState,
    of: &Node,
    org: &Name,
    uid: Uuid,
) -> Result<Option<String>, ApiError> {
    let Some(stored) = st.seam.get(&tags_at(of)?).await? else {
        return Ok(None);
    };
    // `None`: they cannot be read.
    let tags = decode_tags(uid, &stored.value).ok();
    if tags.as_ref().is_some_and(Tags::is_empty) {
        return Ok(None);
    }
    let rules = match deny_rules::all_of(st, org).await? {
        Ok(rules) => rules,
        Err(why) => return Ok(Some(why)),
    };
    let is_over = |r: &&DenyRule| match &r.record().node {
        Node::Project { .. } => r.record().node_uid == uid,
        _ => true,
    };
    let read = rules.iter().filter(is_over).filter_map(DenyRule::formula);
    let read = read.flat_map(|f| &f.tags);
    let is_its_own = |t: &&NamedTag| (tags.as_ref()).is_none_or(|own| own.contains_key(&t.key_uid));
    let read: BTreeSet<_> = read.filter(is_its_own).map(|t| t.key.to_string()).collect();
    if read.is_empty() {
        return Ok(None);
    }
    let (what, read) = (path(of), Vec::from_iter(read).join(", "));
    Ok(Some(match tags {
        Some(_) => format!("{what} has tags that deny rules read, take them off first: {read}"),
        None => format!(
            "{what} has tags that cannot be read, and deny rules read tags: the organization's \
             super admin (in `system`, an administrator's key) can take all of them off, with \
             DELETE {what}/tagBindings?all=true"
        ),
    }))
}

/// The key of the suspension on `of` itself.
pub(crate) fn suspension_key(of: &Scope) -> Result<Key, ApiError> {
    let key = torngat_seam::holds::key_of(of)
        .ok_or_else(|| ApiError::Internal("the platform has no suspension".into()))?;
    key.map_err(|e| ApiError::Internal(e.to_string()))
}

/// Whether a suspension is on `of` itself, whatever its record holds. Its organization's does not hold
/// a project's delete back: it is of the organization, and no later project gets it from this one.
async fn is_suspended(st: &AppState, of: &Node) -> Result<bool, ApiError> {
    let Some(of) = of.scope() else {
        return Ok(false);
    };
    Ok(st.seam.get(&suspension_key(&of)?).await?.is_some())
}

/// Whether a suspension keeps the instances in `of` stopped: its own, or a project's organization's.
pub(crate) async fn is_stopped(st: &AppState, of: &Scope) -> Result<bool, ApiError> {
    let over = torngat_seam::holds::keys_over(of);
    for key in over.map_err(|e| ApiError::Internal(e.to_string()))? {
        let suspension = st.seam.get(&key).await?;
        if suspension.is_some_and(|v| torngat_seam::holds::terms_in(&v.value).stops()) {
            return Ok(true);
        }
    }
    Ok(false)
}

fn suspended(of: &Node) -> ApiError {
    let why = format!("{} is suspended by the platform's operator", path(of));
    ApiError::FailedPrecondition(why)
}

fn not_empty(of: &Node, left: &[String]) -> ApiError {
    let (what, left) = (path(of), left.join(", "));
    let why = format!("{what} is not empty, delete what is in it first: {left}");
    ApiError::FailedPrecondition(why)
}

/// The write that makes `state` the state of `of`, whose object has `uid`.
pub(crate) fn state_as(of: impl Into<Node>, uid: Uuid, state: Life) -> Result<Operation, ApiError> {
    let value = StateKey { uid, state }.encode()?;
    let key = state_key(of)?;
    Ok(Operation::Put { key, value })
}

/// What [`put_back`] is logged with, by its reason.
const NOT_EMPTY: &str = "active again, as it is not empty";
const SUSPENDED: &str = "active again, as it is suspended";
const REFUSED: &str = "active again, as its end was refused";
const RULED: &str = "active again, as a deny rule reads a tag of it, or could";

/// Makes `of` active again, on the condition that its state key is still at `marked`: it was not
/// empty after its mark, a suspension is on it, a deny rule reads a tag of it, or its end was refused.
/// Done also when another delete put it back or marked it again since; one that ended it, or that the
/// name has another object, is [`to_delete`]'s error. Not done (`false`) when it still has this very
/// `mark`, at another revision: a role binding on it was removed.
async fn put_back(
    st: &AppState,
    by: &Authorized,
    of: &Node,
    (uid, mark): (Uuid, Life),
    marked: u64,
    why: &'static str,
) -> Result<bool, ApiError> {
    let active = vec![state_as(of, uid, Life::Active)?];
    let done = write_at(by, of, Some(marked), None, active).await?;
    log_write(by.principal(), of, uid, why, &done);
    match done {
        Err(StoreError::ConditionFailed { .. }) => {
            let (now, _) = to_delete(st, of, Some(uid)).await?;
            Ok(now.state != mark)
        }
        done => Ok(done.map(|_| true)?),
    }
}

/// The condition that the record of `of` is still the one whose etag the request sent. `None`:
/// there is no record.
async fn record_at(st: &AppState, of: &Node, sent: &Etag) -> Result<Option<Condition>, ApiError> {
    let key = record_key(of)?;
    let Some(record) = st.seam.get(&key).await? else {
        return Ok(None);
    };
    check_etag(st.cluster, Some(sent), &record)?;
    let revision = record.revision;
    Ok(Some(Condition::Revision { key, revision }))
}

/// When a delete looks for what is in an object: the projects of a folder are looked for in all the records
/// of the organization once only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Look {
    /// Before anything is written: what is found refuses the delete, and nothing found proves nothing yet.
    First,
    /// Under the mark: what is not found now is not there.
    Last,
}

/// The collections in `of` that are not empty, by their path in it (`volumes`). Of an organization
/// its own; when it has none, those of projects that are only names (from before #555). Of a folder the
/// folders and projects directly in it.
async fn what_is_in(st: &AppState, of: &Node, look: Look) -> Result<Vec<String>, ApiError> {
    let collection = |key: &Key| {
        let segs: Vec<&str> = key.as_str().split('/').collect();
        // Without the keyspace, the path of `of`, and the object's name.
        let collection = segs.get(1 + of.segments().len()..segs.len() - 1);
        collection.unwrap_or_default().join("/")
    };
    match of {
        Node::Folder { org, folder } => return folders::what_is_in(st, org, folder, look).await,
        Node::Organization { org } => {
            if let Some(key) = empty::an_object_of(st, org).await? {
                return Ok(vec![collection(&key)]);
            }
        }
        Node::Project { .. } | Node::Platform {} => {}
    }
    let mut left = Vec::new();
    for keyspace in PROJECT_KEYSPACES {
        let prefix = under(keyspace, of.segments())?;
        if let Some((key, _)) = st.seam.list(&prefix, None, 1).await?.first() {
            left.push(collection(key));
        }
    }
    Ok(left)
}

fn under(keyspace: &str, segs: Vec<&str>) -> Result<Prefix, ApiError> {
    Prefix::new(keyspace, segs).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The last write of a delete: `of`, whose object has `uid`, is gone, on the condition that its
/// state key is still at `marked` and that no suspension is on it. An organization's is the revision of
/// its `gone` state key.
///
/// A project's is the controller program's `Project.End`, which destroys the project's key in the
/// same write, on its own checks. It is refused ([`OpError::Refused`]: nothing was written) while a
/// disk of the project still has its key, or a suspension is on the project. A folder's is
/// [`folders::end`]: it has no key, and no suspension is on one.
pub(super) async fn end(
    st: &AppState,
    by: &Authorized,
    of: &Node,
    uid: Uuid,
    marked: u64,
) -> Result<Result<Option<u64>, OpError>, ApiError> {
    if let Node::Folder { org, folder } = of {
        return folders::end(st, by, of, (org, folder), marked).await;
    }
    let scope = scope_of(of)?;
    if !matches!(of, Node::Organization { .. }) {
        let ended = st.seam.end_project(&scope, uid, marked).await;
        return Ok(ended.map(|()| None));
    }
    let record = record_key(of)?;
    let gone = state_as(of, uid, Life::Gone(now()))?;
    let writes = vec![Operation::Delete { key: record }, gone];
    let unsuspended = Condition::Absent {
        key: suspension_key(&scope)?,
    };
    let done = write_at(by, of, Some(marked), Some(unsuspended), writes).await?;
    Ok(done.map(Some).map_err(|e| match e {
        StoreError::ConditionFailed { .. } => OpError::Conflict(changed_text(of)),
        e => e.into(),
    }))
}

// ---------- what a deleted object left ----------

/// [`clear`] for a delete, whose object is gone whatever comes of it: whether nothing is left.
async fn clear_after_end(st: &AppState, of: &Node, gone: Option<(Uuid, u64)>) -> bool {
    let until = Instant::now() + CLEAR_TIME;
    let object = path(of);
    let done = clear(st, of, gone, || Instant::now() < until).await;
    match &done {
        Ok(true) => {}
        Ok(false) => tracing::info!(%object,
            "what a deleted object left is not all removed yet: its delete sent again goes on"),
        Err(e) => tracing::warn!(%object, error = %e,
            "what a deleted object left was not all removed: its delete sent again goes on"),
    }
    done.unwrap_or(false)
}

/// Removes what an earlier project or folder left under the name `of`, for a create that finds the name
/// free, so that the new one starts with nothing.
pub(super) async fn clear_before_create(st: &AppState, of: &Node) -> Result<(), ApiError> {
    // A name in use is the create's own refusal.
    if state_now(st, of).await?.is_some() {
        return Ok(());
    }
    let mut pages = 0..CREATE_PAGES;
    if clear(st, of, None, || pages.next().is_some()).await? {
        Ok(())
    } else {
        Err(ApiError::NotCleared(path(of)))
    }
}

/// Removes what `of` left, now that it is gone: `gone` is an organization's uid and the revision of
/// its `gone` state key, `None` for a project or a folder. The record with an organization's texts goes
/// first, then what `iam` holds ([`access_of`]), an organization's resumed suspensions ([`lifted_of`]), then the
/// rows of [`LEFT`]: by key, whether it decodes or not, in pages of one transaction, before each of
/// which `more` is asked. Each page is of one object ([`owner_of`]), on the condition that it is
/// gone: a project or a folder, that there is none of the name (once there is one, the page removes
/// nothing), and an organization, that its state key is at `gone`'s revision. Whether nothing is left to remove.
async fn clear(
    st: &AppState,
    of: &Node,
    gone: Option<(Uuid, u64)>,
    mut more: impl FnMut() -> bool,
) -> Result<bool, ApiError> {
    if let Some((uid, at)) = gone {
        clear_request(st, of, uid, at).await?;
    }
    let mut left = access_of(of)?;
    if let Node::Organization { org } = of {
        left.push((lifted_of(org)?, RESUMED));
    }
    // Nothing is made in a folder that has an operation.
    let rows = LEFT.iter().filter(|_| !matches!(of, Node::Folder { .. }));
    for (keyspace, family) in rows {
        let prefix = under(keyspace, [vec![*family], of.segments()].concat())?;
        left.push((prefix, family));
    }
    for (prefix, family) in left {
        let mut after = None;
        // With a resumed suspension goes its note.
        let most = MAX_OPERATIONS / if family == RESUMED { 2 } else { 1 };
        loop {
            let rows = st.seam.list(&prefix, after.as_ref(), most).await?;
            let Some((first, _)) = rows.first() else {
                break;
            };
            let owner = owner_of(first, family)?;
            let mut page = Vec::new();
            for (key, v) in rows {
                if owner_of(&key, family)? != owner {
                    break;
                }
                after = Some(key.clone());
                if family == RESUMED {
                    let note = torngat_seam::holds::note_key(last_segment(&key));
                    let key = note.map_err(|e| ApiError::Internal(e.to_string()))?;
                    page.push(Operation::Delete { key });
                }
                if !(family == OPERATIONS && is_waited_for(&v)) {
                    page.push(Operation::Delete { key });
                }
            }
            if page.is_empty() {
                continue;
            }
            if !more() {
                return Ok(false);
            }
            let at = match owner {
                Node::Organization { .. } => gone.map(|(_, at)| at),
                _ => None,
            };
            match write_at(&st.seam, &owner, at, None, page).await? {
                Ok(_) => {}
                Err(StoreError::ConditionFailed { .. }) => return Ok(true),
                Err(e) => return Err(e.into()),
            }
        }
    }
    Ok(true)
}

/// Whose what is stored at `key` is, a row's key: `<keyspace>/<family>/<the object's path>/...`
/// (without the family when it is empty), with the path of a project or a folder, or of an organization
/// for what is directly under it.
fn owner_of(key: &Key, family: &str) -> Result<Node, ApiError> {
    let segs: Vec<&str> = key.as_str().split('/').skip(1).collect();
    let segs = segs.strip_prefix(&[family]).unwrap_or(&segs);
    let owner = match segs {
        ["orgs", org, "folders", folder, _, ..] => return folders::folder_of(org, folder),
        // An entry of the folder's list, whoever clears it.
        ["orgs", org, "infolder", folder, _] => return folders::folder_of(org, folder),
        ["orgs", org, "projects", project, _, ..] => project_scope(org, project),
        ["orgs", org, _, ..] => organization(org),
        // One record for each, at the organization's own path.
        ["orgs", org] if ["emergency", "quota"].contains(&family) => organization(org),
        ["projects", org, project] if family == "quota" => project_scope(org, project),
        _ => Err(ApiError::Internal(
            "a key of no organization in a deleted object's rows".into(),
        )),
    };
    Ok((&owner?).into())
}

/// Whether the operation is of a resource from before projects were objects (#555), which is still
/// there: a project may be made over it, and its end is still to be written.
fn is_waited_for(v: &Versioned) -> bool {
    serde_json::from_slice::<LongRunning>(&v.value)
        .is_ok_and(|op| !op.done && op.project_uid.is_none())
}

/// Removes the record of the request id that made the organization `of`, which holds the texts it was
/// made with. Its key does not say whose it is, so all are read; one that does not decode is left.
async fn clear_request(st: &AppState, of: &Node, uid: Uuid, at: u64) -> Result<(), ApiError> {
    let prefix = under("tenancy", vec!["requests", "organizations"])?;
    let mut after = None;
    loop {
        let rows = st.seam.list(&prefix, after.as_ref(), DEFAULT_PAGE).await?;
        let Some((last, _)) = rows.last() else {
            return Ok(());
        };
        after = Some(last.clone());
        for (key, v) in rows {
            match CreateRequest::decode(&v.value) {
                Ok(made) if made.uid == uid => {
                    let record = vec![Operation::Delete { key }];
                    write_at(&st.seam, of, Some(at), None, record).await??;
                    return Ok(());
                }
                Ok(_) => {}
                Err(e) => tracing::warn!(
                    request = last_segment(&key),
                    error = e,
                    "left: it cannot be told which organization's it is"
                ),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use std::collections::BTreeSet;

    use super::*;

    /// Every keyspace that the serving program or a side of the API writes (#571), but the platform's,
    /// says what a project's delete does with it: what is there keeps the project from being deleted,
    /// or goes with it (`ops`: [`LEFT`], and the role bindings in `iam/orgs` and the limits in
    /// `quotas/projects`: [`access_of`]), or is the project itself (`tenancy`), or is of organizations
    /// alone (`iam/gone/orgs`, `quotas/orgs`). In `holds`, a suspension keeps a project from being
    /// deleted, and those resumed go with the organization ([`lifted_of`]). A new one fails here.
    #[test]
    fn every_serving_keyspace_says_whether_it_holds_project_content() {
        use torngat_seam::{PLATFORM_WRITES, SERVING_WRITES, TENANT_WRITES};
        let lists = [&SERVING_WRITES, &TENANT_WRITES, &PLATFORM_WRITES];
        let written = lists
            .into_iter()
            .flat_map(|list| list.allowed.iter().copied());
        let written: BTreeSet<_> = written.filter(|k| !k.starts_with("platform/")).collect();
        // The operators' own (#557).
        let platform = [
            "iam/emergency/orgs",
            "iam/gone/platform",
            "iam/platform/providerchange",
            "iam/platform/providers",
            "iam/platform/state",
        ];
        let others = [
            "holds/ended",
            "holds/orgs",
            "iam/gone/orgs",
            "iam/orgs",
            "ops",
            "quotas/orgs",
            "quotas/projects",
            "tenancy",
        ];
        let known = PROJECT_KEYSPACES.into_iter().chain(others).chain(platform);
        let known: BTreeSet<_> = known.collect();
        // A list names a part of one (`compute/orgs`), never more than one.
        let of = |k: &str| {
            let under = |of: &&str| k == *of || k.starts_with(&format!("{of}/"));
            known
                .iter()
                .copied()
                .find(under)
                .unwrap_or_else(|| panic!("{k}: unknown"))
        };
        assert_eq!(written.into_iter().map(of).collect::<BTreeSet<_>>(), known);
    }
}

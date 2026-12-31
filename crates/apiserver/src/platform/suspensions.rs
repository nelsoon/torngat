//! The operator suspends an organization or a project, changes the suspension and resumes it (#552 R3-12):
//! `/v1/platform/suspensions`. What a suspension is, and its records: [`torngat_seam::holds`].
//!
//! A suspension is written on the condition that the organization or project is the one that was read and
//! is active, and writes its state key again, as it is: a delete that read it
//! before does not get its mark. What is being deleted is not suspended: it is empty but for a race,
//! and the delete that meets a suspension puts it back ([`crate::tenancy::delete`]).
//!
//! A change of what a suspension says is written the same way, on the condition that its record is the one
//! that was read. So a delete let in while deletes were allowed is decided again when they are not
//! any more, and is not written. A change of the level reaches the scheduler and the nodes as a suspension
//! and a resume do, by the record itself.
//!
//! A resume removes the record that was read, whatever it holds and whatever became of what it suspended:
//! nothing may stay suspended for ever because a record is damaged, or names an object that is gone.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use axum::extract::{Path, State};
use axum::{Extension, Json};
use serde::Deserialize;
use torngat_api::compute::{Instance, InstancePhase};
use torngat_api::suspension::{
    self as api, ChangeSuspension, MAX_CHANGES, NewSuspension, ResumeRequest, ResumeSuspensionOf,
    SuspendedInstances, Suspension, SuspensionDeletes, SuspensionError, SuspensionLevel,
};
use torngat_api::tenancy::State as Life;
use torngat_api::{Name, Scope};
use torngat_iam::Principal;
use torngat_seam::holds::{
    self, Change, Deletes, Hold, Level, MAX_SUSPENSIONS, Note, Resumed, Terms, VERSION,
};
use torngat_store::{Condition, Key, KeyError, Operation, Prefix, StoreError, Versioned};
use uuid::Uuid;

use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::handlers::{ListResponse, body, in_own_task, name, now, query};
use crate::merge::{Flat, Only};
use crate::platform::node_records::read_together;
use crate::revision::check_etag;
use crate::routes::Target;
use crate::suspensions::{find_row, page, read, shown};
use crate::tenancy::delete::{state_as, suspension_key};
use crate::tenancy::{
    Body, changed, changed_nothing, path, resolved, state_key, state_now, write_at,
};
use crate::{ApiError, AppState};

impl From<SuspensionError> for ApiError {
    fn from(e: SuspensionError) -> Self {
        invalid(e)
    }
}

fn internal(e: KeyError) -> ApiError {
    ApiError::Internal(e.to_string())
}

fn scope(org: Name, project: Option<Name>) -> Scope {
    match project {
        None => Scope::Organization { org },
        Some(project) => Scope::Project { org, project },
    }
}

/// Who a record says made or resumed the suspension.
fn who(by: &Principal) -> String {
    match by {
        Principal::AdminKey { name, .. } => format!("admin:{name}"),
        Principal::Support { .. } | Principal::ServiceAccount { .. } | Principal::User(_) => {
            by.author()
        }
    }
}

// ---------- the log ----------

/// The field `event` of every line of a suspension, of a change of it and of a resume, for an alert on it.
const EVENT: &str = "operator_suspension";

/// The level and the deletes that `t` says, for the log.
fn words(t: Terms) -> (&'static str, &'static str) {
    let deletes = match t.deletes {
        Deletes::Refused => "refused",
        Deletes::Allowed => "allowed",
    };
    (t.level.name(), deletes)
}

/// Logs a suspension of `of`, its change or its resume (`change`), as [`crate::tenancy::log_change`] does
/// a write, but always as a warning: each is rare, and somebody should look. `hold`: its record,
/// with what it says now, if it can be read; `from`: what it said before a change. Never a reason or
/// a note.
fn log(
    by: &Principal,
    of: &Scope,
    hold: Option<&Hold>,
    from: Option<Terms>,
    change: &str,
    done: &Result<u64, StoreError>,
) {
    let (object, by_name) = (path(of), by.name());
    let uid = hold.map_or_else(|| "unreadable".to_owned(), |h| h.uid.to_string());
    let (level, deletes) = words(hold.map_or(Terms::UNREADABLE, Hold::terms));
    let (from_level, from_deletes) = from.map(words).unzip();
    let known = match done {
        Ok(_) => "",
        Err(e) if changed_nothing(e) => return,
        Err(_) => "not known to be ",
    };
    tracing::warn!(event = EVENT, %object, %uid, level, deletes, from_level, from_deletes, %by_name,
        "suspension {known}{change}");
}

// ---------- the reads ----------

#[derive(Debug, Default, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "describe", schemars(inline))]
#[serde(rename_all = "snake_case")]
enum Which {
    #[default]
    InForce,
    Resumed,
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct SuspensionsQuery {
    page_size: Option<usize>,
    page_token: Option<String>,
    org: Option<String>,
    /// Of `org`.
    project: Option<String>,
    #[serde(default)]
    state: Which,
}

/// The suspensions in force, or those that were lifted: all, those of an organization and its projects,
/// or a project's.
pub async fn list_suspensions(
    State(st): State<AppState>,
    q: Params<SuspensionsQuery>,
) -> Result<Json<ListResponse<Suspension>>, ApiError> {
    let q = query(q)?;
    let named = |kind, n: &Option<String>| n.as_deref().map(|n| name(kind, n)).transpose();
    let org = named("organization", &q.org)?;
    let project = named("project", &q.project)?;
    if org.is_none() && project.is_some() {
        return Err(invalid("project: give its org too"));
    }
    let prefix = match (q.state, org) {
        (Which::InForce, None) => holds::prefix(),
        (Which::InForce, Some(org)) => Ok(Prefix::from(&suspension_key(&scope(org, project))?)),
        (Which::Resumed, None) => holds::ended_prefix(),
        (Which::Resumed, Some(org)) => holds::ended_of(&org, project.as_ref()),
    }
    .map_err(internal)?;
    let mut found = page(&st, &prefix, q.page_size, q.page_token.as_deref()).await?;
    let keys: Vec<_> = found.items().iter().map(|f| note_key(f.uid)).collect();
    let keys = keys.into_iter().collect::<Result<Vec<_>, _>>()?;
    let mut notes = BTreeMap::new();
    let all = holds::notes_prefix().map_err(internal)?;
    read_together(
        &st,
        &all,
        keys.iter().flatten().cloned().collect(),
        &mut notes,
    )
    .await?;
    for (f, key) in found.items_mut().iter_mut().zip(keys) {
        f.note = key.and_then(|k| note_in(&k, notes.get(&k)?));
    }
    Ok(Json(found.page()))
}

/// The key of the note on the suspension `uid`; one whose record cannot be read has none.
fn note_key(uid: Option<Uuid>) -> Result<Option<Key>, ApiError> {
    let key = uid.map(|u| holds::note_key(&u.to_string()));
    key.transpose().map_err(internal)
}

/// The operator's note on the suspension `uid`, if there is one.
async fn note_of(st: &AppState, uid: Option<Uuid>) -> Result<Option<String>, ApiError> {
    let Some(key) = note_key(uid)? else {
        return Ok(None);
    };
    let v = st.seam.get(&key).await?;
    Ok(v.and_then(|v| note_in(&key, &v)))
}

/// The note stored at `key`. One that cannot be read is in the log and is none: it holds nothing
/// back.
fn note_in(key: &Key, v: &Versioned) -> Option<String> {
    let note = Note::decode(&v.value).inspect_err(|e| {
        tracing::error!(key = key.as_str(), error = %e, "the note of a suspension cannot be read");
    });
    note.ok().map(|n| n.note)
}

/// The suspension in force whose id is `id`, what it is on and the revision of its record.
async fn by_id(st: &AppState, id: &str) -> Result<(Scope, Hold, u64), ApiError> {
    let missing = || ApiError::NotFound(format!("platform/suspensions/{id}"));
    let uid: Uuid = id.parse().map_err(|_| missing())?;
    let in_force = holds::prefix().map_err(internal)?;
    let found = find_row(st, &in_force, |key, v| {
        let hold = read(&v).filter(|h| h.uid == uid)?;
        Some((holds::suspended_at(&key)?, hold, v.revision))
    });
    found.await?.ok_or_else(missing)
}

/// A suspension in force, with where its instances are. One that was resumed is in the list only.
pub async fn get_suspension(
    State(st): State<AppState>,
    Path(id): Path<String>,
) -> Result<Json<Suspension>, ApiError> {
    let (of, hold, at) = by_id(&st, &id).await?;
    as_read(&st, of, hold, at).await.map(Json)
}

/// `hold`, on `of` and at the revision `at`, as [`get_suspension`] answers it.
async fn as_read(st: &AppState, of: Scope, hold: Hold, at: u64) -> Result<Suspension, ApiError> {
    let instances = instances_of(st, &of).await?;
    let mut suspension = shown(st, of, Some(hold), at)?;
    suspension.note = note_of(st, suspension.uid).await?;
    suspension.instances = Some(instances);
    Ok(suspension)
}

/// Where the instances under `of` are. One whose record cannot be read is not reported stopped.
async fn instances_of(st: &AppState, of: &Scope) -> Result<SuspendedInstances, ApiError> {
    let prefix = Prefix::new("compute", of.segments()).map_err(internal)?;
    let (mut found, mut nodes) = (SuspendedInstances::default(), BTreeSet::new());
    find_row(st, &prefix, |_, v| -> Option<()> {
        found.total += 1;
        let status = serde_json::from_slice::<Instance>(&v.value).map(|i| i.status);
        match status {
            Ok(s) if s.node.is_none() => found.not_placed += 1,
            Ok(s) if s.phase == InstancePhase::Stopped => found.reported_stopped += 1,
            s => {
                found.not_reported_stopped += 1;
                nodes.extend(s.ok().and_then(|s| s.node));
            }
        }
        None
    })
    .await?;
    found.nodes = nodes.into_iter().collect();
    Ok(found)
}

// ---------- the suspension ----------

pub async fn create_suspension(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    b: Body<Only<NewSuspension>>,
) -> Result<Json<Suspension>, ApiError> {
    let Only(asked) = body(b)?;
    asked.validate()?;
    in_own_task(async move { create(&st, &by, asked, LAND_WITHIN).await })
        .await
        .map(Json)
}

fn deletes(asked: SuspensionDeletes) -> Deletes {
    match asked {
        SuspensionDeletes::Refused => Deletes::Refused,
        SuspensionDeletes::Allowed => Deletes::Allowed,
    }
}

fn level(asked: SuspensionLevel) -> Level {
    match asked {
        SuspensionLevel::Changes => Level::Changes,
        SuspensionLevel::Stopped => Level::Stopped,
    }
}

/// How long a suspension, or a change of one, is tried while others move the state key that it is written
/// on. Whoever may change a role, a provider, a tag key, a tag, a deny rule or the project does, and
/// that can be whom the suspension is for.
const LAND_WITHIN: Duration = Duration::from_secs(30);

/// The rest of [`create_suspension`], tried for `within`. The same suspension asked for again answers the
/// one there is.
pub(crate) async fn create(
    st: &AppState,
    by: &Authorized,
    asked: NewSuspension,
    within: Duration,
) -> Result<Suspension, ApiError> {
    let of = scope(asked.organization, asked.project);
    let uid = resolved(&of, state_now(st, &of).await?.map(|(s, _)| s))?;
    let hold = Hold {
        v: VERSION,
        uid: Uuid::now_v7(),
        node_uid: uid,
        level: level(asked.level),
        deletes: deletes(asked.deletes),
        reason: asked.reason,
        by: who(by.principal()),
        time: now(),
        changes: Vec::new(),
        lifted: None,
    };
    let key = suspension_key(&of)?;
    let mut writes = vec![
        Operation::Put {
            key: key.clone(),
            value: hold.encode()?,
        },
        state_as(&of, uid, Life::Active)?,
    ];
    if let Some(note) = &asked.note {
        let (v, note) = (VERSION, note.clone());
        writes.push(Operation::Put {
            key: holds::note_key(&hold.uid.to_string()).map_err(internal)?,
            value: serde_json::to_vec(&Note { v, note })?,
        });
    }
    let there = async || already(st, &of, &hold, asked.note.as_ref()).await;
    let give_up = Instant::now() + within;
    if let Some(there) = there().await? {
        return Ok(there);
    }
    has_room(st).await?;
    loop {
        let state = state_now(st, &of).await?;
        if resolved(&of, state.map(|(s, _)| s))? != uid {
            return Err(changed(&of));
        }
        let unsuspended = Condition::Absent { key: key.clone() };
        let at = state.map(|(_, at)| at);
        let done = write_at(by, &of, at, Some(unsuspended), writes.clone()).await?;
        let made = match hold.deletes {
            Deletes::Refused => "made",
            Deletes::Allowed => "made, with deletes allowed",
        };
        log(by.principal(), &of, Some(&hold), None, made, &done);
        if matches!(done, Err(StoreError::ConditionFailed { .. })) {
            if Instant::now() >= give_up {
                return Err(changed(&of));
            }
            // Always the shortest wait: each try has the same chance to come between two changes.
            retry_wait(1).await;
            if let Some(there) = there().await? {
                return Ok(there);
            }
            continue;
        }
        return answer(st, of, hold, done?, asked.note).await;
    }
}

/// `hold`, at the revision `at`, as the answer to the request that made it or changed it, or asked
/// for it again. The suspension is there whatever comes of the count of its instances, which is then
/// left out.
async fn answer(
    st: &AppState,
    of: Scope,
    hold: Hold,
    at: u64,
    note: Option<String>,
) -> Result<Suspension, ApiError> {
    let instances = instances_of(st, &of).await;
    let mut suspension = shown(st, of, Some(hold), at)?;
    suspension.note = note;
    suspension.instances = instances
        .inspect_err(
            |e| tracing::warn!(error = %e, "the instances of a suspension were not counted"),
        )
        .ok();
    Ok(suspension)
}

/// The suspension there is on `of`, if it is the one `asked` for with `note`; another is refused.
/// `None`: there is none.
async fn already(
    st: &AppState,
    of: &Scope,
    asked: &Hold,
    note: Option<&String>,
) -> Result<Option<Suspension>, ApiError> {
    let Some(v) = st.seam.get(&suspension_key(of)?).await? else {
        return Ok(None);
    };
    let what = path(of);
    let Some(there) = read(&v) else {
        let why =
            format!("{what} is suspended already, by a record that cannot be read: resume it");
        return Err(ApiError::NameTaken(why));
    };
    let noted = note_of(st, Some(there.uid)).await?;
    let same = there.node_uid == asked.node_uid
        && (there.level, there.deletes) == (asked.level, asked.deletes)
        && there.reason == asked.reason
        && noted.as_ref() == note;
    if !same {
        let id = there.uid;
        let why = format!(
            "{what} is suspended already, by the suspension {id}: change or resume that one"
        );
        return Err(ApiError::NameTaken(why));
    }
    let at = v.revision;
    answer(st, of.clone(), there, at, noted).await.map(Some)
}

/// Refuses one suspension more than [`MAX_SUSPENSIONS`]. It is counted, not a condition of the write: what
/// a node is told has room for the few more that requests at the same time could make.
async fn has_room(st: &AppState) -> Result<(), ApiError> {
    let all = holds::prefix().map_err(internal)?;
    let mut left = MAX_SUSPENSIONS;
    let full = find_row(st, &all, |_, _| {
        left -= 1;
        (left == 0).then_some(())
    });
    match full.await? {
        None => Ok(()),
        Some(()) => Err(ApiError::FailedPrecondition(format!(
            "there are {MAX_SUSPENSIONS} suspensions, the most there can be: suspend an organization \
             rather than each of its projects, or resume some"
        ))),
    }
}

// ---------- the change ----------

pub async fn change_suspension(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(id): Path<String>,
    b: Body<Flat<ChangeSuspension, Suspension>>,
) -> Result<Json<Suspension>, ApiError> {
    let sent = body(b)?;
    sent.change.validate()?;
    let (of, hold, _) = by_id(&st, &id).await?;
    in_own_task(async move { change(&st, &by, of, hold.uid, sent).await })
        .await
        .map(Json)
}

/// Makes the suspension `uid` on `of` say what is `asked`, with an entry in its history. One that says so
/// already is answered as it is. One without room for the entry is not loosened; it is made stricter
/// all the same, without the entry: who, when and what are then in the log alone, and the reason is
/// not kept. What only the platform sets may be sent as it was read, the counts of the instances
/// too; the `reason` is the change's own. It writes the state key again, as the suspension did: a delete
/// that was let in before deletes are refused does not land after.
async fn change(
    st: &AppState,
    by: &Authorized,
    of: Scope,
    uid: Uuid,
    sent: Flat<ChangeSuspension, Suspension>,
) -> Result<Suspension, ApiError> {
    let compares = sent.compares(by).await?;
    let asked = &sent.change;
    let key = suspension_key(&of)?;
    let what = path(&of);
    let give_up = Instant::now() + LAND_WITHIN;
    loop {
        let missing = || ApiError::NotFound(format!("platform/suspensions/{uid}"));
        let v = st.seam.get(&key).await?.ok_or_else(missing)?;
        let there = read(&v).filter(|h| h.uid == uid);
        let mut hold = there.ok_or_else(missing)?;
        check_etag(st.cluster, asked.etag.as_ref(), &v)?;
        if compares {
            sent.compare(&as_read(st, of.clone(), hold.clone(), v.revision).await?)?;
        }
        let from = hold.terms();
        hold.level = asked.level.map_or(from.level, level);
        hold.deletes = asked.deletes.map_or(from.deletes, deletes);
        if hold.terms() == from {
            let note = note_of(st, Some(uid)).await?;
            return answer(st, of, hold, v.revision, note).await;
        }
        let entry = Change {
            by: who(by.principal()),
            time: now(),
            reason: asked.reason.clone(),
            from,
            to: hold.terms(),
        };
        hold.changes.push(serde_json::to_value(entry)?);
        let recorded = hold.can_still_end();
        if !recorded && hold.terms().loosens(from) {
            return Err(ApiError::FailedPrecondition(format!(
                "{what}: its suspension can only be made stricter now: it has had {MAX_CHANGES} changes, \
                 or fewer with long reasons. To go on, resume it and suspend {what} again: its \
                 instances start in between"
            )));
        }
        if !recorded {
            hold.changes.pop();
        }
        let state = state_now(st, &of).await?;
        if resolved(&of, state.map(|(s, _)| s))? != hold.node_uid {
            return Err(ApiError::FailedPrecondition(format!(
                "the suspension was made for another object that had the name {what}: resume it"
            )));
        }
        let writes = vec![
            Operation::Put {
                key: key.clone(),
                value: hold.encode()?,
            },
            state_as(&of, hold.node_uid, Life::Active)?,
        ];
        let as_read = Condition::Revision {
            key: key.clone(),
            revision: v.revision,
        };
        let at = state.map(|(_, at)| at);
        let done = write_at(by, &of, at, Some(as_read), writes).await?;
        let was = Some(from);
        log(by.principal(), &of, Some(&hold), was, "changed", &done);
        if matches!(done, Err(StoreError::ConditionFailed { .. })) {
            if Instant::now() >= give_up {
                return Err(changed(&of));
            }
            retry_wait(1).await;
            continue;
        }
        let at = done?;
        if !recorded {
            tracing::error!(object = %what, %uid,
                "the record of a suspension cannot take its change: its history lacks it");
        }
        let note = note_of(st, Some(uid)).await.unwrap_or_default();
        return answer(st, of, hold, at, note).await;
    }
}

// ---------- the resume ----------

/// Of a suspension by its id.
pub(crate) const LIFT: &str = ":resume";

/// `POST /v1/platform/suspensions/{id}:resume`.
pub(crate) async fn resume_suspension(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Extension(Target(id)): Extension<Target>,
    b: Body<Only<ResumeRequest>>,
) -> Result<Json<Suspension>, ApiError> {
    let Only(asked) = body(b)?;
    asked.validate()?;
    let (of, hold, _) = by_id(&st, &id).await?;
    in_own_task(async move { resume(&st, &by, of, Some(hold.uid), asked.reason).await })
        .await
        .map(Json)
}

pub async fn resume_suspension_of(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    b: Body<Only<ResumeSuspensionOf>>,
) -> Result<Json<Suspension>, ApiError> {
    let Only(asked) = body(b)?;
    asked.validate()?;
    let of = scope(asked.organization, asked.project);
    in_own_task(async move { resume(&st, &by, of, None, asked.reason).await })
        .await
        .map(Json)
}

/// Lifts the suspension `uid` on `of`, or, without `uid`, the one there whose record cannot be read: a
/// record that can moves to those that were resumed, the other goes, and so does one that has no room
/// left for its end, with its note. On the condition that it is as it was read, and that the state
/// key of what it suspended is. Without `uid`, one that can be read is refused: it can be a later one
/// than the caller means, whose first try was made and its answer lost.
async fn resume(
    st: &AppState,
    by: &Authorized,
    of: Scope,
    uid: Option<Uuid>,
    reason: String,
) -> Result<Suspension, ApiError> {
    let resumed = Resumed {
        by: who(by.principal()),
        time: now(),
        reason,
    };
    let key = suspension_key(&of)?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let missing = || ApiError::NotFound(format!("a suspension of {}", path(&of)));
        let v = st.seam.get(&key).await?.ok_or_else(missing)?;
        let mut hold = read(&v);
        match (uid, hold.as_ref().map(|h| h.uid)) {
            (None, Some(id)) => {
                let of = path(&of);
                let why = format!("{of} is suspended by the suspension {id}: resume it by that id");
                return Err(ApiError::FailedPrecondition(why));
            }
            (asked, there) if asked != there => return Err(missing()),
            _ => {}
        }
        // Not decoded: the resume is made whatever it says.
        let state = st.seam.get(&state_key(&of)?).await?;
        let mut writes = vec![Operation::Delete { key: key.clone() }];
        if let Some(h) = &mut hold {
            h.lifted = Some(resumed.clone());
            writes.push(if let Ok(value) = h.encode() {
                let key = ended_key(&of, h.uid)?;
                Operation::Put { key, value }
            } else {
                tracing::error!(object = %path(&of), uid = %h.uid,
                    "the record of a suspension cannot take its end: its resume keeps no history");
                let key = holds::note_key(&h.uid.to_string()).map_err(internal)?;
                Operation::Delete { key }
            });
        }
        let as_read = Condition::Revision {
            key: key.clone(),
            revision: v.revision,
        };
        let at = state.map(|s| s.revision);
        let done = write_at(by, &of, at, Some(as_read), writes).await?;
        let id = hold.as_ref().map(|h| h.uid);
        log(by.principal(), &of, hold.as_ref(), None, "resumed", &done);
        if matches!(done, Err(StoreError::ConditionFailed { .. })) {
            continue;
        }
        let mut suspension = shown(st, of, hold, done?)?;
        // Also of a record that could not be read, which has none.
        suspension.resumed = Some(api::Resumed {
            by: resumed.by,
            time: resumed.time,
            reason: resumed.reason,
        });
        suspension.note = note_of(st, id).await.unwrap_or_default();
        return Ok(suspension);
    }
    Err(ApiError::Aborted(format!(
        "{} changed: ask again to resume its suspension",
        path(&of)
    )))
}

fn ended_key(of: &Scope, uid: Uuid) -> Result<Key, ApiError> {
    match of {
        Scope::Organization { org } => holds::ended_key(org, None, uid),
        Scope::Project { org, project } => holds::ended_key(org, Some(project), uid),
        Scope::Platform => return Err(ApiError::Internal("the platform has no suspension".into())),
    }
    .map_err(internal)
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;
    use crate::testing;
    use torngat_iam::PersonOwner;

    /// What a record says of each kind of caller. The longest, a person's, is one that a record can
    /// hold: a suspension that they ask for is not an internal error.
    #[test]
    fn a_record_can_name_every_caller() {
        let long = Name::new("a".repeat(63)).unwrap();
        let id = "\"".repeat(torngat_api::iam::MAX_PRINCIPAL_ID_LEN);
        let mut longest = testing::person(7, &id);
        if let Principal::User(p) = &mut longest {
            p.owner = PersonOwner::Organization {
                name: long.clone(),
                uid: Uuid::from_u128(1),
            };
            p.provider = long;
        }
        let mut operator = testing::person(7, "olga");
        if let Principal::User(p) = &mut operator {
            p.owner = PersonOwner::Platform;
        }
        let ends = "00000000-0000-0000-0000-000000000007)";
        for (by, start, end) in [
            (testing::principal(), "admin:test", ""),
            (testing::service_account(7), "serviceAccount:", ends),
            (testing::person(7, "vera"), "user:orgs/acme/idp/", ends),
            (operator, "user:platform/idp/", ends),
            (longest, "user:orgs/aaa", ends),
        ] {
            let who = who(&by);
            assert!(who.starts_with(start) && who.ends_with(end), "{who}");
            assert!(who.len() <= holds::MAX_BY_BYTES, "{who}");
        }
    }
}

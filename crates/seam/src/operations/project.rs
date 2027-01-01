//! `Project.End` (#555 R3-3c): the end of a project and of its key, one write.

use serde::Deserialize;
use serde_json::Value;
use time::OffsetDateTime;
use torngat_api::tenancy::{Project, State, StateKey, TenancyKind};
use torngat_api::{Name, Scope};
use torngat_store::{
    Condition, Key, MAX_LIST, MAX_OPERATIONS, Operation, Prefix, Store, StoreError, Transaction,
    Versioned,
};
use uuid::Uuid;

use super::volume::{TRIES, VolumeKeyRecord};
use super::{OpError, volume};
use crate::project_key::{self, ProjectKeyRecord};
use crate::{holds, in_folder};

/// What a second `Project.End` asked while one runs on the socket is refused with.
pub(crate) const PROJECT_END_BUSY: &str =
    "the delete of a project is being finished: send this one again";

/// `Project.End`: the project `scope`, whose uid is `uid`, is gone and its key is no longer given
/// out, in one write, or nothing changed. `marked` is the revision of its state key, `deleting`, as
/// the delete last read it: the removal of a role binding on the project puts the key again as it
/// is. On its own reads:
///
/// 1. the state key is at `marked`, of `uid` and `deleting`. None is [`OpError::NotFound`], any
///    other [`OpError::Conflict`]. And no suspension of its own is on `scope`: one that ends suspended would
///    lose its key for good, and leave the suspension to the next project of the name;
/// 2. no volume's object is under `scope`. The customers' program writes those, so this helps the
///    message; what keeps a key that is needed is 3;
/// 3. no volume key record (`keys/volumes/`, which no program but this one writes) that still
///    holds a key names `scope` or the project's key. All are read; one that does not decode
///    refuses too, unless it is damaged in today's form and names neither ([`is_another_s`]);
/// 4. the write, on the condition that the state key is still at `marked`, that there is still no
///    suspension and that the project's key record is as read: a tombstone in the key record's place,
///    also where there was none, and the project's record, its state key and its entry in the list of
///    its folder deleted ([`entries_of`], with the record as it was read). The name is then free.
///
/// Reading 3 in pages is enough: a volume key record is made only on the state key's revision while
/// it says active (`Volume.Key`), so none is made while it stays at `marked`, and none ever gets its
/// key back.
///
/// A key record of `uid` made for another scope is another project's (the customers' program, which
/// writes the state keys, gave `scope` its uid): it stays, no tombstone is written, and only the
/// volume keys of `scope` keep `scope` from its end (owner's decision Q665 b), so that a project
/// refused its key for this can be deleted and made again.
///
/// So too with no key record, when `uid` is that of a project of the platform's own organization and
/// `scope` is not in it ([`project_key::is_a_system_project_s`], #553): `scope` ends and leaves no
/// tombstone, which would keep that project from a key.
///
/// A key record that is a tombstone already stays as it is. A refusal is definite: nothing was
/// written.
pub async fn end_project(
    store: &Store,
    scope: &Scope,
    uid: Uuid,
    marked: u64,
    now: OffsetDateTime,
) -> Result<(), OpError> {
    end_between(store, scope, uid, marked, now, async || {}).await
}

/// [`end_project`], with `between` awaited after its reads and before its write (where a test
/// changes what it read).
pub(crate) async fn end_between(
    store: &Store,
    scope: &Scope,
    uid: Uuid,
    marked: u64,
    now: OffsetDateTime,
    mut between: impl AsyncFnMut(),
) -> Result<(), OpError> {
    let Scope::Project { org, project } = scope else {
        return Err(OpError::Invalid("not a project".into()));
    };
    let path = scope.segments().join("/");
    let state_at = crate::tenancy_state_key(scope)?;
    let record_at = Key::new("tenancy", scope.segments())?;
    let key_at = project_key::key(uid)?;
    let suspension_at = holds::project_key(org, project)?;
    let volumes = Prefix::new("storage", [scope.segments(), vec!["volumes"]].concat())?;
    for _ in 0..TRIES {
        let Some(state) = store.get(&state_at).await? else {
            return Err(OpError::NotFound(format!("{path} not found")));
        };
        let changed = || OpError::Conflict(format!("{path} changed: read it again"));
        if state.revision != marked {
            return Err(changed());
        }
        let state = StateKey::decode(TenancyKind::Project, &state.value).map_err(|e| {
            tracing::error!(project_uid = %uid, project = path, "the project's state key is unreadable");
            OpError::Internal(format!("{path}: {e}"))
        })?;
        if state.uid != uid || !matches!(state.state, State::Deleting(_)) {
            return Err(changed());
        }

        let refused = |why: String| {
            tracing::warn!(project_uid = %uid, why, "Project.End refused");
            Err(OpError::Refused(why))
        };
        if store.get(&suspension_at).await?.is_some() {
            return refused(format!("{path} is suspended by the platform's operator"));
        }
        if let Some((at, _)) = store.list(&volumes, None, 1).await?.first() {
            return refused(format!(
                "{path} has the volume {}: delete it first",
                last(at)
            ));
        }

        let found = store.get(&key_at).await?;
        let key = found
            .as_ref()
            .map(|v| ProjectKeyRecord::decode(uid, &v.value));
        let key = key.transpose().inspect_err(
            |_| tracing::error!(project_uid = %uid, "the project's key record is unreadable"),
        )?;
        // The id of the key that ends here, whether a tombstone is written, and what is said then.
        let uid_of_system =
            key.is_none() && project_key::is_a_system_project_s(store, scope, uid).await?;
        let (key_id, tombstone, said) = match &key {
            None if uid_of_system => {
                tracing::error!(project_uid = %uid, asked = path,
                    "the project's uid is that of a project of the platform's own organization");
                let said =
                    "project ended; its uid is another project's, which keeps its right to a key";
                (None, false, said)
            }
            None => (None, true, "project key destroyed"),
            Some(ProjectKeyRecord::Live(k)) if k.scope == *scope => {
                (Some(k.id), true, "project key destroyed")
            }
            Some(ProjectKeyRecord::Live(k)) => {
                let of = k.scope.segments().join("/");
                tracing::error!(project_uid = %uid, of, asked = path, "project key is another project's");
                let said = "project ended; the key under its uid is another project's and stays";
                (None, false, said)
            }
            Some(ProjectKeyRecord::Destroyed { .. }) => {
                (None, false, "project ended; its key was destroyed before")
            }
        };
        let checked = no_live_volume_key(store, scope, uid, key_id).await?;

        let still_marked = Condition::Revision {
            key: state_at.clone(),
            revision: marked,
        };
        let unsuspended = Condition::Absent {
            key: suspension_at.clone(),
        };
        let key_as_read = match &found {
            None => Condition::Absent {
                key: key_at.clone(),
            },
            Some(v) => Condition::Revision {
                key: key_at.clone(),
                revision: v.revision,
            },
        };
        let record = store.get(&record_at).await?;
        let entries = entries_of(store, (org, project), record.as_ref()).await?;
        let record_as_read = match &record {
            None => Condition::Absent {
                key: record_at.clone(),
            },
            Some(v) => Condition::Revision {
                key: record_at.clone(),
                revision: v.revision,
            },
        };
        let gone = [record_at.clone(), state_at.clone()].into_iter();
        let gone = gone.chain(entries).map(|key| Operation::Delete { key });
        let mut writes: Vec<_> = gone.collect();
        if tombstone {
            let destroyed = ProjectKeyRecord::Destroyed {
                id: key_id,
                at: now,
            };
            writes.push(Operation::Put {
                key: key_at.clone(),
                value: destroyed.encode(uid)?,
            });
        }
        between().await;
        let conditions = vec![still_marked, unsuspended, key_as_read, record_as_read];
        let txn = Transaction::new(conditions, writes);
        match store.transact(txn).await {
            Ok(_) => {
                tracing::info!(project_uid = %uid, key_id = key_id.map(tracing::field::display),
                    organization = %org, project = %project, volume_keys_checked = checked, "{said}");
                return Ok(());
            }
            // Which of them, the reads above say.
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => {
                tracing::warn!(project_uid = %uid, key_id = key_id.map(tracing::field::display),
                    organization = %org, project = %project, error = %e,
                    "Project.End: not known whether the project ended");
                return Err(e.into());
            }
        }
    }
    Err(OpError::Conflict(format!(
        "the record, the key record or the suspension of {path} kept changing; retry"
    )))
}

/// Most entries that the end of a project removes: with the record, the state key and the tombstone they
/// fit one transaction.
const MOST_ENTRIES: usize = MAX_OPERATIONS - 3;

/// The entries of a project in the lists of folders ([`in_folder`]): that of the folder which `record`
/// names. When it cannot be read, or is not there, each entry of the name in the organization: the project
/// ends all the same, and one that would stay is of a uid that is gone, so no list shows it.
async fn entries_of(
    store: &Store,
    (org, project): (&Name, &Name),
    record: Option<&Versioned>,
) -> Result<Vec<Key>, OpError> {
    if let Some(record) = record.and_then(|v| serde_json::from_slice::<Project>(&v.value).ok()) {
        let entry = (record.spec.parent.iter()).map(|f| in_folder::key(org, f, project));
        return Ok(entry.collect::<Result<_, _>>()?);
    }
    let (all, mut after, mut found) = (in_folder::all(org)?, None, Vec::new());
    loop {
        let rows = store.list(&all, after.as_ref(), MAX_LIST).await?;
        let of_it = |key: &&Key| last(key) == project.as_str();
        found.extend(rows.iter().map(|(key, _)| key).filter(of_it).cloned());
        after = rows.last().map(|(key, _)| key.clone());
        if rows.len() < MAX_LIST {
            if found.len() > MOST_ENTRIES {
                let left = found.len() - MOST_ENTRIES;
                tracing::warn!(%org, %project, left,
                    "a project ends, and entries of its name stay in lists of folders");
            }
            found.truncate(MOST_ENTRIES);
            return Ok(found);
        }
    }
}

/// A volume key record in the form this version writes, whole or damaged: what it says of whose key
/// it needs, and nothing that this version does not know.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Needs {
    scope: Scope,
    project_key: Uuid,
    #[serde(default)]
    name: Value,
    #[serde(default)]
    wrapped: Value,
}

/// Whether the volume key record `stored` needs neither `scope` nor the project key `project_key`,
/// for certain. One that may be in another form, of a newer version, is not certain: it can need the
/// key in a way that this version does not see. Its sign is a field that this version does not
/// know, a value in parts, or a wrapped key that is a text and not hex.
fn is_another_s(stored: &[u8], scope: &Scope, project_key: Option<Uuid>) -> bool {
    let in_parts = |v: &Value| v.is_object() || v.is_array();
    let hex = |text: &str| text.bytes().all(|b| b.is_ascii_hexdigit());
    serde_json::from_slice::<Needs>(stored).is_ok_and(|r| {
        r.scope != *scope
            && Some(r.project_key) != project_key
            && !in_parts(&r.name)
            && !in_parts(&r.wrapped)
            && r.wrapped.as_str().is_none_or(hex)
    })
}

/// Refused if a volume key record that still holds a key names `scope`, or the project key
/// `project_key`. One that does not decode counts as one that holds a key. None is passed over but a
/// tombstone and what [`is_another_s`]. How many were read: all there are.
///
/// A volume that may be another project's is named in the log only.
async fn no_live_volume_key(
    store: &Store,
    scope: &Scope,
    project: Uuid,
    project_key: Option<Uuid>,
) -> Result<usize, OpError> {
    let all = volume::volume_keys()?;
    let path = scope.segments().join("/");
    let refused = |volume: &str, of: Option<String>, why: String| {
        tracing::warn!(project_uid = %project, volume, of, why, "Project.End refused");
        Err(OpError::Refused(why))
    };
    let (mut checked, mut after) = (0, None);
    loop {
        let page = store.list(&all, after.as_ref(), MAX_LIST).await?;
        let Some((end, _)) = page.last() else {
            return Ok(checked);
        };
        after = Some(end.clone());
        checked += page.len();
        for (at, v) in &page {
            let volume = last(at);
            // The error is not said: it can quote what is stored.
            let rec = serde_json::from_slice::<VolumeKeyRecord>(&v.value).ok();
            if rec.as_ref().is_some_and(|rec| rec.wrapped.is_none()) {
                continue;
            }
            let another_s = is_another_s(&v.value, scope, project_key);
            if another_s && rec.is_some() {
                continue;
            }
            let why = match &rec {
                Some(rec) if rec.scope == *scope => format!(
                    "{path} still has the key of volume {volume} ({}), which is gone: the \
                     controller destroys that key in a minute or so. Send the delete again then.",
                    rec.name
                ),
                Some(rec) if Some(rec.project_key) == project_key => format!(
                    "the key of {path} still wraps the key of a volume that is not in it: the \
                     controller's log names the volume"
                ),
                _ => {
                    tracing::error!(volume, "a volume's key record is unreadable");
                    if another_s {
                        continue;
                    }
                    format!(
                        "the key record of a volume cannot be read, and it may need the key of \
                         {path}: the controller's log names the volume"
                    )
                }
            };
            let of = rec.map(|r| format!("{}/volumes/{}", r.scope.segments().join("/"), r.name));
            return refused(volume, of, why);
        }
    }
}

/// The last segment of a key: a volume's name, or its uid.
fn last(at: &Key) -> &str {
    at.as_str().rsplit('/').next().unwrap_or_default()
}

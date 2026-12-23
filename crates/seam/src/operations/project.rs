//! `Project.End` (#555 R3-3c): the end of a project and of its key, one write.

use time::OffsetDateTime;
use torngat_api::Scope;
use torngat_api::tenancy::{State, StateKey, TenancyKind};
use torngat_store::{
    Condition, Key, KeyError, MAX_LIST, Operation, Prefix, Store, StoreError, Transaction,
};
use uuid::Uuid;

use super::volume::{TRIES, VolumeKeyRecord};
use super::{OpError, volume};
use crate::project_key::{self, ProjectKeyRecord};

/// What a second `Project.End` asked while one runs on the socket is refused with.
pub(crate) const PROJECT_END_BUSY: &str =
    "the delete of a project is being finished: send this one again";

/// The key of a project's record: `tenancy/<scope>` (the API's `PROJECTS` kind).
fn record(scope: &Scope) -> Result<Key, KeyError> {
    Key::new("tenancy", scope.segments())
}

/// `Project.End`: the project `scope`, whose uid is `uid`, is gone and its key is no longer given
/// out, in one write, or nothing changed. `marked` is the revision of its state key since it says
/// `deleting`. On its own reads:
///
/// 1. the state key is at `marked`, of `uid` and `deleting`. None is [`OpError::NotFound`], any
///    other [`OpError::Conflict`];
/// 2. no volume's object is under `scope`. The serving program writes those, so this helps the
///    message; what keeps a key that is needed is 3;
/// 3. no volume key record (`keys/volumes/`, which the serving program cannot write) that still
///    holds a key names `scope` or the project's key. All are read; one that does not decode
///    refuses every project's end, as nobody can tell whose key it needs;
/// 4. the write, on the condition that the state key is still at `marked` and that the project's
///    key record is as read: a tombstone in the key record's place, also where there was none, and
///    the project's record and its state key deleted. The name is then free.
///
/// Reading 3 in pages is enough: a volume key record is made only on the state key's revision while
/// it says active (`Volume.Key`), so none is made while it stays at `marked`, and none ever gets its
/// key back.
///
/// A key record of `uid` made for another scope is another project's (the serving program, which
/// writes the state keys, gave `scope` its uid): it stays, no tombstone is written, and only the
/// volume keys of `scope` keep `scope` from its end (owner's decision Q665 b), so that a project
/// refused its key for this can be deleted and made again.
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
    let key_at = project_key::key(uid)?;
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

        if let Some((at, _)) = store.list(&volumes, None, 1).await?.first() {
            let why = format!("{path} has the volume {}: delete it first", last(at));
            tracing::warn!(project_uid = %uid, why, "Project.End refused");
            return Err(OpError::Refused(why));
        }

        let found = store.get(&key_at).await?;
        let key = found
            .as_ref()
            .map(|v| ProjectKeyRecord::decode(uid, &v.value));
        let key = key.transpose().inspect_err(
            |_| tracing::error!(project_uid = %uid, "the project's key record is unreadable"),
        )?;
        // The id of the key that ends here, whether a tombstone is written, and what is said then.
        let (key_id, tombstone, said) = match &key {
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
        let key_as_read = match &found {
            None => Condition::Absent {
                key: key_at.clone(),
            },
            Some(v) => Condition::Revision {
                key: key_at.clone(),
                revision: v.revision,
            },
        };
        let mut writes = vec![
            Operation::Delete {
                key: record(scope)?,
            },
            Operation::Delete {
                key: state_at.clone(),
            },
        ];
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
        let txn = Transaction::new(vec![still_marked, key_as_read], writes);
        match store.transact(txn).await {
            Ok(_) => {
                tracing::info!(project_uid = %uid, key_id = key_id.map(tracing::field::display),
                    organization = %org, project = %project, volume_keys_checked = checked, "{said}");
                return Ok(());
            }
            // Which of the two, the reads above say.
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
        "the key record of {path} kept changing; retry"
    )))
}

/// Refused if a volume key record that still holds a key names `scope`, or the project key
/// `project_key`, or if one does not decode. How many were read: all there are.
async fn no_live_volume_key(
    store: &Store,
    scope: &Scope,
    project: Uuid,
    project_key: Option<Uuid>,
) -> Result<usize, OpError> {
    let all = volume::volume_keys()?;
    let path = scope.segments().join("/");
    let refused = |volume: &str, why: String| {
        tracing::warn!(project_uid = %project, volume, why, "Project.End refused");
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
            let Ok(rec) = serde_json::from_slice::<VolumeKeyRecord>(&v.value) else {
                tracing::error!(volume, "a volume's key record is unreadable");
                let why = format!(
                    "the key record of volume {volume} cannot be read, so it is not known which \
                     project's key it needs: no project can be deleted"
                );
                return refused(volume, why);
            };
            if rec.wrapped.is_none() {
                continue;
            }
            if rec.scope == *scope {
                let why = format!(
                    "{path} still has the key of volume {volume} ({}); it is destroyed when the \
                     volume's deletion ends. Send the delete again then.",
                    rec.name
                );
                return refused(volume, why);
            }
            if Some(rec.project_key) == project_key {
                let why = format!(
                    "the key of {path} still wraps the key of volume {volume}, which is not in it"
                );
                return refused(volume, why);
            }
        }
    }
}

/// The last segment of a key: a volume's name, or its uid.
fn last(at: &Key) -> &str {
    at.as_str().rsplit('/').next().unwrap_or_default()
}

//! The operator's suspensions (#552) as they are stored ([`torngat_seam::holds`]) and read: what both
//! sides of the API use, and the customers' list. The operators' routes: [`crate::platform::suspensions`].

use axum::extract::{Extension, State};
use serde::Deserialize;
use torngat_api::Scope;
use torngat_api::suspension::{
    NOT_ENFORCED_YET, Resumed, Suspension, SuspensionChange, SuspensionDeletes, SuspensionLevel,
    SuspensionTerms,
};
use torngat_api::view::SuspensionView;
use torngat_seam::holds::{Change, Deletes, Hold, Level, Terms, suspended_at};
use torngat_store::{Key, Prefix, Versioned};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::Params;
use crate::handlers::{ListQuery, ListResponse, key_of_token, query, token_of};
use crate::pages::{self, Found, MAX_PAGE};
use crate::revision::etag;
use crate::tenancy::delete::suspension_key;
use crate::{ApiError, AppState};

pub(crate) fn terms(t: Terms) -> SuspensionTerms {
    SuspensionTerms {
        level: match t.level {
            Level::Changes => SuspensionLevel::Changes,
            Level::Stopped => SuspensionLevel::Stopped,
        },
        deletes: match t.deletes {
            Deletes::Refused => SuspensionDeletes::Refused,
            Deletes::Allowed => SuspensionDeletes::Allowed,
        },
    }
}

/// The changes in the record of a suspension. One that cannot be read is in the log and left out.
fn changes(of: &Hold) -> Vec<SuspensionChange> {
    let one = |v: &serde_json::Value| {
        let c = Change::deserialize(v).inspect_err(
            |_| tracing::error!(uid = %of.uid, "a change of a suspension cannot be read: not shown"),
        );
        c.ok().map(|c| SuspensionChange {
            by: c.by,
            time: c.time,
            reason: c.reason,
            from: terms(c.from),
            to: terms(c.to),
        })
    };
    of.changes.iter().filter_map(one).collect()
}

/// The suspension on `of` whose record is `hold`, at the revision `at`; `None` when it cannot be read:
/// it suspends all the same.
pub(crate) fn shown(
    st: &AppState,
    of: Scope,
    hold: Option<Hold>,
    at: u64,
) -> Result<Suspension, ApiError> {
    let (organization, project) = match of {
        Scope::Organization { org } => (org, None),
        Scope::Project { org, project } => (org, Some(project)),
        Scope::Platform => return Err(ApiError::Internal("the platform has no suspension".into())),
    };
    let now = terms(hold.as_ref().map_or(Terms::UNREADABLE, Hold::terms));
    let mut suspension = Suspension {
        organization,
        project,
        uid: None,
        object_uid: None,
        level: now.level,
        deletes: now.deletes,
        reason: None,
        note: None,
        by: None,
        time: None,
        changes: Vec::new(),
        etag: None,
        resumed: None,
        enforced: now.enforced().map(Into::into).into(),
        not_enforced_yet: NOT_ENFORCED_YET.map(Into::into).into(),
        instances: None,
    };
    if let Some(h) = hold {
        suspension.uid = Some(h.uid);
        suspension.object_uid = Some(h.node_uid);
        suspension.changes = changes(&h);
        suspension.etag = h.lifted.is_none().then(|| etag(st.cluster, at));
        suspension.reason = Some(h.reason);
        suspension.by = Some(h.by);
        suspension.time = Some(h.time);
        suspension.resumed = h.lifted.map(|l| Resumed {
            by: l.by,
            time: l.time,
            reason: l.reason,
        });
    }
    Ok(suspension)
}

pub(crate) fn read(v: &Versioned) -> Option<Hold> {
    Hold::decode(&v.value).ok()
}

/// The suspensions of one page of those whose records are under `prefix`. A key that names no
/// organization or project suspends nothing and is left out.
pub(crate) async fn page(
    st: &AppState,
    prefix: &Prefix,
    size: Option<usize>,
    token: Option<&str>,
) -> Result<Found<Suspension>, ApiError> {
    let after = token.map(|t| key_of_token(prefix, t)).transpose()?;
    let found = Found::read(st, prefix, after.as_ref(), size, token_of).await?;
    found.filter_map(|(key, v)| {
        let of = suspended_at(&key);
        of.map(|of| shown(st, of, read(&v), v.revision)).transpose()
    })
}

/// The first answer of `f` for a record under `prefix`, given to it in the order of the keys.
pub(crate) async fn find_row<T>(
    st: &AppState,
    prefix: &Prefix,
    mut f: impl FnMut(Key, Versioned) -> Option<T>,
) -> Result<Option<T>, ApiError> {
    let mut after = None;
    loop {
        let rows = st.seam.list(prefix, after.as_ref(), MAX_PAGE).await?;
        let more = rows.len() == MAX_PAGE;
        after = rows.last().map(|(k, _)| k.clone());
        for (key, v) in rows {
            if let Some(found) = f(key, v) {
                return Ok(Some(found));
            }
        }
        if !more {
            return Ok(None);
        }
    }
}

/// The suspensions in force on the organization and on its projects: for its own people, who read why,
/// and neither who made them nor the operator's notes.
pub async fn list_suspensions(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<SuspensionView>>, ApiError> {
    let q = query(q)?;
    // A key is the prefix of itself, and of what is below it: the projects' suspensions.
    let of_org = Prefix::from(&suspension_key(&authorized.scope_there()?)?);
    let found = page(&st, &of_org, q.page_size, q.page_token.as_deref()).await?;
    Ok(Show(pages::shown(found.page())))
}

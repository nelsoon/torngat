//! The operator's freezes (#552) as they are stored ([`torngat_seam::holds`]) and read: what both
//! sides of the API use, and the customers' list. The operators' routes: [`crate::platform::freezes`].

use axum::extract::{Extension, State};
use torngat_api::Scope;
use torngat_api::freeze::{ENFORCED, Freeze, FreezeDeletes, FreezeLevel, Lifted, NOT_ENFORCED_YET};
use torngat_api::view::FreezeView;
use torngat_seam::holds::{Deletes, Hold, Level, frozen_at};
use torngat_store::{Key, Prefix, Versioned};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::Params;
use crate::handlers::{
    DEFAULT_PAGE, ListQuery, ListResponse, MAX_PAGE, key_of_token, query, token_of,
};
use crate::tenancy::delete::freeze_key;
use crate::{ApiError, AppState};

/// The freeze on `of` whose record is `hold`, `None` when it cannot be read: it freezes all the
/// same.
pub(crate) fn shown(of: Scope, hold: Option<Hold>) -> Result<Freeze, ApiError> {
    let (organization, project) = match of {
        Scope::Organization { org } => (org, None),
        Scope::Project { org, project } => (org, Some(project)),
        Scope::Platform => return Err(ApiError::Internal("the platform has no freeze".into())),
    };
    let mut freeze = Freeze {
        organization,
        project,
        uid: None,
        object_uid: None,
        level: FreezeLevel::Stopped,
        deletes: FreezeDeletes::Refused,
        reason: None,
        note: None,
        by: None,
        time: None,
        lifted: None,
        enforced: ENFORCED.map(Into::into).into(),
        not_enforced_yet: NOT_ENFORCED_YET.map(Into::into).into(),
        instances: None,
    };
    if let Some(h) = hold {
        freeze.uid = Some(h.uid);
        freeze.object_uid = Some(h.node_uid);
        freeze.level = match h.level {
            Level::Stopped => FreezeLevel::Stopped,
        };
        freeze.deletes = match h.deletes {
            Deletes::Refused => FreezeDeletes::Refused,
        };
        freeze.reason = Some(h.reason);
        freeze.by = Some(h.by);
        freeze.time = Some(h.time);
        freeze.lifted = h.lifted.map(|l| Lifted {
            by: l.by,
            time: l.time,
            reason: l.reason,
        });
    }
    Ok(freeze)
}

pub(crate) fn read(v: &Versioned) -> Option<Hold> {
    Hold::decode(&v.value).ok()
}

/// One page of the freezes whose records are under `prefix`. A key that names no organization or
/// project freezes nothing and is left out.
pub(crate) async fn page(
    st: &AppState,
    prefix: &Prefix,
    size: Option<usize>,
    token: Option<&str>,
) -> Result<ListResponse<Freeze>, ApiError> {
    let size = size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let after = token.map(|t| key_of_token(prefix, t)).transpose()?;
    let rows = st.seam.list(prefix, after.as_ref(), size).await?;
    let last = rows.last().filter(|_| rows.len() == size);
    let next_page_token = last.and_then(|(k, _)| token_of(k));
    let items = rows
        .into_iter()
        .filter_map(|(key, v)| Some(shown(frozen_at(&key)?, read(&v))))
        .collect::<Result<_, _>>()?;
    Ok(ListResponse {
        items,
        next_page_token,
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

/// The freezes in force on the organization and on its projects: for its own people, who read why,
/// and neither who made them nor the operator's notes.
pub async fn list_freezes(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<FreezeView>>, ApiError> {
    let q = query(q)?;
    // A key is the prefix of itself, and of what is below it: the projects' freezes.
    let of_org = Prefix::from(&freeze_key(authorized.there()?)?);
    let page = page(&st, &of_org, q.page_size, q.page_token.as_deref()).await?;
    Ok(Show(ListResponse {
        items: page.items.into_iter().map(Into::into).collect(),
        next_page_token: page.next_page_token,
    }))
}

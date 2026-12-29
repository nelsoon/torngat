//! `:move` of a folder and of a project (#559): into another folder of the organization, or directly
//! under it.
//!
//! It changes who may do what in all that is moved, so its permission is asked three times: on what is
//! moved, on where it is and on where it goes. The write rests on all three, and puts the state key of
//! what is moved again: whatever was let in below it by a role from its old place is decided again. It
//! touches nothing in it: names, paths, role bindings, deny rules, tags and keys stay as they are.
//!
//! What an approval gives for a time (#557) counts for none of the three, nor does a role under a condition of
//! the customer's: whoever had `admin` so could move something into a folder where they have a role for good, and
//! keep access to it.
//!
//! When its own record changed meanwhile it is refused with `409`, and not done again here: where it was
//! is part of what was decided. That other folders changed is no reason to refuse, and it is done again.

use axum::Extension;
use axum::extract::State;
use serde::Serialize;
use serde::de::DeserializeOwned;
use torngat_api::iam::Node;
use torngat_api::tenancy::{Folder, MoveRequest, Project, TenancyPhase};
use torngat_api::view::{FolderView, ProjectView};
use torngat_api::{Name, Object};
use torngat_iam::{Permission, Principal};
use torngat_store::{Condition, Operation, StoreError};

use super::folders::{self, Tree};
use super::{
    Body, Phased, Resolved, changed, decode_record, in_folder, log_change, path, project_view,
    record_key, resolved, state_key, state_now, transact_within, uid_now,
};
use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, retry_wait};
use crate::handlers::{body, in_own_task, now};
use crate::revision::{check_etag, etag};
use crate::{ApiError, AppState};

/// The custom method that moves a folder or a project.
pub(crate) const MOVE: &str = ":move";

pub async fn move_project(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<MoveRequest>,
) -> Result<Show<ProjectView>, ApiError> {
    let asked = body(b)?;
    in_own_task(async move {
        let within = authorized.within()?;
        let (mut p, at): (Project, _) = read(&st, &within, &asked).await?;
        let places = (p.spec.parent.as_ref(), asked.parent.as_ref());
        let permission = Permission::TenancyProjectsMove;
        let go = Move::asked(&st, &by, within, permission, places).await?;
        if p.spec.parent != asked.parent {
            let left = in_folder::end_of(&p)?;
            p.spec.parent = asked.parent;
            let writes = [Some(go.record(&mut p)?), left, in_folder::write_of(&p)?];
            let writes: Vec<_> = writes.into_iter().flatten().collect();
            p.metadata.etag = Some(etag(st.cluster, go.write(at, writes).await?));
        }
        p.status.set_phase(TenancyPhase::Active);
        Ok(Show(project_view(&st, p).await?))
    })
    .await
}

pub async fn move_folder(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<MoveRequest>,
) -> Result<Show<FolderView>, ApiError> {
    let asked = body(b)?;
    in_own_task(async move {
        let within = authorized.within()?;
        let (mut f, at): (Folder, _) = read(&st, &within, &asked).await?;
        // The tree says where it is, for every decision. A move writes both.
        let org = org_of(&within)?;
        let from = Tree::parent_of(&st, &org, &within).await?;
        let to = asked.parent;
        let permission = Permission::TenancyFoldersMove;
        let places = (from.as_ref(), to.as_ref());
        let go = Move::asked(&st, &by, within, permission, places).await?;
        if from != to || f.spec.parent != to {
            f.spec.parent = to;
            let record = go.record(&mut f)?;
            f.metadata.etag = Some(etag(st.cluster, go.write(at, vec![record]).await?));
        }
        f.status.set_phase(TenancyPhase::Active);
        Ok(Show(folders::as_read_alone(&st, f).await?))
    })
    .await
}

/// The record of `within` as stored, if it is what `asked` was made for, and its revision.
async fn read<S, So>(
    st: &AppState,
    within: &Resolved,
    asked: &MoveRequest,
) -> Result<(Object<S, So>, u64), ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
{
    // It was there when the request was decided.
    let stored = st.seam.get(&record_key(&within.of)?).await?;
    let stored = stored.ok_or_else(|| changed(&within.of))?;
    check_etag(st.cluster, asked.etag.as_ref(), &stored)?;
    let at = stored.revision;
    let o: Object<S, So> = decode_record(st, &within.of, stored)?;
    if o.metadata.uid != within.uid {
        return Err(changed(&within.of));
    }
    Ok((o, at))
}

/// The organization that `within` is in.
fn org_of(within: &Resolved) -> Result<Name, ApiError> {
    let org = within.of.org().cloned();
    org.ok_or_else(|| ApiError::Internal("a move of the platform".into()))
}

/// A move that the caller may make.
struct Move<'a> {
    st: &'a AppState,
    by: &'a Principal,
    /// What is moved.
    within: Resolved,
    org: Name,
    from: Node,
    to: Node,
}

impl<'a> Move<'a> {
    /// Asks `permission`, without what an approval gives, on what is moved and on both places: the folders
    /// `from` and `to`, or for `None` the organization.
    async fn asked(
        st: &'a AppState,
        by: &'a Principal,
        within: Resolved,
        permission: Permission,
        (from, to): (Option<&Name>, Option<&Name>),
    ) -> Result<Self, ApiError> {
        let org = org_of(&within)?;
        let place = |folder: Option<&Name>| match folder {
            Some(folder) => Node::Folder {
                org: org.clone(),
                folder: folder.clone(),
            },
            None => Node::Organization { org: org.clone() },
        };
        let (from, to) = (place(from), place(to));
        let within = within.put_again();
        let go = Self {
            st,
            by,
            within,
            org,
            from,
            to,
        };
        // A later one can decide the first again, and refuse because of that. What is moved was asked before
        // the handler ran, but not whether the caller has that permission for a time or under a condition only.
        for place in [&go.within.of, &go.from, &go.to] {
            let asked = go.within.by.moving(permission, place).await;
            go.told(asked).await?;
        }
        Ok(go)
    }

    /// `done`, whose refusal names the place that it is moved from only to who may read that, also where the
    /// request names the same: that would confirm a guess.
    async fn told<T>(&self, mut done: Result<T, ApiError>) -> Result<T, ApiError> {
        if let Err(
            ApiError::PermissionDenied { resource, .. } | ApiError::HeldForATime { resource, .. },
        ) = &mut done
            && *resource == path(&self.from)
            && !matches!(self.within.by.may_read().await, Ok(true))
        {
            *resource = format!("the place of {}", path(&self.within.of));
        }
        done
    }

    /// The write of the record `o` of what is moved, changed now.
    fn record<S: Serialize, So: Serialize>(
        &self,
        o: &mut Object<S, So>,
    ) -> Result<Operation, ApiError> {
        let meta = &mut o.metadata;
        meta.generation += 1;
        meta.update_time = Some(now());
        meta.etag = None;
        Ok(Operation::Put {
            key: record_key(&self.within.of)?,
            value: serde_json::to_vec(o)?,
        })
    }

    /// Makes `writes`, of a folder with its new place in the tree, on the condition that the record is still
    /// at `at` and that the place it goes to is there: the revision.
    async fn write(&self, at: u64, writes: Vec<Operation>) -> Result<u64, ApiError> {
        let Self { st, within, to, .. } = self;
        // For the log alone.
        let from = uid_now(st, &self.from).await.ok().flatten();
        for failed in 0..CAS_RETRIES {
            if failed > 0 {
                retry_wait(failed).await;
            }
            // Its own condition, though the decision has one on the same key: that one is of any state,
            // and nothing is moved into what is being deleted.
            let Some((state, revision)) = state_now(st, to).await? else {
                return Err(ApiError::NotFound(path(to)));
            };
            let uid = resolved(to, Some(state))?;
            let place = Resolved::new(to.clone(), uid, within.by.clone());
            let is_as_read = |key, revision| Condition::Revision { key, revision };
            let mut conditions = vec![
                is_as_read(record_key(&within.of)?, at),
                is_as_read(state_key(to)?, revision),
            ];
            let mut writes = writes.clone();
            if let Node::Folder { .. } = within.of {
                let (is_as_read, tree) = Tree::moved(st, &self.org, within, &place).await?;
                conditions.push(is_as_read);
                writes.push(tree);
            } else {
                folders::is_placed(st, &self.org, &place).await?;
            }
            let done = self
                .told(transact_within(within, conditions, writes).await)
                .await?;
            let from = from.unwrap_or_default();
            let what = format!(
                "moved from {} ({from}) to {} ({uid})",
                path(&self.from),
                path(to)
            );
            let of = path(&within.of);
            log_change(self.by, "tenancy object", &of, within.uid, &what, &done);
            match done {
                Ok(revision) => return Ok(revision),
                Err(StoreError::ConditionFailed { failed })
                    if failed.iter().any(|f| f.position == 0) =>
                {
                    return Err(changed(&within.of));
                }
                // Something else was done where it goes, or another folder was made, moved or deleted.
                Err(StoreError::ConditionFailed { .. }) => {}
                Err(e) => return Err(e.into()),
            }
        }
        Err(folders::keeps_changing(&self.org))
    }
}

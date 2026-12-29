//! The folders of an organization (#559), as objects.
//!
//! Where a folder is, is in the organization's tree ([`FolderTree`]), which decides; the `parent` in the
//! folder's own record is for people. A create and a delete write both, with the folder's state key, in
//! one transaction on the tree as it was read, as does a move ([`super::moves`]). A change of a folder's
//! texts writes its record alone.
//!
//! A folder is made in the one that the query names (`?parent=`), on which the gate asked the permission
//! ([`crate::routes::Route::takes_a_parent`]): the write rests on that folder's state, so nothing is made
//! in one that is being deleted. A list with a parent has what is directly in it.
//!
//! With the tree damaged nothing is made or deleted. A folder is still read and changed, by who needs no
//! chain for it, and its answer then says no `ancestors`.

use axum::Json;
use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::iam::Node;
use torngat_api::tenancy::{Folder, FolderSpec, FolderStatus, MAX_FOLDER_DEPTH};
use torngat_api::view::{Deleted, FolderView};
use torngat_api::{Name, Scope};
use torngat_iam::{BadTree, FolderTree, Principal, folder_tree_path};
use torngat_seam::OpError;
use torngat_store::{Condition, Key, Operation, StoreError};
use uuid::Uuid;

use super::delete::{DeleteTenancyQuery, Look, clear_before_create, delete_named};
use super::{
    Body, FOLDERS, ListInQuery, PROJECTS, Resolved, changed, changed_text, created, decode_record,
    find, in_folder, list_shown, log_write, path, record_key, resolved, state_key, state_now,
    stays_in, taken, transact_within, unreadable, update, write_at, write_of_new,
};
use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Input, Params, invalid, new_object, retry_wait};
use crate::handlers::{
    ListQuery, ListResponse, body, in_own_task, last_segment, name, query, store_key,
};
use crate::merge::Update;
use crate::pages::{MAX_PAGE, Page};
use crate::tag_bindings::as_read;
use crate::{ApiError, AppState};

/// The tree of an organization as it was read.
pub(super) struct Tree {
    folders: FolderTree,
    key: Key,
    /// Of its record; `None`: there is none.
    revision: Option<u64>,
}

impl Tree {
    async fn read(st: &AppState, org: &Name) -> Result<Self, ApiError> {
        let (keyspace, at) = folder_tree_path(org);
        let key = store_key(keyspace, &at)?;
        let mut stored = st.seam.get(&key).await?;
        if stored.is_none() {
            let of = FOLDERS.prefix(&Scope::Organization { org: org.clone() })?;
            if !st.seam.list(&of, None, 1).await?.is_empty() {
                // The first one was made since, or the tree is lost.
                stored = st.seam.get(&key).await?;
                if stored.is_none() {
                    return Err(unreadable(
                        key.as_str(),
                        "there is none, and there is a folder",
                    ));
                }
            }
        }
        let revision = stored.as_ref().map(|v| v.revision);
        let folders = match stored.map(|v| FolderTree::decode(&v.value)).transpose() {
            Ok(folders) => folders.unwrap_or_default(),
            Err(e) => return Err(unreadable(key.as_str(), e)),
        };
        Ok(Self {
            folders,
            key,
            revision,
        })
    }

    fn is_as_read(&self) -> Condition {
        as_read(self.key.clone(), self.revision)
    }

    /// The write of the tree as it is now. No record is left of a tree without a folder.
    fn write(&self) -> Result<Operation, ApiError> {
        let key = self.key.clone();
        let value = (self.folders.encode()).map_err(|e| ApiError::Internal(e.to_string()))?;
        Ok(match value {
            Some(value) => Operation::Put { key, value },
            None => Operation::Delete { key },
        })
    }

    /// The folder that `within` is in; `None`: the organization.
    pub(super) async fn parent_of(
        st: &AppState,
        org: &Name,
        within: &Resolved,
    ) -> Result<Option<Name>, ApiError> {
        let tree = Self::read(st, org).await?;
        tree.has(st, within).await?;
        let Node::Folder { folder, .. } = &within.of else {
            return Ok(None);
        };
        let chain = tree.folders.down_to(folder).unwrap_or_default();
        Ok(chain.iter().rev().nth(1).map(|(above, _)| (*above).clone()))
    }

    /// The write that puts the folder `within` in `to`, and the condition that the tree is as it was read
    /// for that.
    pub(super) async fn moved(
        st: &AppState,
        org: &Name,
        within: &Resolved,
        to: &Resolved,
    ) -> Result<(Condition, Operation), ApiError> {
        let mut tree = Self::read(st, org).await?;
        tree.has(st, within).await?;
        tree.has(st, to).await?;
        let Node::Folder { folder, .. } = &within.of else {
            return Err(ApiError::Internal(format!(
                "{}: it is no folder",
                within.of
            )));
        };
        let parent = match &to.of {
            Node::Folder { folder, .. } => Some(folder.clone()),
            _ => None,
        };
        let refused = |why: String| Err(ApiError::FailedPrecondition(why));
        match tree.folders.move_to(folder, parent) {
            Ok(()) => Ok((tree.is_as_read(), tree.write()?)),
            Err(BadTree::Loop) => refused(format!(
                "{} cannot be moved into itself or into a folder that is in it",
                path(&within.of)
            )),
            Err(BadTree::TooDeep) => refused(format!(
                "{}, with the folders in it, would be more than {MAX_FOLDER_DEPTH} folders deep there, \
                 the most there can be: move it higher up",
                path(&within.of)
            )),
            Err(e) => Err(ApiError::Internal(e.to_string())),
        }
    }

    /// That `within`, if it is a folder, is in it.
    async fn has(&self, st: &AppState, within: &Resolved) -> Result<(), ApiError> {
        let Node::Folder { folder, .. } = &within.of else {
            return Ok(());
        };
        let chain = self.folders.down_to(folder);
        let there = chain.and_then(|chain| chain.last().map(|(_, uid)| *uid));
        if there == Some(within.uid) {
            return Ok(());
        }
        // Deleted since, or made again; or the tree and the folder's state do not agree.
        let now = state_now(st, &within.of).await?.map(|(state, _)| state);
        Err(if resolved(&within.of, now)? == within.uid {
            unreadable(self.key.as_str(), "it does not have a folder that is there")
        } else {
            changed(&within.of)
        })
    }
}

/// That something can be made in `within`: a folder has its place in the tree of `org`, or nobody could
/// be let in to what is made in it. It is not a condition of the write: a folder's place, and that it is
/// there, change with its state key.
pub(super) async fn is_placed(
    st: &AppState,
    org: &Name,
    within: &Resolved,
) -> Result<(), ApiError> {
    if matches!(within.of, Node::Folder { .. }) {
        Tree::read(st, org).await?.has(st, within).await?;
    }
    Ok(())
}

/// The folders above what is directly in `parent` of `scope`, nearest first, as a `GET` says them: `folder`,
/// if it is one. `None` when the tree does not say, as it is damaged, or changed since the record was read.
pub(super) async fn above(
    st: &AppState,
    scope: &Scope,
    parent: Option<&Name>,
    folder: Option<(&Name, Uuid)>,
) -> Result<Option<Vec<Name>>, ApiError> {
    let (Some(parent), Scope::Organization { org }) = (parent, scope) else {
        return Ok(Some(Vec::new()));
    };
    let tree = match Tree::read(st, org).await {
        Ok(tree) => tree,
        // It is logged. Whoever repairs an organization reads what is in it all the same.
        Err(ApiError::Unavailable) => return Ok(None),
        Err(e) => return Err(e),
    };
    let above = || {
        let mut chain = tree.folders.down_to(folder.map_or(parent, |(n, _)| n))?;
        if let Some((_, uid)) = folder {
            chain.pop().filter(|(_, there)| *there == uid)?;
        }
        let above: Vec<_> = chain.into_iter().rev().map(|(n, _)| n.clone()).collect();
        (above.first() == Some(parent)).then_some(above)
    };
    Ok(above())
}

pub(super) fn folder_of(org: &str, folder: &str) -> Result<Node, ApiError> {
    Ok(Node::Folder {
        org: name("organization", org)?,
        folder: name("folder", folder)?,
    })
}

/// The organization that the request is about, and the folder of it that `asked`, the query, names as the
/// parent: the gate decided on that one.
pub(super) fn place_of(
    by: &Authorized,
    asked: Option<&str>,
) -> Result<(Name, Option<Name>), ApiError> {
    let (org, parent) = match &by.node()?.of {
        Node::Organization { org } => (org, None),
        Node::Folder { org, folder } => (org, Some(folder)),
        of => return Err(ApiError::Internal(format!("{of}: it is no parent"))),
    };
    if parent.map(Name::as_str) != asked {
        return Err(ApiError::Internal(
            "a parent that the request was not decided on".into(),
        ));
    }
    Ok((org.clone(), parent.cloned()))
}

/// Puts `parent`, the one of the query, in the spec of a new `kind` of object, whose own `sent` is no
/// other.
pub(super) fn made_in(
    kind: &str,
    sent: &mut Option<Name>,
    parent: Option<Name>,
) -> Result<(), ApiError> {
    if sent.is_some() && *sent != parent {
        return Err(invalid(format!(
            "parent: the folder that the new {kind} is created in is named in the query, with ?parent="
        )));
    }
    *sent = parent;
    Ok(())
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateFolderQuery {
    folder_id: String,
    parent: Option<String>,
}

pub async fn create_folder(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    q: Params<CreateFolderQuery>,
    b: Body<Input<FolderSpec>>,
) -> Result<Show<FolderView>, ApiError> {
    let q = query(q)?;
    let n = name("folder", &q.folder_id)?;
    let (org, parent) = place_of(&authorized, q.parent.as_deref())?;
    let mut input = body(b)?;
    input.spec.validate()?;
    made_in("folder", &mut input.spec.parent, parent)?;
    in_own_task(async move {
        let within = authorized.within()?;
        let made = create_folder_in(&st, &by, &within, (org, n), input).await?;
        Ok(made.into())
    })
    .await
}

/// The rest of [`create_folder`], in `within`, the organization or the folder that `input` names.
async fn create_folder_in(
    st: &AppState,
    by: &Principal,
    within: &Resolved,
    (org, folder): (Name, Name),
    input: Input<FolderSpec>,
) -> Result<Json<Folder>, ApiError> {
    let parent = input.spec.parent.clone();
    let uid = Uuid::now_v7();
    let object = (
        Scope::Organization { org: org.clone() },
        folder.clone(),
        uid,
    );
    let of = Node::Folder {
        org: org.clone(),
        folder: folder.clone(),
    };
    let obj: Folder = new_object(object, input, FolderStatus::default())?;
    clear_before_create(st, &of).await?;
    let mut only_in_the_tree = false;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let mut tree = Tree::read(st, &org).await?;
        tree.has(st, within).await?;
        match tree.folders.add(folder.clone(), uid, parent.clone()) {
            Ok(()) => {}
            Err(BadTree::Taken) => {
                only_in_the_tree = state_now(st, &of).await?.is_none();
                if only_in_the_tree {
                    // Its delete ended since the tree was read; unless it stays so.
                    continue;
                }
                return Err(taken::<FolderSpec, FolderStatus>(st, &of).await?);
            }
            Err(BadTree::TooDeep) => {
                return Err(ApiError::FailedPrecondition(format!(
                    "{} is {MAX_FOLDER_DEPTH} folders deep, the most there can be: create it higher up",
                    path(&within.of)
                )));
            }
            Err(BadTree::TooMany) => {
                return Err(ApiError::FailedPrecondition(format!(
                    "orgs/{org} has {} folders, the most there can be: delete one",
                    torngat_api::tenancy::MAX_FOLDERS_PER_ORGANIZATION
                )));
            }
            Err(e) => return Err(ApiError::Internal(e.to_string())),
        }
        let (mut conditions, mut writes) = write_of_new(&of, &obj)?;
        let of_the_tree = conditions.len();
        conditions.push(tree.is_as_read());
        writes.push(tree.write()?);
        let done = transact_within(within, conditions, writes).await?;
        log_write(by, &of, uid, "created", &done);
        match done {
            Ok(revision) => return Ok(created(st, obj, revision)),
            // Another folder was made or deleted.
            Err(StoreError::ConditionFailed { failed })
                if failed.iter().all(|f| f.position == of_the_tree) =>
            {
                only_in_the_tree = false;
            }
            Err(StoreError::ConditionFailed { .. }) => {
                return Err(taken::<FolderSpec, FolderStatus>(st, &of).await?);
            }
            Err(e) => return Err(e.into()),
        }
    }
    if only_in_the_tree {
        return Err(unreadable(
            &path(&of),
            "the tree has it, and it has no state",
        ));
    }
    Err(keeps_changing(&org))
}

pub(super) fn keeps_changing(org: &Name) -> ApiError {
    ApiError::Aborted(format!(
        "the folders of orgs/{org} kept changing: send it again"
    ))
}

pub async fn get_folder(
    State(st): State<AppState>,
    Path((org, f)): Path<(String, String)>,
) -> Result<Show<FolderView>, ApiError> {
    let of = folder_of(&org, &f)?;
    let found = find(&st, &of).await?;
    Ok(Show(as_read_alone(&st, found).await?))
}

/// A folder as a `GET` answers it, with the folders above it ([`above`]).
pub(super) async fn as_read_alone(st: &AppState, mut f: Folder) -> Result<FolderView, ApiError> {
    let (meta, parent) = (&f.metadata, f.spec.parent.as_ref());
    f.status.ancestors = above(st, &meta.scope, parent, Some((&meta.name, meta.uid))).await?;
    Ok(f.into())
}

/// Every folder of the organization, or those directly in the `parent` of the query. A page of these has
/// all it was asked for while there are more, and its token is the last one's in it: it says no name of a
/// folder that is not in the parent.
pub async fn list_folders(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListInQuery>,
) -> Result<Show<ListResponse<FolderView>>, ApiError> {
    let q = query(q)?;
    let (org, parent) = place_of(&authorized, q.parent.as_deref())?;
    // What is not there has no list, not an empty one.
    authorized.there()?;
    let scope = Scope::Organization { org: org.clone() };
    let of = |n: &Name| Node::Folder {
        org: org.clone(),
        folder: n.clone(),
    };
    let (page_size, mut page_token) = (q.page_size, q.page_token);
    if parent.is_none() {
        let q = ListQuery {
            page_size,
            page_token,
        };
        let page: Json<ListResponse<Folder>> = list_shown(&st, &FOLDERS, &scope, q, of).await?;
        return Ok(page.into());
    }
    let mut page = Page::new(page_size);
    loop {
        let q = ListQuery {
            page_size: Some(MAX_PAGE),
            page_token,
        };
        let Json(read) =
            list_shown::<FolderSpec, FolderStatus>(&st, &FOLDERS, &scope, q, of).await?;
        for f in read.items.into_iter().filter(|f| f.spec.parent == parent) {
            if !page.push(f.metadata.name.to_string(), f) {
                return Ok(Json(page.end(None)).into());
            }
        }
        page_token = read.next_page_token;
        if page_token.is_none() {
            return Ok(Json(page.end(None)).into());
        }
    }
}

pub async fn update_folder(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    b: Body<Update<FolderSpec>>,
) -> Result<Show<FolderView>, ApiError> {
    let upd = body(b)?;
    let check = async |old: Folder, new: FolderSpec| {
        new.validate()?;
        stays_in("folder", &old.spec.parent, &new.parent)
    };
    in_own_task(async move {
        let within = authorized.within()?;
        let view = async |f: Folder| as_read_alone(&st, f).await;
        update(&st, &by, within, upd, view, check, |_| Ok(None)).await
    })
    .await
    .map(Into::into)
}

/// `DELETE` of a folder. It must name the uid, as a project's.
pub async fn delete_folder(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, f)): Path<(String, String)>,
    q: Params<DeleteTenancyQuery>,
) -> Result<Show<Deleted>, ApiError> {
    delete_named(st, by, folder_of(&org, &f)?, "folder", q).await
}

/// What is directly in `folder`, by the collection it is in: other folders, as the tree says, and
/// projects. At the first look those that the index finds, so that a folder in use is refused at once; at
/// the last as every record of the organization says: a project whose entry is lost would else be in the
/// next folder of the name.
pub(super) async fn what_is_in(
    st: &AppState,
    org: &Name,
    folder: &Name,
    look: Look,
) -> Result<Vec<String>, ApiError> {
    let mut left = Vec::new();
    let tree = Tree::read(st, org).await?;
    if tree.folders.children(Some(folder)).next().is_some() {
        left.push(FOLDERS.path.to_owned());
    }
    let has_a_project = match look {
        Look::First => {
            let found = in_folder::list(st, (org, folder), Some(1), None).await;
            // One that cannot be read is named at the last look.
            found.is_ok_and(|found| !found.items.is_empty())
        }
        Look::Last => has_a_project(st, org, folder).await?,
    };
    if has_a_project {
        left.push(PROJECTS.path.to_owned());
    }
    Ok(left)
}

/// Whether a project is directly in `folder`. One whose record cannot be read may be.
async fn has_a_project(st: &AppState, org: &Name, folder: &Name) -> Result<bool, ApiError> {
    let prefix = PROJECTS.prefix(&Scope::Organization { org: org.clone() })?;
    let mut after = None;
    loop {
        let read = crate::pages::rows(st, &prefix, after.as_ref(), MAX_PAGE).await?;
        after = read.rows.last().map(|(key, _)| key.clone());
        for (key, v) in read.rows {
            let of = Node::Project {
                org: org.clone(),
                project: name("project", last_segment(&key))?,
            };
            let project: torngat_api::tenancy::Project =
                decode_record(st, &of, v).map_err(|_| ApiError::ProjectUnreadable(path(&of)))?;
            if project.spec.parent.as_ref() == Some(folder) {
                in_folder::look_for_its_entry(st, &project).await?;
                return Ok(true);
            }
        }
        if !read.more {
            return Ok(false);
        }
    }
}

/// The last write of the delete of the folder `of`, `folder` of `org`: its record, its state key and its
/// place in the tree go, on the condition that the state key is still at `marked`. Nothing is in it by
/// then: what is made in a folder is written on the state key as it was before the mark. What is on it
/// goes after it ([`super::delete`], step 4), so that this stays one write, however much that is.
pub(super) async fn end(
    st: &AppState,
    by: &Authorized,
    of: &Node,
    (org, folder): (&Name, &Name),
    marked: u64,
) -> Result<Result<Option<u64>, OpError>, ApiError> {
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let mut tree = Tree::read(st, org).await?;
        let mut writes = vec![
            Operation::Delete {
                key: record_key(of)?,
            },
            Operation::Delete {
                key: state_key(of)?,
            },
        ];
        match tree.folders.remove(folder) {
            Ok(()) => writes.push(tree.write()?),
            Err(BadTree::NoFolder) => {}
            // Put back, and a folder made in it, since it was looked at.
            Err(_) => return Ok(Err(OpError::Conflict(changed_text(of)))),
        }
        let done = write_at(by, of, Some(marked), Some(tree.is_as_read()), writes).await?;
        match done {
            // The tree's alone: another folder was made or deleted.
            Err(StoreError::ConditionFailed { failed })
                if failed.iter().all(|f| f.position == 1) => {}
            Err(StoreError::ConditionFailed { .. }) => {
                return Ok(Err(OpError::Conflict(changed_text(of))));
            }
            done => return Ok(done.map(|_| None).map_err(Into::into)),
        }
    }
    Err(keeps_changing(org))
}

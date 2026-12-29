//! The projects directly in a folder, as the index of them finds them ([`torngat_seam::in_folder`]).
//!
//! A project's record says where it is. An entry that does not agree with it is damage: it is left out and
//! logged. So is a project in a folder that has no entry, which is then in no list of its folder; who may do
//! what in it does not change. A folder's delete does not end on the word of the index
//! ([`super::folders::what_is_in`]).

use torngat_api::iam::Node;
use torngat_api::tenancy::{Project, ProjectSpec, ProjectStatus};
use torngat_api::view::List;
use torngat_api::{Name, Scope};
use torngat_seam::in_folder::{self, InFolder};
use torngat_store::{Key, MAX_SET_KEYS, Operation, Prefix, ReadSet, Versioned};

use super::{decode_record, joined, record_key, state_key};
use crate::handlers::{last_segment, name};
use crate::pages::{self, Page};
use crate::{ApiError, AppState};

/// The projects read at once, each with its state key.
const TOGETHER: usize = MAX_SET_KEYS / 2;

fn internal(e: impl std::fmt::Display) -> ApiError {
    ApiError::Internal(e.to_string())
}

/// The project, as a node, and the entry that it is to have, if it is in a folder.
fn entry_of(project: &Project) -> Result<Option<(Node, Key, InFolder)>, ApiError> {
    let meta = &project.metadata;
    let (Some(folder), Scope::Organization { org }) = (&project.spec.parent, &meta.scope) else {
        return Ok(None);
    };
    let key = in_folder::key(org, folder, &meta.name).map_err(internal)?;
    let of = Node::Project {
        org: org.clone(),
        project: meta.name.clone(),
    };
    Ok(Some((of, key, InFolder { uid: meta.uid })))
}

/// The write of the entry of `project`, if it is in a folder, for the transaction that writes its record.
pub(super) fn write_of(project: &Project) -> Result<Option<Operation>, ApiError> {
    let Some((_, key, entry)) = entry_of(project)? else {
        return Ok(None);
    };
    let value = entry.encode()?;
    Ok(Some(Operation::Put { key, value }))
}

/// What takes the entry of `project` away, if it is in a folder, for the transaction that moves it.
pub(super) fn end_of(project: &Project) -> Result<Option<Operation>, ApiError> {
    let entry = entry_of(project)?;
    Ok(entry.map(|(_, key, _)| Operation::Delete { key }))
}

/// A page of the projects directly in `folder`. It has all it was asked for while there are more, and its
/// token is the last one's in it: it says no name of a project that is not in the folder.
pub(super) async fn list(
    st: &AppState,
    (org, folder): (&Name, &Name),
    page_size: Option<usize>,
    page_token: Option<&str>,
) -> Result<List<Project>, ApiError> {
    let key = |n: Name| in_folder::key(org, folder, &n).map_err(internal);
    let after = page_token.map(|t| name("page_token", t).and_then(key));
    let mut after = after.transpose()?;
    let prefix = in_folder::of(org, folder).map_err(internal)?;
    let mut page = Page::new(page_size);
    loop {
        let read = pages::rows(st, &prefix, after.as_ref(), pages::size(page_size)).await?;
        for entries in read.rows.chunks(TOGETHER) {
            for project in found(st, (org, folder), entries).await? {
                if !page.push(project.metadata.name.to_string(), project) {
                    return Ok(page.end(None));
                }
            }
        }
        if !read.more {
            return Ok(page.end(None));
        }
        after = read.rows.last().map(|(key, _)| key.clone());
    }
}

/// The projects of `entries`, at most [`TOGETHER`], that are in `folder` as their records say.
async fn found(
    st: &AppState,
    (org, folder): (&Name, &Name),
    entries: &[(Key, Versioned)],
) -> Result<Vec<Project>, ApiError> {
    let (mut of, mut keys) = (Vec::new(), Vec::new());
    for (key, _) in entries {
        let project = Node::Project {
            org: org.clone(),
            project: name("project", last_segment(key))?,
        };
        keys.extend([record_key(&project)?, state_key(&project)?]);
        of.push(project);
    }
    let set = ReadSet::new(keys, Vec::new())?;
    let read = st.seam.read_set(set, st.loads.by()).await?;
    let mut read = read.keys.into_iter();
    let mut all = Vec::with_capacity(of.len());
    for (of, (key, entry)) in of.iter().zip(entries) {
        let (record, state) = (read.next().flatten(), read.next().flatten());
        let project = joined::<ProjectSpec, ProjectStatus>(st, of, record, state)?;
        let uid = InFolder::decode(&entry.value).map(|entry| entry.uid);
        let is_its =
            |p: &Project| uid == Ok(p.metadata.uid) && p.spec.parent.as_ref() == Some(folder);
        if let Some(project) = project.filter(is_its) {
            all.push(project);
            continue;
        }
        // Unless the project ended, or was put elsewhere, since the entry was read.
        let now = st.seam.get(key).await?;
        if now.is_some_and(|now| now.revision == entry.revision) {
            let what = "an entry of a folder's projects is of none that is in it: left out";
            st.loads.log_entry(key, what);
        }
    }
    Ok(all)
}

/// Logs that `project` is in a folder and has no entry there, if that is so.
pub(super) async fn look_for_its_entry(st: &AppState, project: &Project) -> Result<(), ApiError> {
    let Some((of, key, entry)) = entry_of(project)? else {
        return Ok(());
    };
    let there = st.seam.get(&key).await?;
    if there.is_some_and(|v| InFolder::decode(&v.value) == Ok(entry)) {
        return Ok(());
    }
    // Both go in one write: it may have ended, or been put elsewhere, since its record was read.
    let Some(record) = st.seam.get(&record_key(&of)?).await? else {
        return Ok(());
    };
    let now: Project = decode_record(st, &of, record)?;
    if now.metadata.uid == entry.uid && now.spec.parent == project.spec.parent {
        let what = "a project in a folder has no entry there: the folder's list does not show it";
        st.loads.log_entry(&key, what);
    }
    Ok(())
}

/// The entries of `folder`, or of every folder of `org`, for who clears them.
pub(super) fn entries(org: &Name, folder: Option<&Name>) -> Result<Prefix, ApiError> {
    let entries = match folder {
        Some(folder) => in_folder::of(org, folder),
        None => in_folder::all(org),
    };
    entries.map_err(internal)
}

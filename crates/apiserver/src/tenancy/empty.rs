//! What an organization must be for somebody to be let into it with no word of anybody in it: empty, and
//! not suspended (#556, #557). Asked when a first code for its super admin is made, and again when
//! that code is used.
//!
//! Whoever writes on this answer does it on the revision of the organization's state key that was read
//! before: a provider, a role binding, a local user, a group of them, a service account, what the organization says of another
//! ([`crate::external`]), a suspension and a super admin each move that key. A project and a folder do
//! not; one that appears meanwhile was made with an administrator's key, as nobody has a role there.

use torngat_api::{Name, Scope};
use torngat_store::{Key, KeyError, Prefix};

use super::delete::suspension_key;
use super::path;
use crate::groups::groups;
use crate::load::given_on;
use crate::pages::DEFAULT_PAGE;
use crate::users::users;
use crate::{ApiError, AppState, suspensions};

/// Refuses what only an empty organization gets once `org` has something. Asked of the keys: what cannot
/// be read is there too. A local user, a service account and what the organization says of another count:
/// whoever is let in as its administrator could make the user a code or the account a key, and so be that
/// user or account where others let them in. Not asked of what lets nobody in by itself: a custom role, a
/// deny rule, a tag, and a code for its super admin that was not used. Nor of an entry of a folder's
/// list, which is there without its project only by damage ([`super::in_folder`]).
pub(crate) async fn refuse_in_use(st: &AppState, org: &Name) -> Result<(), ApiError> {
    let of = Scope::Organization { org: org.clone() };
    let internal = |e: KeyError| ApiError::Internal(e.to_string());
    let folders = Prefix::new("tenancy", ["orgs", org.as_str(), "folders"]).map_err(internal)?;
    let local = Prefix::new("iam", ["orgs", org.as_str(), "local"]).map_err(internal)?;
    let mut has = None;
    for (what, at) in [
        ("an identity provider", given_on(&of, "providers")?),
        ("a role binding", given_on(&of, "bindings")?),
        ("a folder", folders),
        ("a service account", given_on(&of, "serviceaccounts")?),
        (
            "an agreement with another organization",
            given_on(&of, "outside")?,
        ),
        ("a local user", users(org)?),
        ("a group of local users", groups(org)?),
        ("a super admin", local),
    ] {
        if !st.seam.list(&at, None, 1).await?.is_empty() {
            has = Some(what);
            break;
        }
    }
    if has.is_none() {
        has = an_object_of(st, org).await?.map(|_| "a project");
    }
    let Some(what) = has else {
        return Ok(());
    };
    Err(ApiError::NameTaken(format!(
        "{} is not empty, it has {what}: a first code is for an empty organization only. With an \
         administrator's key, `torngat org super-admin-code {org} --recover --out FILE` makes one for any",
        path(&of)
    )))
}

/// The first key of what is under the organization `org` in `tenancy`, but for the entries of its folders'
/// lists: a folder, a project, or what this version does not know.
pub(super) async fn an_object_of(st: &AppState, org: &Name) -> Result<Option<Key>, ApiError> {
    let all = Prefix::new("tenancy", ["orgs", org.as_str()]);
    let all = all.map_err(|e| ApiError::Internal(e.to_string()))?;
    let entries = super::in_folder::entries(org, None)?;
    let mut after = None;
    loop {
        let rows = st.seam.list(&all, after.as_ref(), DEFAULT_PAGE).await?;
        let Some((last, _)) = rows.last() else {
            return Ok(None);
        };
        after = Some(last.clone());
        let mut keys = rows.into_iter().map(|(key, _)| key);
        if let Some(found) = keys.find(|key| !key.has_prefix(&entries)) {
            return Ok(Some(found));
        }
    }
}

/// Refuses while `of` is suspended, whether the suspension can be read or not.
pub(crate) async fn refuse_suspended(st: &AppState, of: &Scope) -> Result<(), ApiError> {
    match st.seam.get(&suspension_key(of)?).await? {
        Some(v) => Err(ApiError::suspended(of, suspensions::read(&v))),
        None => Ok(()),
    }
}

//! What an organization must be for somebody to be let into it with no word of anybody in it: empty, and
//! not frozen (#556, #557). Asked when a first code for its emergency account is made, and again when
//! that code is used.
//!
//! Whoever writes on this answer does it on the revision of the organization's state key that was read
//! before: a provider, a role binding, a service account, what the organization says of another
//! ([`crate::outside`]), a freeze and an emergency account each move that key. A project and a folder do
//! not; one that appears meanwhile was made with an administrator's key, as nobody has a role there.

use torngat_api::{Name, Scope};
use torngat_store::{KeyError, Prefix};

use super::delete::freeze_key;
use super::path;
use crate::load::given_on;
use crate::{ApiError, AppState, freezes};

/// Refuses what only an empty organization gets once `org` has something. Asked of the keys: what cannot
/// be read is there too. A service account and what the organization says of another count: whoever is
/// let in as its administrator could make the account a key, and so be that account where others let it
/// in. Not asked of what lets nobody in by itself: a custom role, a deny rule, a tag, and a code for its
/// emergency account that was not used.
pub(crate) async fn refuse_in_use(st: &AppState, org: &Name) -> Result<(), ApiError> {
    let of = Scope::Organization { org: org.clone() };
    let internal = |e: KeyError| ApiError::Internal(e.to_string());
    let folders = Prefix::new("tenancy", ["orgs", org.as_str(), "folders"]).map_err(internal)?;
    let any = Prefix::new("tenancy", ["orgs", org.as_str()]).map_err(internal)?;
    let local = Prefix::new("iam", ["orgs", org.as_str(), "local"]).map_err(internal)?;
    for (what, at) in [
        ("an identity provider", given_on(&of, "providers")?),
        ("a role binding", given_on(&of, "bindings")?),
        ("a folder", folders),
        ("a project", any),
        ("a service account", given_on(&of, "serviceaccounts")?),
        (
            "an agreement with another organization",
            given_on(&of, "outside")?,
        ),
        ("an emergency account", local),
    ] {
        if !st.seam.list(&at, None, 1).await?.is_empty() {
            return Err(ApiError::NameTaken(format!(
                "{} is not empty, it has {what}: a first code is for an empty organization only. With \
                 an administrator's key, `torngat org emergency-code {org} --recover --out FILE` makes one \
                 for any",
                path(&of)
            )));
        }
    }
    Ok(())
}

/// Refuses while `of` is frozen, whether the freeze can be read or not.
pub(crate) async fn refuse_frozen(st: &AppState, of: &Scope) -> Result<(), ApiError> {
    match st.seam.get(&freeze_key(of)?).await? {
        Some(v) => Err(ApiError::frozen(of, freezes::read(&v))),
        None => Ok(()),
    }
}

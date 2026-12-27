//! Which identity providers an organization's people sign in with in a browser (#558): what the pages of
//! the sign-in ask before anybody is known. [`super::let_in`] bounds it as every other request of a
//! stranger.
//!
//! - Anybody learns where the people of an organization sign in, by its name (owner, Q816 a). Where there
//!   is nothing to tell, the answer is one: no such organization, one without a provider for browsers, one
//!   whose providers are disabled. It counts as a refusal of the address that asked, so names are not
//!   tried one after another.
//! - It is read as the providers of a token are ([`SignIn::providers_of`]), and so at most once a second for
//!   an organization.

use torngat_api::identity::SignInProviders;

use super::*;

pub(crate) const PATH: &str = "/v1/orgs/{org}/signIn";

/// `GET /v1/orgs/{org}/signIn`.
pub(crate) async fn list(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
) -> Result<Show<SignInProviders>, ApiError> {
    let known = by.by.providers_of(&by.state.seam, &org).await?;
    let providers = known.of_the_web()?;
    if providers.is_empty() {
        by.found_nothing.store(true, Ordering::Relaxed);
    }
    Ok(Show(SignInProviders { providers }))
}

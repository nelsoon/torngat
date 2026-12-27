//! Which service accounts of other organizations an organization's own one trusts (#559).
//!
//! They are to come to act as it, and that is said in its record ([`torngat_iam::AccountRecord`]), so
//! they end with it and every write of one is a write of the account ([`crate::service_accounts`]).
//! No decision reads them yet.
//!
//! A trust is made only of what holds then: both organizations agree ([`crate::outside`]), and the other
//! one allows its account in here with the reference that the request has ([`crate::allowed`]). What the
//! other organization changes later is not written here, so whoever is to act on a trust compares all of it
//! again.

use axum::extract::{Extension, Path, State};
use torngat_api::outside::{AccountTrust, TrustAccountRequest};
use torngat_api::view::Empty;
use torngat_api::{Etag, Name};
use torngat_iam::StoredTrust;
use torngat_store::Condition;

use crate::allowed::allowed_with;
use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::Params;
use crate::handlers::{DeleteQuery, body, name, now, query};
use crate::outside::{Others, agreed_with};
use crate::role_bindings::shown_author;
use crate::service_accounts::{AccountName, Change, kept, write};
use crate::tenancy::Body;
use crate::{ApiError, AppState};

/// A service account of another organization, as a path names it.
#[derive(Clone)]
pub(crate) struct Trusted {
    org: Name,
    account: Name,
}

impl Trusted {
    fn parse(org: &str, account: &str) -> Result<Self, ApiError> {
        Ok(Self {
            org: name("other organization", org)?,
            account: name("trusted service account", account)?,
        })
    }

    pub(crate) fn path(&self) -> String {
        format!("orgs/{}/serviceAccounts/{}", self.org, self.account)
    }

    pub(crate) fn is(&self, trust: &StoredTrust) -> bool {
        trust.names(&self.org, &self.account)
    }

    /// The trust in it that an account of `at` can have with what `asked` says, and the condition that
    /// all of it still holds. One refusal for every reason: which one it is would tell what the other
    /// organization has.
    pub(crate) async fn looked_up(
        &self,
        st: &AppState,
        at: &Name,
        by: &Authorized,
        asked: &TrustAccountRequest,
    ) -> Result<(StoredTrust, Condition), ApiError> {
        let refused = || {
            ApiError::FailedPrecondition(format!(
                "{} cannot be trusted in orgs/{at} with this reference: both organizations must have \
                 agreed that the people of orgs/{} may come to orgs/{at}, and orgs/{} must have \
                 allowed this account there with it",
                self.path(),
                self.org,
                self.org
            ))
        };
        let others = Others::from([(self.org.clone(), [].into())]);
        let mut agreed = agreed_with(st, at, &others, st.loads.by()).await?;
        // Its state key was read before the rest, and every change of the rest puts it again.
        let home = agreed.remove(&self.org).ok_or_else(refused)?;
        let found = allowed_with(st, (&self.org, &self.account), at, &asked.reference).await?;
        let trust = StoredTrust {
            organization: self.org.clone(),
            organization_uid: home.uid(),
            account: self.account.clone(),
            account_uid: found.ok_or_else(refused)?,
            reference: asked.reference.clone(),
            create_time: now(),
            created_by: by.principal().author(),
        };
        Ok((trust, home.as_read()))
    }
}

/// `trust` as whoever may read the account reads it.
pub(crate) fn shown(trust: StoredTrust) -> AccountTrust {
    let StoredTrust {
        organization,
        organization_uid: _,
        account,
        account_uid: _,
        reference,
        create_time,
        created_by,
    } = trust;
    AccountTrust {
        organization,
        account,
        reference,
        create_time,
        created_by: shown_author(created_by),
    }
}

pub async fn put_account_trust(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account, other, trusted)): Path<(String, String, String, String)>,
    b: Body<TrustAccountRequest>,
) -> Result<Show<AccountTrust>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let of = Trusted::parse(&other, &trusted)?;
    let asked = body(b)?;
    TrustAccountRequest::validate_between(&a.org, &of.org)?;
    let (account, _) = write(&st, by, a, Change::Trust(of.clone(), asked)).await?;
    let made = kept(account)?.trusts.into_iter().find(|t| of.is(t));
    let made = made.ok_or_else(|| ApiError::Internal("no trust was stored".into()))?;
    Ok(Show(shown(made)))
}

/// Takes a trust away. With the account's etag, only from the account as it was seen.
pub async fn delete_account_trust(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, account, other, trusted)): Path<(String, String, String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let a = AccountName::parse(&org, &account)?;
    let of = Trusted::parse(&other, &trusted)?;
    let change = Change::EndTrust(of, query(q)?.etag.map(Etag));
    write(&st, by, a, change).await?;
    Ok(Show(Empty {}))
}

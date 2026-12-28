//! A person's sign-in by the code that their provider gave the browser (#558): the token is asked for
//! here, with the secret of the organization's client, and then checked as any other.
//!
//! - All of it goes by one read of the provider's record: which secret is opened (at that revision
//!   alone), the client, whose certificate is trusted, whose keys and token endpoint are used, and what
//!   the token is checked against. A record that changed before the secret was opened is read again; one
//!   that changed later changes nothing here, and the exchange finds it.
//! - Nothing of the provider's answer but the token is used, told or logged.
//! - What ends before the code is sent says so ([`ApiError::says_nothing_was_done`]). After that a code is
//!   never sent again.

use torngat_oidc::{Code, CodeError};
use torngat_seam::{OpError, ProviderAt};

use super::*;
use crate::auth::exchange::Taken;

/// How long one sign-in waits for its provider's keys, before the code is sent and again after it: a
/// program that was just started holds none.
const KEYS_WITHIN: Duration = Duration::from_secs(5);
/// How long all of it takes at most before the code is sent, the keys and the opening of the secret.
const OPENED_WITHIN: Duration = Duration::from_secs(8);
/// How often the provider's record is read for one sign-in while it changes.
const READ_AT_MOST: usize = 3;

/// What the pages of the sign-in send of it.
pub(crate) struct SentCode {
    pub(crate) provider: Name,
    pub(crate) code: Zeroizing<String>,
    /// Of PKCE.
    pub(crate) code_verifier: Zeroizing<String>,
    /// What the page asked the provider with.
    pub(crate) nonce: String,
}

impl SentCode {
    /// Whether they have the form that a page's have. What the provider makes of them is its own.
    pub(crate) fn is_well_formed(&self) -> bool {
        let unreserved = |c: u8| c.is_ascii_alphanumeric() || b"-._~".contains(&c);
        // RFC 6749, A.11, and RFC 7636, 4.1.
        let code = !self.code.is_empty() && self.code.bytes().all(|c| (b' '..=b'~').contains(&c));
        let verifier = &self.code_verifier;
        code && (43..=128).contains(&verifier.len())
            && verifier.bytes().all(unreserved)
            && self.nonce.starts_with(WEB_NONCE_PREFIX)
    }
}

/// What `ask` finds, asked again and again while it is nothing, [`KEYS_WITHIN`] at most.
pub(crate) async fn awaited<T>(ask: impl Fn() -> Option<T>) -> Option<T> {
    let asked = async {
        loop {
            if let Some(found) = ask() {
                return found;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    };
    tokio::time::timeout(KEYS_WITHIN, asked).await.ok()
}

impl Known {
    /// The provider `name` and its organization, for a sign-in with a code: one that is not disabled and
    /// has a client of the web interface with a secret. `401` where there is none, whatever is missing.
    fn finishes(&self, name: &Name) -> Result<(Uuid, &Vouches), ApiError> {
        let found = match &*self.providers {
            Providers::None => None,
            Providers::Unreadable => return Err(ApiError::SignInUnchecked),
            Providers::Of {
                organization,
                providers,
            } => {
                let by = providers.iter().find(|v| v.name == *name);
                by.filter(|v| v.of_the_web().is_some() && v.has_secret)
                    .map(|by| (*organization, by))
            }
        };
        found.ok_or(match self.old {
            true => ApiError::SignInUnchecked,
            false => ApiError::Unauthenticated,
        })
    }
}

impl SignIn {
    /// The provider `name` of `org`, to sign in with a code: before anything is kept busy for it.
    pub(crate) async fn finishing(
        &self,
        seam: &Seam,
        org: &Name,
        name: &Name,
    ) -> Result<Known, ApiError> {
        let known = self.providers_of(seam, org).await?;
        known.finishes(name)?;
        Ok(known)
    }

    /// Who signed in with `sent`, at a provider of `org` that is among those `known`; and the token that
    /// says so, to be checked again. `place` is kept to the end of the request to the provider.
    pub(crate) async fn by_code(
        &self,
        seam: &Seam,
        org: &Name,
        mut known: Known,
        sent: &SentCode,
        place: Arc<Taken>,
    ) -> Result<(Presented, Checked), ApiError> {
        let name = &sent.provider;
        // Before the code is sent: the secret, opened for the provider's record as it is known, which is read
        // again if it changed; and the keys and the endpoint of that one.
        let opened = async {
            for _ in 0..READ_AT_MOST {
                let (organization, by) = known.finishes(name)?;
                let record = by.record(organization);
                let keys = awaited(|| self.0.keys.keys(record, std::time::Instant::now()));
                // To ask again at once would only wait as long again.
                let none = || not_finished(org, by, &"its keys did not come in time");
                let keys = keys.await.ok_or_else(none)?;
                if !keys.exchanges_codes() {
                    return Err(not_finished(org, by, &CodeError::NoEndpoint));
                }
                let at = ProviderAt {
                    organization: org.clone(),
                    provider: by.name.clone(),
                    revision: by.stamp.revision.ok_or(ApiError::Unauthenticated)?,
                };
                match seam.open_provider_secret(at).await {
                    Ok(secret) => {
                        // The record is as it is known, however old the list is.
                        known.old = false;
                        return Ok((known, keys, secret));
                    }
                    Err(OpError::Conflict(_)) => {
                        known = Known {
                            providers: Arc::new(read(seam, org).await?),
                            old: false,
                        };
                    }
                    // Taken away since.
                    Err(OpError::NotFound(_)) => return Err(ApiError::Unauthenticated),
                    Err(e) => {
                        let over = not_finished(org, by, &e);
                        // For a moment: the same request again can do.
                        let now = ApiError::from(e).is_unanswered();
                        return Err(if now { ApiError::SignInUnchecked } else { over });
                    }
                }
            }
            Err(ApiError::SignInUnchecked)
        };
        let opened = tokio::time::timeout(OPENED_WITHIN, opened).await;
        let (known, keys, secret) = opened.map_err(|_| ApiError::SignInUnchecked)??;
        let (organization, by) = known.finishes(name)?;
        let (web, client) = (self.web(), by.web_client.as_deref());
        let (web, client) = web.zip(client).ok_or(ApiError::Unauthenticated)?;
        let code = Code {
            client_id: client,
            client_secret: secret.expose(),
            code: &sent.code,
            code_verifier: &sent.code_verifier,
            redirect_uri: &web.return_address(org, &by.name),
        };
        let given = self
            .0
            .keys
            .id_token(by.record(organization), &keys, &code, place)
            .await;
        let given = given.map_err(|e| match e {
            CodeError::Refused => ApiError::Unauthenticated,
            e => not_finished(org, by, &e),
        })?;
        let presented = Presented {
            by: self.clone(),
            token: Token(Arc::new(Zeroizing::new(given.expose().as_bytes().to_vec()))),
            organization: org.clone(),
            nonce: Some(sent.nonce.as_str().into()),
        };
        let uid = by.uid;
        // The provider may sign with a key that is on its way.
        let checked = awaited(|| match presented.check_as_known(&known) {
            Err(ApiError::SignInUnchecked) => None,
            checked => Some(checked),
        });
        let checked = checked.await.ok_or(ApiError::SignInNotFinished)??;
        if checked.person.provider_uid != uid {
            return Err(ApiError::Unauthenticated);
        }
        Ok((presented, checked))
    }
}

/// A sign-in at the provider `by` of `org` is over without a token, for what is not the person's to mend.
/// Its administrators have this line of the log alone (#558).
fn not_finished(org: &Name, by: &Vouches, why: &dyn fmt::Display) -> ApiError {
    tracing::warn!(%org, provider = %by.name, %why, "a sign-in with a provider's code was not finished");
    ApiError::SignInNotFinished
}

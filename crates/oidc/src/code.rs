//! A person's sign-in finished here, at a provider that asks our client for a secret: the code that
//! the provider gave the browser, exchanged for the ID token.
//!
//! One request, sent once: a code works once. It goes where the provider's own discovery document
//! says (kept with its keys, [`KeySet`](crate::KeySet)), by the rules of their fetch
//! (`crate::fetch`): to an address that was checked, no redirect followed, in the same times. Of the
//! answer the ID token is taken and nothing else. Of one that refuses, one word is compared with a
//! constant and none is kept or told: a provider may repeat in it what it was sent.

use hyper::{StatusCode, Uri};
use serde::Deserialize;
use tokio::time::timeout;
use torngat_fetch::form;
use zeroize::Zeroizing;

use crate::fetch::{Failed, FetchError, Fetcher, MAX_DOCUMENT_BYTES, read, unreachable};

/// A code and what the provider asks with it.
pub struct Code<'a> {
    pub client_id: &'a str,
    pub client_secret: &'a str,
    pub code: &'a str,
    /// Of PKCE (RFC 7636): what the browser that began the sign-in kept.
    pub code_verifier: &'a str,
    /// The address that the provider sent the browser back to.
    pub redirect_uri: &'a str,
}

/// Three of these are secrets.
impl std::fmt::Debug for Code<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Code(<redacted>)")
    }
}

/// The ID token of a provider's answer, checked by nobody yet. Erased when dropped.
pub struct IdToken(Zeroizing<String>);

impl std::fmt::Debug for IdToken {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IdToken(<redacted>)")
    }
}

impl IdToken {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

/// Why a code gave no ID token. Nothing of an answer is in it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum CodeError {
    /// Nothing was sent. The provider is disabled, the keys are not of its record's, or
    /// [`KeySet::exchanges_codes`](crate::KeySet::exchanges_codes) says no.
    #[error("the provider has no token endpoint that takes a client's secret in the form")]
    NoEndpoint,
    /// As [`FetchError::Unreachable`]. The code may be used up.
    #[error("the provider cannot be reached")]
    Unreachable,
    /// This code, its verifier or its return address (`invalid_grant`, RFC 6749, 5.2).
    #[error("the provider refused the code")]
    Refused,
    /// Our client or its request, its secret deleted there, say; or a refusal that does not say. No
    /// other code would do.
    #[error("the provider refused the client")]
    Client,
    #[error("the provider answered something else than an ID token")]
    NoToken,
}

impl From<Failed> for Failed<CodeError> {
    fn from(failed: Failed) -> Self {
        let error = match failed.error {
            FetchError::Unreachable => CodeError::Unreachable,
            FetchError::NotADocument => CodeError::NoToken,
        };
        let why = failed.why;
        Self { error, why }
    }
}

/// What is read of an answer (RFC 6749, 5.1): the parser skips the rest, other tokens among it.
#[derive(Deserialize)]
struct Given {
    id_token: String,
}

/// The word of an answer that refuses (RFC 6749, 5.2).
#[derive(Deserialize)]
struct Refusal<'a> {
    error: &'a str,
}

impl Fetcher {
    /// The ID token that the provider gives for `code` at `endpoint`. `place` is held by a name
    /// lookup until its thread has ended.
    pub(crate) async fn redeem(
        &self,
        ca: Option<&str>,
        endpoint: &Uri,
        code: &Code<'_>,
        place: impl Send + 'static,
    ) -> Result<IdToken, Failed<CodeError>> {
        timeout(self.total, self.redeem_within(ca, endpoint, code, place))
            .await
            .map_err(|_| unreachable("the time for the answer is over"))?
    }

    async fn redeem_within(
        &self,
        ca: Option<&str>,
        endpoint: &Uri,
        code: &Code<'_>,
        place: impl Send + 'static,
    ) -> Result<IdToken, Failed<CodeError>> {
        let form = form(&[
            ("grant_type", "authorization_code"),
            ("code", code.code),
            ("redirect_uri", code.redirect_uri),
            ("client_id", code.client_id),
            ("client_secret", code.client_secret),
            ("code_verifier", code.code_verifier),
        ]);
        let tls = self.tls(ca)?;
        let answer = self.dial(&tls).post(endpoint, form, place).await;
        let answer = answer.map_err(|e| unreachable(e.kind()))?;
        let failed = |error, why| Err(Failed { error, why });
        // What a refusal is unless it says that the code is at fault. A 403 is none of RFC 6749's, but
        // a provider is reported to answer a used code so.
        let refusal = match answer.status() {
            StatusCode::OK => None,
            StatusCode::BAD_REQUEST | StatusCode::UNAUTHORIZED => Some(CodeError::Client),
            StatusCode::FORBIDDEN => Some(CodeError::NoToken),
            _ => {
                return failed(
                    CodeError::NoToken,
                    "a status other than 200, 400, 401 and 403",
                );
            }
        };
        let answer = read(answer, MAX_DOCUMENT_BYTES).await;
        if let Some(otherwise) = refusal {
            let answer = match answer {
                Err(cut) if cut.error == FetchError::Unreachable => return Err(cut.into()),
                read => read.unwrap_or_default(),
            };
            return match serde_json::from_slice::<Refusal<'_>>(&answer) {
                Ok(Refusal {
                    error: "invalid_grant",
                }) => failed(CodeError::Refused, "invalid_grant"),
                Ok(_) => failed(otherwise, "a refusal other than invalid_grant"),
                Err(_) => failed(otherwise, "a refusal that does not say why"),
            };
        }
        let answer = answer?;
        // The parser's error is dropped: it can quote the answer.
        match serde_json::from_slice::<Given>(&answer) {
            Ok(given) => Ok(IdToken(Zeroizing::new(given.id_token))),
            Err(_) => failed(CodeError::NoToken, "no ID token in the answer"),
        }
    }
}

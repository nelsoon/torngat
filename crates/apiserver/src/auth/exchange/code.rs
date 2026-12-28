//! The grant `provider_code` of the exchange (#558, Q823 b): the pages of the sign-in hand over the code
//! that an identity provider gave the browser, where the organization's client there has a secret.
//!
//! Nobody is known yet, so [`super::super::emergency::let_in`] lets the request in, with its bounds, and a
//! body of [`MAX_BODY`] at most. [`crate::tokens::code`] finds out who they are; from there on it is the
//! exchange of a token of the web interface, by the same code.
//!
//! The provider is waited for, up to 10 seconds, so these have places of their own ([`AT_ONCE_EACH`],
//! [`AT_ONCE`]), taken once it is known that the organization has such a provider: made-up names keep
//! nobody out, and a slow provider keeps none of the other sign-ins out. All of it from there on is in a
//! task of its own, with its place: a browser that leaves does not cut it after the code was used, and a
//! refusal counts against its address all the same.

use super::super::emergency::Stranger;
use super::*;
use crate::tokens::Known;
use crate::tokens::code::SentCode;

/// Sign-ins with a code at once in one organization, and in one program. Chosen, not measured.
pub const AT_ONCE_EACH: usize = 2;
pub const AT_ONCE: usize = 8;
/// The longest body with a code, which some providers make long. Chosen, not measured.
pub(crate) const MAX_BODY: usize = 4 << 10;

/// A session at `org` for whoever the provider says that the code is of.
pub(super) async fn session_by(
    by: Stranger,
    org: Name,
    client: Name,
    sent: SentCode,
) -> Result<NewSession, ApiError> {
    if client.as_str() != WEB_CLIENT || !sent.is_well_formed() {
        return Err(ApiError::InvalidArgument(
            "a code is exchanged for the client web alone, with the code_verifier and the nonce of \
             its sign-in, which begins with torngatw1."
                .into(),
        ));
    }
    let (gate, tokens) = (by.gate(), by.tokens());
    let check = tokens.code()?;
    let known = tokens.finishing(&gate.state.seam, &org, &sent.provider);
    let known = known.await?;
    let place = Arc::new(tokens.exchanges().codes.take(&org)?);
    let made = tokio::spawn(async move {
        let made = made(by, org, client, known, sent, place).await;
        // Here, where a sender who left is counted too: the gate counts what it answers.
        if let (Some(check), Err(e)) = (check, &made)
            && e.is_unauthenticated()
        {
            check.refused(Instant::now());
        }
        made
    });
    made.await
        .map_err(|e| ApiError::Internal(format!("a sign-in with a code stopped: {e}")))?
}

/// The session, once there is a `place` for it.
async fn made(
    by: Stranger,
    org: Name,
    client: Name,
    known: Known,
    sent: SentCode,
    place: Arc<Taken>,
) -> Result<NewSession, ApiError> {
    let (gate, tokens) = (by.gate(), by.tokens());
    let found = tokens.by_code(&gate.state.seam, &org, known, &sent, place.clone());
    let (token, checked) = found.await?;
    let exchange = Exchange {
        gate: gate.clone(),
        caller: checked.into(),
        again: Again::by(
            gate.state.clone(),
            Credential::Token(token),
            KeyCheck::Current,
        ),
        source: by.source(),
        of_browser: true,
        with_a_code: true,
        _arriving: place,
    };
    let made = exchange.make(client, None).await;
    // The code is used up: the same request again would help nobody.
    made.map_err(|e| match e.is_the_server_s() || e.says_come_again() {
        true => {
            tracing::warn!(%org, error = %e, "a sign-in with a provider's code made no session");
            ApiError::SignInNotFinished
        }
        false => e,
    })
}

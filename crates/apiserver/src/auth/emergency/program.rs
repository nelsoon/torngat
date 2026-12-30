//! The sign-in of a program on the person's computer (`torngat login --emergency`), in two requests. The
//! program makes a secret and opens the sign-in's page with that secret's hash. The page has a passkey answer
//! a challenge that was given for this program ([`give_code`]) and gets a code, no session, which it hands to
//! the program; that sends it with its secret for the session ([`redeem`]). The rules of [`super`] hold here
//! too.
//!
//! - The code passes through a page and a browser. It is worth nothing without the secret, which neither has,
//!   and is over after a minute.
//! - It does once. Nothing remembers a used one: that a passkey was shown is written before the code is given,
//!   and the code is for the account as it was then, by how often it was used. The session is written with
//!   the account, used once more, on the condition that both of its records are still those read. So of two
//!   at once one is written, whatever program they reach, and any other use, a changed passkey or a recovery
//!   ends the code. The seal is of one program, whose restart ends it too.
//! - An answer to that lost its way is not told again: the session is there for its hour at most, or until the
//!   next sign-in takes its place.
//! - [`redeem`] is of the listener for programs, as the session is: a bearer, never a cookie. One answer to
//!   all that does not hold: `401`.

use torngat_api::emergency::{EmergencyProgramCode, RedeemEmergencyProgramCode};
use zeroize::Zeroizing;

use super::*;

pub(crate) const SIGN_IN: &str = "/v1/orgs/{org}/emergency:signInProgram";
pub(crate) const REDEEM: &str = "/v1/orgs/{org}/emergency:redeem";
/// What such a session is called.
const CLIENT: &str = "cli";

/// `POST /v1/orgs/{org}/emergency:signInProgram`: a code for the program that the challenge was given for.
pub(crate) async fn give_code(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    q: Params<AccountQuery>,
    asked: Body<EmergencySignInRequest>,
) -> Result<Show<EmergencyProgramCode>, ApiError> {
    let of = AccountQuery::of(q, org)?;
    let asked = body(asked)?;
    let answer = answered(&asked)?;
    // In a task of its own, as a browser's is.
    let made = tokio::spawn(async move { by.code_for(&of, &asked.sealed, &answer).await });
    let code = made.await.map_err(|e| stopped(&e))??;
    Ok(Show(EmergencyProgramCode {
        code,
        expires_in: expires_in(),
    }))
}

/// `POST /v1/orgs/{org}/emergency:redeem`: the session, for whoever has the code and its secret.
pub(crate) async fn redeem(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    q: Params<AccountQuery>,
    asked: Body<RedeemEmergencyProgramCode>,
) -> Result<NewSession, ApiError> {
    let of = AccountQuery::of(q, org)?;
    let RedeemEmergencyProgramCode { code, secret } = body(asked)?;
    let secret = Zeroizing::new(secret);
    let made = tokio::spawn(async move { by.redeem(&of, &code, &secret).await });
    made.await.map_err(|e| stopped(&e))?
}

fn stopped(why: &tokio::task::JoinError) -> ApiError {
    ApiError::Internal(format!("a program's sign-in stopped: {why}"))
}

impl Stranger {
    async fn code_for(
        &self,
        of: &Of,
        sealed: &str,
        answer: &SignInAnswer,
    ) -> Result<String, ApiError> {
        let how: (Check, After) = (Passkeys::finish_program, Account::proved);
        let shown = self.shown(of, sealed, answer, how).await?;
        let (found, after) = (shown.found, shown.after);
        let (code, id) = (found.code.as_ref(), &answer.credential_id);
        let given = self
            .passkeys()?
            .code_for(sealed, &after, code, id, found.generation(), shown.at)
            .map_err(|why| self.refused(of, why))?;
        let writes = found.recording(&of.org, &after, &shown.used)?;
        let whose = found.whose();
        self.write(of, found, writes, None).await?;
        let what = format!("a passkey of {} was used to sign a program in", of.whose());
        self.log(&of.org, whose, &what);
        Ok(given)
    }

    async fn redeem(&self, of: &Of, code: &str, secret: &str) -> Result<NewSession, ApiError> {
        let (at, not) = (now(), |why| self.unknown(of, why));
        let given = self.passkeys()?.redeemed(of.bound(), code, secret, at);
        let given = given.map_err(not)?;
        let found = self.found(of, given.account()).await?;
        let account = found.account().ok_or(ApiError::Unauthenticated)?;
        let after = account.redeemed(&given, found.code.as_ref(), found.generation(), at);
        let (after, used) = after.map_err(not)?;
        let shown = Shown {
            found,
            after,
            used,
            at,
        };
        match self.session(of, shown, CLIENT).await {
            // Its records changed since they were read: another was before it.
            Err(ApiError::FailedPrecondition(_)) => Err(not(Refused::Code)),
            made => made,
        }
    }
}

//! How the emergency account gets a passkey, in three requests of the sign-in's pages. With a code that the
//! platform's operator made ([`crate::platform::emergency_codes`]), which each of them brings, the passkey
//! becomes the only one of the account; without, one more. The rules of [`super`] hold for them too.
//!
//! - A code that is not the newest, is over or was used is told as a sign-in that did not hold is:
//!   `401`, whether there is such an organization or not. What else keeps it from being used is said, as
//!   whoever asks has it.
//! - The passkey is bound to the code and the page: each challenge is sealed for the organization, the
//!   account and the code, and an answer from another origin than the sign-in's pages is refused.
//! - With a code nothing is written before the last request, in which the new passkey signed in once.
//!   Without one, the first records that a passkey was shown for this. The last write is on the records of
//!   the account and of the organization's state as they were read. With a code it puts that state again,
//!   and takes the account's session away, always.
//! - A first code makes somebody administrator with no word of anybody in the organization, so that the
//!   organization is empty and not frozen is asked again each time. A recovery's is not held by either.
//!
//! Without a code the first request brings the answer of a passkey that the account has, to a challenge that
//! was given for this and signs nobody in. The session's cookie is not looked at: a passkey can be made on
//! the sign-in's pages alone, and that cookie is of the application's. What is sealed for the other two is
//! for the account, the code it is open by and how often its passkeys had changed, so a recovery or any
//! other change of them ends it; and nothing is told by them to whoever was not given it. A frozen
//! organization's account gets no passkey so.

use torngat_accounts::{CodeKind, Enrolling, EnrolmentAnswer, EnrolmentCode};
use torngat_api::emergency::{
    BeginEmergencyEnrolment, ConfirmEmergencyEnrolment, EmergencyEnrolment, EnrolEmergencyPasskey,
};
use torngat_api::view::Empty;

use super::*;
use crate::tenancy::delete::state_as;

pub(crate) const BEGIN: &str = "/v1/orgs/{org}/emergency:beginEnrolment";
pub(crate) const ENROL: &str = "/v1/orgs/{org}/emergency:enrol";
pub(crate) const CONFIRM: &str = "/v1/orgs/{org}/emergency:confirmEnrolment";
/// The three routes. They have places of their own.
pub(super) const PATHS: [&str; 3] = [BEGIN, ENROL, CONFIRM];

/// `POST /v1/orgs/{org}/emergency:beginEnrolment`: the challenge for a new passkey.
pub(crate) async fn begin(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    asked: Body<BeginEmergencyEnrolment>,
) -> Result<Show<EmergencyEnrolment>, ApiError> {
    let asked = body(asked)?;
    asked.validate().map_err(invalid)?;
    let (who, has) = match asked.answer {
        // In a task of its own, as a sign-in is.
        Some(answer) => {
            let (by, org) = (by.clone(), org.clone());
            let shown = tokio::spawn(async move { by.by_passkey(&org, &answer).await });
            shown.await.map_err(|e| stopped(&e))??
        }
        None => {
            let code = asked.code.unwrap_or_default();
            (by.by_code(&org, &code).await?.who, Vec::new())
        }
    };
    let shown = format!("{org} emergency");
    let asked = by.passkeys()?.begin_enrolment(&who, &shown, &has, now());
    let asked = asked.map_err(|e| not_made(&e))?;
    let has = has.iter().map(|p| text(p.credential_id()));
    let kinds = asked.options["publicKey"]["pubKeyCredParams"].as_array();
    let kinds = kinds
        .into_iter()
        .flatten()
        .filter_map(|k| k["alg"].as_i64());
    Ok(Show(EmergencyEnrolment {
        challenge: part(&asked, "/challenge")?,
        rp_id: part(&asked, "/rp/id")?,
        user_id: part(&asked, "/user/id")?,
        user_name: part(&asked, "/user/name")?,
        algorithms: kinds.collect(),
        exclude_credentials: has.collect(),
        sealed: asked.sealed,
        expires_in: expires_in(),
    }))
}

/// `POST /v1/orgs/{org}/emergency:enrol`: the challenge for one sign-in with the new passkey, which is
/// inside it and nowhere else.
pub(crate) async fn enrol(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    asked: Body<EnrolEmergencyPasskey>,
) -> Result<Show<EmergencyChallenge>, ApiError> {
    let asked = body(asked)?;
    let answer = EnrolmentAnswer {
        client_data_json: bytes(&asked.client_data_json)?,
        attestation_object: bytes(&asked.attestation_object)?,
    };
    let taken = by.taken(&org, asked.code.as_deref(), &asked.sealed);
    let taken = taken.await?;
    let next = by
        .passkeys()?
        .enrol(&taken.who, &asked.sealed, &answer, now());
    let next = next.map_err(|why| not_taken(&org, why))?;
    by.is_still_fit(&org, &taken).await?;
    to_sign(next)
}

/// `POST /v1/orgs/{org}/emergency:confirmEnrolment`: the passkey is the account's from here on.
pub(crate) async fn confirm(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    asked: Body<ConfirmEmergencyEnrolment>,
) -> Result<Show<Empty>, ApiError> {
    let asked = body(asked)?;
    asked.validate()?;
    // In a task of its own, as a sign-in is.
    let made = tokio::spawn(async move { by.confirmed(&org, &asked).await });
    made.await.map_err(|e| stopped(&e))??;
    Ok(Show(Empty {}))
}

fn stopped(why: &tokio::task::JoinError) -> ApiError {
    ApiError::Internal(format!("an enrolment stopped: {why}"))
}

/// An enrolment that may go on.
struct Taken {
    /// `None`: the account does it by itself.
    code: Option<(EnrolmentCode, CodeRecord)>,
    who: Enrolling,
    found: Found,
}

impl Taken {
    fn needs(&self) -> Needs {
        match self.code.as_ref().map(|(_, record)| record.kind()) {
            Some(CodeKind::First) => Needs::Empty,
            Some(CodeKind::Recovery) => Needs::Nothing,
            None => Needs::NotFrozen,
        }
    }
}

impl Stranger {
    /// By `code`; without one, by what is `sealed`, which holds only for who the account is found to be.
    async fn taken(&self, org: &Name, code: Option<&str>, sealed: &str) -> Result<Taken, ApiError> {
        if let Some(code) = code {
            return self.by_code(org, code).await;
        }
        let given = self.passkeys()?.enrols_by_itself(sealed, now());
        given.map_err(|why| self.refused(org, why))?;
        let found = read(&self.gate.state, org).await?;
        let who = found.account();
        let who = who.and_then(|a| a.adds(found.code.as_ref()).ok());
        Ok(Taken {
            code: None,
            // Another organization's, or the account changed: told as one that is over.
            who: who.ok_or_else(ask_again)?,
            found,
        })
    }

    /// To ask once what is sealed held for `taken`. Without a code nothing before that says that whoever
    /// asks is of this organization, and nobody else is told that it is frozen; with one, it was asked.
    async fn is_still_fit(&self, org: &Name, taken: &Taken) -> Result<(), ApiError> {
        match taken.code {
            Some(_) => Ok(()),
            None => self.is_fit(org, &taken.found, taken.needs()).await,
        }
    }

    async fn by_code(&self, org: &Name, code: &str) -> Result<Taken, ApiError> {
        let not = || self.refused(org, Refused::Code);
        let code = EnrolmentCode::parse(code).ok_or_else(not)?;
        let found = read(&self.gate.state, org).await?;
        let record = found.code.clone().ok_or_else(not)?;
        let who = record.takes(&code, &found.account, now());
        let taken = Taken {
            who: who.map_err(|_| not())?,
            code: Some((code, record)),
            found,
        };
        self.is_fit(org, &taken.found, taken.needs()).await?;
        Ok(taken)
    }

    /// The account shows a passkey that it has, which is recorded as a use. Who enrols the next, and the
    /// passkeys that it is not to be.
    async fn by_passkey(
        &self,
        org: &Name,
        asked: &EmergencySignInRequest,
    ) -> Result<(Enrolling, Vec<Passkey>), ApiError> {
        let (sealed, answer) = (&asked.sealed, answered(asked)?);
        let how: (Check, After) = (Passkeys::finish_proof, Account::proved);
        let shown = self.shown(org, sealed, &answer, how);
        let Shown {
            found, after, used, ..
        } = shown.await?;
        let code = found.code.as_ref();
        let who = after
            .adds(code)
            .and_then(|who| Ok((who, after.passkeys(code)?)));
        let who = who.map_err(|_| ApiError::Unauthenticated)?;
        self.is_fit(org, &found, Needs::NotFrozen).await?;
        self.write(org, found, recording(org, &after, &used)?, None)
            .await?;
        tracing::warn!(%org, source = ?self.source,
            "a passkey of the emergency account of an organization was used to add another");
        after.has_room().map_err(|why| not_taken(org, why))?;
        Ok(who)
    }

    async fn confirmed(
        &self,
        org: &Name,
        asked: &ConfirmEmergencyEnrolment,
    ) -> Result<(), ApiError> {
        let answer = answered(&asked.answer)?;
        let (sealed, name) = (&asked.answer.sealed, &asked.name);
        let taken = self.taken(org, asked.code.as_deref(), sealed).await?;
        let at = now();
        let passkey = self.passkeys()?.confirm(&taken.who, sealed, &answer, at);
        let passkey = passkey.map_err(|why| not_taken(org, why))?;
        self.is_still_fit(org, &taken).await?;
        let needs = taken.needs();
        let Taken { code, found, .. } = taken;
        let with = code.as_ref().map(|(_, record)| record.kind());
        let writes = match (&code, found.account()) {
            (Some((code, record)), _) => {
                let made = record.enrolled(code, &found.account, passkey, name, at);
                let (account, used) = made.map_err(|why| self.refused(org, why))?;
                let mut writes = recording(org, &account, &used)?;
                let of = organization(org);
                let uid = resolved(&of, found.state)?;
                writes.push(state_as(&of, uid, Life::Active)?);
                writes.push(Operation::Delete {
                    key: session_key(org)?,
                });
                writes
            }
            (None, Some(account)) => {
                let (account, used) = account
                    .added(passkey, name, at)
                    .map_err(|why| not_taken(org, why))?;
                recording(org, &account, &used)?
            }
            (None, None) => return Err(ask_again()),
        };
        self.write(org, found, writes, Some(needs)).await?;
        tracing::warn!(%org, source = ?self.source, ?with,
            "a passkey was enrolled for the emergency account of an organization");
        Ok(())
    }
}

/// Why a passkey is not taken: told, as whoever asks has the code or a passkey.
fn not_taken(org: &Name, why: Refused) -> ApiError {
    tracing::info!(%org, ?why, "a passkey for an emergency account was not taken");
    let why = match why {
        Refused::AskAgain | Refused::Challenge => return ask_again(),
        Refused::Full => {
            return ApiError::FailedPrecondition(
                "the account has as many passkeys as it can: have one removed first".into(),
            );
        }
        Refused::NotVerified => "the device did not check who holds it: give it a PIN",
        Refused::NotAsked => "it is of a kind that is not accepted",
        Refused::Origin | Refused::Framed => "it was made on another page than the sign-in's",
        Refused::NameTaken => "another of the account's has that name: begin again with another",
        _ => "its answer does not hold",
    };
    ApiError::FailedPrecondition(format!("the passkey is not taken: {why}"))
}

//! The use of a code that the platform's operator made ([`crate::platform::emergency_codes`]): it makes
//! one passkey the only one of the organization's emergency account, in three requests of the sign-in's
//! pages, each of which brings the code. The rules of [`super`] hold for them too.
//!
//! - A code that is not the newest, is over or was used is told as a sign-in that did not hold is:
//!   `401`, whether there is such an organization or not. What else keeps it from being used is said, as
//!   whoever asks has it.
//! - The passkey is bound to the code and the page: each challenge is sealed for the organization, the
//!   account and the code, and an answer from another origin than `--sign-in-origin` is refused.
//! - Nothing is written before the last request, in which the new passkey signed in once. That write is
//!   on the records of the account and of the organization's state as they were read, puts that state
//!   again, and takes the account's session away, always.
//! - A first code makes somebody administrator with no word of anybody in the organization, so that the
//!   organization is empty and not frozen is asked again each time. A recovery's is not held by either.

use torngat_accounts::{CodeKind, Enrolling, EnrolmentAnswer, EnrolmentCode};
use torngat_api::emergency::{
    BeginEmergencyEnrolment, ConfirmEmergencyEnrolment, EmergencyEnrolment, EnrolEmergencyPasskey,
};
use torngat_api::view::Empty;

use super::*;
use crate::tenancy::delete::state_as;
use crate::tenancy::empty::{refuse_frozen, refuse_in_use};
use crate::tenancy::resolved;

pub(crate) const BEGIN: &str = "/v1/orgs/{org}/emergency:beginEnrolment";
pub(crate) const ENROL: &str = "/v1/orgs/{org}/emergency:enrol";
pub(crate) const CONFIRM: &str = "/v1/orgs/{org}/emergency:confirmEnrolment";
/// The routes that take a code.
pub(super) const PATHS: [&str; 3] = [BEGIN, ENROL, CONFIRM];

/// `POST /v1/orgs/{org}/emergency:beginEnrolment`: the challenge for a new passkey.
pub(crate) async fn begin(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    asked: Body<BeginEmergencyEnrolment>,
) -> Result<Show<EmergencyEnrolment>, ApiError> {
    let taken = by.taken(&org, &body(asked)?.code).await?;
    let shown = format!("{org} emergency");
    let asked = by
        .passkeys()?
        .begin_enrolment(&taken.who, &shown, &[], now());
    let asked = asked.map_err(|e| not_made(&e))?;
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
    let taken = by.taken(&org, &asked.code).await?;
    let next = by
        .passkeys()?
        .enrol(&taken.who, &asked.sealed, &answer, now());
    to_sign(next.map_err(|why| not_taken(&org, why))?)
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
    let made = made.await;
    made.map_err(|e| ApiError::Internal(format!("an enrolment stopped: {e}")))??;
    Ok(Show(Empty {}))
}

/// A code that can be used now.
struct Taken {
    code: EnrolmentCode,
    record: CodeRecord,
    who: Enrolling,
    /// The organization's.
    uid: Uuid,
    found: Found,
}

impl Stranger {
    async fn taken(&self, org: &Name, code: &str) -> Result<Taken, ApiError> {
        let not = || self.refused(org, Refused::Code);
        let code = EnrolmentCode::parse(code).ok_or_else(not)?;
        let found = read(&self.state, org).await?;
        let record = found.code.clone().ok_or_else(not)?;
        let who = record.takes(&code, &found.account, now());
        let who = who.map_err(|_| not())?;
        let uid = self.may_be_used(org, &found, record.kind()).await?;
        Ok(Taken {
            code,
            record,
            who,
            uid,
            found,
        })
    }

    /// Refuses a code of `kind` for how the organization is, as it was `found`. Its uid.
    async fn may_be_used(
        &self,
        org: &Name,
        found: &Found,
        kind: CodeKind,
    ) -> Result<Uuid, ApiError> {
        let of = organization(org);
        let uid = resolved(&of, found.state)?;
        if kind == CodeKind::First {
            refuse_in_use(&self.state, org).await?;
            refuse_frozen(&self.state, &of).await?;
        }
        Ok(uid)
    }

    async fn confirmed(
        &self,
        org: &Name,
        asked: &ConfirmEmergencyEnrolment,
    ) -> Result<(), ApiError> {
        let answer = answered(&asked.answer)?;
        let taken = self.taken(org, &asked.code).await?;
        let (sealed, at) = (&asked.answer.sealed, now());
        let passkey = self.passkeys()?.confirm(&taken.who, sealed, &answer, at);
        let passkey = passkey.map_err(|why| not_taken(org, why))?;
        let Taken {
            code,
            record,
            uid,
            mut found,
            ..
        } = taken;
        let made = record.enrolled(&code, &found.account, passkey, &asked.name, at);
        let (account, used) = made.map_err(|why| self.refused(org, why))?;
        let mut writes = recording(org, &account, &used)?;
        writes.push(state_as(&organization(org), uid, Life::Active)?);
        writes.push(Operation::Delete {
            key: session_key(org)?,
        });
        for tried in 0..TRIES {
            if tried > 0 {
                // As at a sign-in: only the organization's state may differ.
                retry_wait(tried).await;
                let again = read(&self.state, org).await?;
                if !again.is_as(&found) {
                    return Err(ask_again());
                }
                self.may_be_used(org, &again, record.kind()).await?;
                found = again;
            }
            if commit(&self.state, &found.stamps, writes.clone()).await? {
                tracing::warn!(%org, source = ?self.source, kind = ?record.kind(),
                    "a passkey was enrolled for the emergency account of an organization");
                return Ok(());
            }
        }
        Err(ApiError::SignInBusy)
    }
}

/// Why a passkey is not taken: told, as whoever asks has the code.
fn not_taken(org: &Name, why: Refused) -> ApiError {
    tracing::info!(%org, ?why, "a passkey for an emergency account was not taken");
    let why = match why {
        Refused::AskAgain | Refused::Challenge => return ask_again(),
        Refused::NotVerified => "the device did not check who holds it: give it a PIN",
        Refused::NotAsked => "it is of a kind that is not accepted",
        Refused::Origin | Refused::Framed => "it was made on another page than the sign-in's",
        _ => "its answer does not hold",
    };
    ApiError::FailedPrecondition(format!("the passkey is not taken: {why}"))
}

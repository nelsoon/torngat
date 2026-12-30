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
//!
//! A local user's code is one that an administrator made ([`crate::users`]). It comes with the user's name,
//! which finds whose it is, and no request without a code names anybody: the passkey does, or what is sealed. Nothing of a
//! user's is enrolled in a frozen organization, with a code neither, as it lets somebody in. What is sealed
//! ends too when the user is signed out or disabled ([`torngat_accounts::User::generation`]).

use torngat_accounts::{CodeKind, Enrolling, EnrolmentAnswer, EnrolmentCode};
use torngat_api::emergency::{
    BeginEmergencyEnrolment, ConfirmEmergencyEnrolment, EmergencyEnrolment, EmergencyError,
    EnrolEmergencyPasskey,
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
    q: Params<AccountQuery>,
    asked: Body<BeginEmergencyEnrolment>,
) -> Result<Show<EmergencyEnrolment>, ApiError> {
    let of = AccountQuery::of(q, org)?;
    let asked = body(asked)?;
    asked.validate().map_err(invalid)?;
    let code = of.with(asked.user, asked.code)?;
    let (who, has, shown) = match (asked.answer, code) {
        // In a task of its own, as a sign-in is.
        (Some(answer), _) => {
            let by = by.clone();
            let shown = tokio::spawn(async move { by.by_passkey(&of, &answer).await });
            shown.await.map_err(|e| stopped(&e))??
        }
        (None, code) => {
            let taken = by.by_code(&of, &code.unwrap_or_default()).await?;
            let shown = taken.found.shown_as(&of.org);
            (taken.who, Vec::new(), shown)
        }
    };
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
    q: Params<AccountQuery>,
    asked: Body<EnrolEmergencyPasskey>,
) -> Result<Show<EmergencyChallenge>, ApiError> {
    let of = AccountQuery::of(q, org)?;
    let asked = body(asked)?;
    let code = of.with(asked.user, asked.code)?;
    let answer = EnrolmentAnswer {
        client_data_json: bytes(&asked.client_data_json)?,
        attestation_object: bytes(&asked.attestation_object)?,
    };
    let taken = by.taken(&of, code.as_ref(), &asked.sealed).await?;
    let next = by
        .passkeys()?
        .enrol(&taken.who, &asked.sealed, &answer, now());
    let next = next.map_err(|why| not_taken(&of, why))?;
    by.is_still_fit(&of.org, &taken).await?;
    to_sign(next)
}

/// `POST /v1/orgs/{org}/emergency:confirmEnrolment`: the passkey is the account's from here on.
pub(crate) async fn confirm(
    Extension(by): Extension<Stranger>,
    Path(org): Path<Name>,
    q: Params<AccountQuery>,
    asked: Body<ConfirmEmergencyEnrolment>,
) -> Result<Show<Empty>, ApiError> {
    let of = AccountQuery::of(q, org)?;
    let mut asked = body(asked)?;
    asked.validate()?;
    let code = of.with(asked.user.take(), asked.code.take())?;
    // In a task of its own, as a sign-in is.
    let made = tokio::spawn(async move { by.confirmed(&of, code.as_ref(), &asked).await });
    made.await.map_err(|e| stopped(&e))??;
    Ok(Show(Empty {}))
}

fn stopped(why: &tokio::task::JoinError) -> ApiError {
    ApiError::Internal(format!("an enrolment stopped: {why}"))
}

/// A code as it was sent, with the name of the local user whose it is, if it is one's.
#[derive(Default)]
struct SentCode {
    user: Option<Name>,
    code: String,
}

impl Of {
    /// The `code` that a request has, if it has one, with the name of its `user`.
    fn with(
        &self,
        user: Option<Name>,
        code: Option<String>,
    ) -> Result<Option<SentCode>, EmergencyError> {
        self.kind.check_user(user.as_ref(), code.is_some())?;
        Ok(code.map(|code| SentCode { user, code }))
    }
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
        if self.found.user.is_some() {
            return Needs::NotFrozen;
        }
        match self.code.as_ref().map(|(_, record)| record.kind()) {
            Some(CodeKind::First) => Needs::Empty,
            Some(CodeKind::Recovery) => Needs::Nothing,
            None => Needs::NotFrozen,
        }
    }
}

impl Stranger {
    /// By `code`; without one, by what is `sealed`, which holds only for who the account is found to be.
    async fn taken(
        &self,
        of: &Of,
        code: Option<&SentCode>,
        sealed: &str,
    ) -> Result<Taken, ApiError> {
        if let Some(code) = code {
            return self.by_code(of, code).await;
        }
        let given = self.passkeys()?.enrols_by_itself(sealed, now());
        let whose = given.map_err(|why| self.refused(of, why))?;
        let found = self.found(of, whose).await?;
        let who = found.account();
        let who = who.and_then(|a| found.enrolling(a.adds(found.code.as_ref())).ok());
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

    async fn by_code(&self, of: &Of, sent: &SentCode) -> Result<Taken, ApiError> {
        let not = || self.refused(of, Refused::Code);
        let code = EnrolmentCode::parse(&sent.code).ok_or_else(not)?;
        let state = &self.gate.state;
        let found = match &sent.user {
            None => read(state, &of.org).await?,
            Some(name) => user::read_named(state, &of.org, name).await?,
        };
        let record = found.code.clone().ok_or_else(not)?;
        let who = found.enrolling(record.takes(&code, &found.account, now()));
        let taken = Taken {
            who: who.map_err(|_| not())?,
            code: Some((code, record)),
            found,
        };
        self.is_fit(&of.org, &taken.found, taken.needs()).await?;
        Ok(taken)
    }

    /// The account shows a passkey that it has, which is recorded as a use. Who enrols the next, the
    /// passkeys that it is not to be, and what the device shows of the account.
    async fn by_passkey(
        &self,
        of: &Of,
        asked: &EmergencySignInRequest,
    ) -> Result<(Enrolling, Vec<Passkey>, String), ApiError> {
        let (sealed, answer) = (&asked.sealed, answered(asked)?);
        let how: (Check, After) = (Passkeys::finish_proof, Account::proved);
        let shown = self.shown(of, sealed, &answer, how);
        let Shown {
            found, after, used, ..
        } = shown.await?;
        let code = found.code.as_ref();
        let who = found
            .enrolling(after.adds(code))
            .and_then(|who| Ok((who, after.passkeys(code)?)));
        let (who, has) = who.map_err(|_| ApiError::Unauthenticated)?;
        let (org, shown_as) = (&of.org, found.shown_as(&of.org));
        self.is_fit(org, &found, Needs::NotFrozen).await?;
        let writes = found.recording(org, &after, &used)?;
        let whose = found.whose();
        self.write(of, found, writes, None).await?;
        let what = format!("a passkey of {} was used to add another", of.whose());
        self.log(org, whose, &what);
        after.has_room().map_err(|why| not_taken(of, why))?;
        Ok((who, has, shown_as))
    }

    async fn confirmed(
        &self,
        of: &Of,
        code: Option<&SentCode>,
        asked: &ConfirmEmergencyEnrolment,
    ) -> Result<(), ApiError> {
        let answer = answered(&asked.answer)?;
        let (sealed, name) = (&asked.answer.sealed, &asked.name);
        let taken = self.taken(of, code, sealed).await?;
        let org = &of.org;
        let at = now();
        let passkey = self.passkeys()?.confirm(&taken.who, sealed, &answer, at);
        let passkey = passkey.map_err(|why| not_taken(of, why))?;
        self.is_still_fit(org, &taken).await?;
        let needs = taken.needs();
        let Taken { code, found, .. } = taken;
        let with = match code.as_ref().map(|(_, record)| record.kind()) {
            Some(CodeKind::First) => ", with a first code",
            Some(CodeKind::Recovery) => ", with a code in the place of all others",
            None => "",
        };
        let writes = match (&code, found.account()) {
            (Some((code, record)), _) => {
                let made = record.enrolled(code, &found.account, passkey, name, at);
                let (account, used) = made.map_err(|why| self.refused(of, why))?;
                let mut writes = found.recording(org, &account, &used)?;
                let at = organization(org);
                let uid = resolved(&at, found.state)?;
                // Of a user too: a disable takes away a code that was not used when it looked, and must not
                // take the one that the account is open by.
                writes.push(state_as(&at, uid, Life::Active)?);
                // Those of a user ended when the code was made.
                if found.user.is_none() {
                    writes.push(Operation::Delete {
                        key: session_key(org)?,
                    });
                }
                writes
            }
            (None, Some(account)) => {
                let (account, used) = account
                    .added(passkey, name, at)
                    .map_err(|why| not_taken(of, why))?;
                found.recording(org, &account, &used)?
            }
            (None, None) => return Err(ask_again()),
        };
        let whose = found.whose();
        self.write(of, found, writes, Some(needs)).await?;
        let what = format!("a passkey was enrolled for {}{with}", of.whose());
        self.log(org, whose, &what);
        Ok(())
    }
}

/// Why a passkey is not taken: told, as whoever asks has the code or a passkey.
fn not_taken(of: &Of, why: Refused) -> ApiError {
    tracing::info!(org = %of.org, ?why, "a passkey for {} was not taken", of.whose());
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

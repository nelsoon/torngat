//! A sign-in, and an enrolment in two steps.
//!
//! An enrolment's answer proves neither that the device can sign with the new passkey nor that a
//! sign-in would find it without a list. So the first step gives a passkey that counts for nothing,
//! sealed into a second challenge, and one sign-in with it makes it count ([`Passkeys::confirm`]).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::passkey::Library;
use crate::seal::{Bound, Purpose, Seal};
use crate::{Account, CodeRecord, EnrolmentAnswer, Passkey, Refused, SignInAnswer, base64url};

/// What a browser is asked for.
pub struct Asked {
    /// For `navigator.credentials.create()` or `.get()`: JSON with a member `publicKey`.
    pub options: serde_json::Value,
    /// Comes back with the answer. It lets nobody in, and lasts [`crate::LIFETIME`].
    pub sealed: String,
}

/// Who enrols a passkey.
#[derive(Clone)]
pub struct Enrolling {
    /// The organization's uid.
    pub organization: Uuid,
    /// The account's uid. The device keeps it and gives it back at each sign-in.
    pub account: Uuid,
    /// The id of the code it is done with, or that the account is open by when it adds a passkey itself.
    pub code: Option<String>,
    /// When it does, how often its passkeys had changed: so any change ends what was begun before it.
    pub changes: Option<u64>,
    /// Of a local user, their [`crate::User::generation`], for the caller to put in: so what was begun ends
    /// when they are signed out or disabled, too.
    pub generation: Option<u64>,
}

/// What a program's code stands for, once it held ([`Passkeys::redeemed`]): the account as it was right
/// after its passkey was shown.
#[derive(PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ForProgram {
    account: Uuid,
    code: String,
    changes: u64,
    /// The next use of the account is that of this code, or the code is over: so it does once.
    uses: u64,
    /// Of a local user, their generation: a disable, also one that was taken back, ends the code.
    generation: Option<u64>,
    #[serde(with = "base64url")]
    pub(crate) credential_id: Vec<u8>,
}

impl ForProgram {
    /// The account whose passkey was shown, for the caller to read it by. That it is still as it was then is
    /// for [`Account::redeemed`] to say.
    pub fn account(&self) -> Uuid {
        self.account
    }

    /// By the passkey `credential_id` of `account`, if that is open, of a user of this `generation`.
    pub(crate) fn of(
        account: &Account,
        code: Option<&CodeRecord>,
        credential_id: &[u8],
        generation: Option<u64>,
    ) -> Result<Self, Refused> {
        Ok(Self {
            account: account.uid(),
            code: account.opened_by(code)?.to_owned(),
            changes: account.changes(),
            uses: account.uses(),
            generation,
            credential_id: credential_id.to_owned(),
        })
    }
}

shows_nothing!(Asked, Enrolling, ForProgram, Passkeys);

impl Enrolling {
    fn bound(&self, purpose: Purpose) -> Bound {
        Bound {
            purpose,
            organization: self.organization,
            account: Some(self.account),
            code: self.code.clone(),
            changes: self.changes,
            generation: self.generation,
            program: None,
        }
    }
}

/// Of an answer by a passkey that the account has.
fn of_any(purpose: Purpose, organization: Uuid) -> Bound {
    Bound {
        purpose,
        organization,
        account: None,
        code: None,
        changes: None,
        generation: None,
        program: None,
    }
}

/// The checks of one site. One for the whole program: it holds the key of the challenges it gave out
/// and the ids of those that were used.
///
/// A challenge is used up when its answer holds, before the caller has written anything: a write that
/// then fails on a conflict means "ask again", not a second try with the same answer.
///
/// `now` is to be read just before each call, not when the request came in: a used challenge is
/// remembered for one [`crate::LIFETIME`] after its end, by the times the calls are given.
pub struct Passkeys {
    pub(crate) library: Library,
    pub(crate) seal: Seal,
}

impl Passkeys {
    /// `name` is the domain name that passkeys are bound to for ever; `origin` the one page origin
    /// they are used at: `https://`, that name, and its port if it is not 443.
    pub fn new(name: &str, origin: &str) -> Result<Self, Refused> {
        Ok(Self {
            library: Library::new(name, origin)?,
            seal: Seal::new()?,
        })
    }

    /// The challenge of an enrolment. `label` is what the device shows; `has` are the account's
    /// passkeys, which are not enrolled a second time; none at a recovery, whose person may hold one of
    /// them still. The caller bounds the length of `label` and the number of `has`.
    pub fn begin_enrolment(
        &self,
        who: &Enrolling,
        label: &str,
        has: &[Passkey],
        now: OffsetDateTime,
    ) -> Result<Asked, Refused> {
        let (options, state) = self.library.begin_enrolment(who.account, label, has)?;
        let bound = who.bound(Purpose::Enrol);
        let sealed = self.seal.close(bound, state, None, now)?;
        Ok(Asked { options, sealed })
    }

    /// The account that does the enrolment `sealed` by itself, if it is one, here and not over: only who
    /// showed a passkey of that account got it. It is what can be said before anything is read, and says
    /// where to read; [`Passkeys::enrol`] and [`Passkeys::confirm`] hold the rest against what is there.
    pub fn enrols_by_itself(&self, sealed: &str, now: OffsetDateTime) -> Result<Uuid, Refused> {
        let bound = self.seal.bound(sealed, now)?;
        let own = bound.changes.and(bound.account);
        own.ok_or(Refused::Challenge)
    }

    /// The first step's check. Nothing is to be written: the new passkey is inside the challenge that
    /// this gives, whose answer goes to [`Passkeys::confirm`].
    pub fn enrol(
        &self,
        who: &Enrolling,
        sealed: &str,
        answer: &EnrolmentAnswer,
        now: OffsetDateTime,
    ) -> Result<Asked, Refused> {
        let (opened, state, _) = self.seal.open(sealed, &who.bound(Purpose::Enrol), now)?;
        let new = self.library.finish_enrolment(answer, state)?;
        self.seal.spend(opened, now)?;
        let (options, state) = self.library.begin_sign_in()?;
        let bound = who.bound(Purpose::Confirm);
        let sealed = self.seal.close(bound, state, Some(new), now)?;
        Ok(Asked { options, sealed })
    }

    /// The second step's check. The passkey it gives is to be written in the transaction that uses
    /// the code up, unless the account got a passkey of the same credential id meanwhile.
    pub fn confirm(
        &self,
        who: &Enrolling,
        sealed: &str,
        answer: &SignInAnswer,
        now: OffsetDateTime,
    ) -> Result<Passkey, Refused> {
        let bound = who.bound(Purpose::Confirm);
        self.signed_in(&bound, sealed, answer, who.account, None, now)
    }

    /// The challenge of a sign-in. It names nobody, but whoever reads the sealed text finds the
    /// organization's uid in it: a route must not tell by it whether an organization exists.
    pub fn begin_sign_in(&self, organization: Uuid, now: OffsetDateTime) -> Result<Asked, Refused> {
        self.asked(of_any(Purpose::SignIn, organization), now)
    }

    /// The same for the account that is to enrol another passkey: its answer signs nobody in, and that of
    /// a sign-in does not do for it ([`Passkeys::finish_proof`]).
    pub fn begin_proof(&self, organization: Uuid, now: OffsetDateTime) -> Result<Asked, Refused> {
        self.asked(of_any(Purpose::Prove, organization), now)
    }

    /// The same for a program on the person's computer, which keeps a secret: `program` is the hash of that
    /// (SHA-256, as the S256 of RFC 7636). The answer signs that program in and no browser.
    pub fn begin_program(
        &self,
        organization: Uuid,
        program: [u8; 32],
        now: OffsetDateTime,
    ) -> Result<Asked, Refused> {
        let mut bound = of_any(Purpose::Program, organization);
        bound.program = Some(torngat_pki::hex(&program));
        self.asked(bound, now)
    }

    fn asked(&self, bound: Bound, now: OffsetDateTime) -> Result<Asked, Refused> {
        let (options, state) = self.library.begin_sign_in()?;
        let sealed = self.seal.close(bound, state, None, now)?;
        Ok(Asked { options, sealed })
    }

    /// Whether `sealed` is a challenge for a passkey of an account of the organization `org` that is not
    /// over: what can be said of an answer before anything is read for it.
    pub fn is_asked(&self, org: Uuid, sealed: &str, now: OffsetDateTime) -> Result<(), Refused> {
        let bound = self.seal.bound(sealed, now)?;
        let any = [Purpose::SignIn, Purpose::Prove, Purpose::Program];
        let held = any.contains(&bound.purpose) && bound.organization == org;
        held.then_some(()).ok_or(Refused::Challenge)
    }

    /// Whether `account`, one of `organization` whose passkeys are `has`, signed in. The caller finds
    /// the account by the answer's `user_handle`. The passkey it gives is to be written over the one
    /// of the same credential id, on the condition that this is still as it was read: its counter may
    /// have risen.
    ///
    /// An answer that is refused does not use its challenge up, so one with [`Refused::CounterBack`]
    /// can be sent again and again until the challenge ends: not one record for each.
    pub fn finish_sign_in(
        &self,
        organization: Uuid,
        sealed: &str,
        answer: &SignInAnswer,
        account: Uuid,
        has: &[Passkey],
        now: OffsetDateTime,
    ) -> Result<Passkey, Refused> {
        let bound = of_any(Purpose::SignIn, organization);
        self.signed_in(&bound, sealed, answer, account, Some(has), now)
    }

    /// Whether `account` has shown one of `has`, as [`Passkeys::finish_sign_in`] says it of a sign-in.
    pub fn finish_proof(
        &self,
        organization: Uuid,
        sealed: &str,
        answer: &SignInAnswer,
        account: Uuid,
        has: &[Passkey],
        now: OffsetDateTime,
    ) -> Result<Passkey, Refused> {
        let bound = of_any(Purpose::Prove, organization);
        self.signed_in(&bound, sealed, answer, account, Some(has), now)
    }

    /// The same for a program. It is not signed in yet: [`Passkeys::code_for`].
    pub fn finish_program(
        &self,
        organization: Uuid,
        sealed: &str,
        answer: &SignInAnswer,
        account: Uuid,
        has: &[Passkey],
        now: OffsetDateTime,
    ) -> Result<Passkey, Refused> {
        let mut bound = of_any(Purpose::Program, organization);
        bound.program = self.seal.bound(sealed, now)?.program;
        self.signed_in(&bound, sealed, answer, account, Some(has), now)
    }

    /// The code for the program that the challenge `sealed` was for, once its answer held, by the passkey
    /// `credential_id`, and `account` is written as it is now. It passes through a page and a browser: it is
    /// worth nothing without the program's secret, and lasts [`crate::LIFETIME`]. `generation` is that of the
    /// local user whose account it is, if it is one.
    pub fn code_for(
        &self,
        sealed: &str,
        account: &Account,
        code: Option<&CodeRecord>,
        credential_id: &[u8],
        generation: Option<u64>,
        now: OffsetDateTime,
    ) -> Result<String, Refused> {
        let asked = self.seal.bound(sealed, now)?;
        let bound = Bound {
            purpose: Purpose::Code,
            ..asked
        };
        let of = ForProgram::of(account, code, credential_id, generation)?;
        let of = serde_json::to_value(of).map_err(|_| Refused::Unusable)?;
        self.seal.close(bound, of, None, now)
    }

    /// Whether `code` was given for `organization` and for the program that has `secret`, and is not over.
    /// Whether it was used is for [`Account::redeemed`] to say: nothing here remembers it.
    pub fn redeemed(
        &self,
        organization: Uuid,
        code: &str,
        secret: &str,
        now: OffsetDateTime,
    ) -> Result<ForProgram, Refused> {
        let mut bound = of_any(Purpose::Code, organization);
        bound.program = self.seal.bound(code, now)?.program;
        let (_, of, _) = self.seal.open(code, &bound, now)?;
        let sent = torngat_pki::hex_sha256(secret.as_bytes());
        let its = bound.program.unwrap_or_default();
        if !torngat_pki::digest_eq(&its, &sent) {
            return Err(Refused::Code);
        }
        serde_json::from_value(of).map_err(|_| Refused::Unusable)
    }

    /// `has`: the passkeys that count, or `None` for the one that is inside the challenge.
    fn signed_in(
        &self,
        bound: &Bound,
        sealed: &str,
        answer: &SignInAnswer,
        account: Uuid,
        has: Option<&[Passkey]>,
        now: OffsetDateTime,
    ) -> Result<Passkey, Refused> {
        let (opened, state, pending) = self.seal.open(sealed, bound, now)?;
        let passkey = has
            .unwrap_or(pending.as_slice())
            .iter()
            .find(|p| p.credential_id == answer.credential_id)
            .filter(|_| answer.user_handle == account.as_bytes())
            .ok_or(Refused::NotTheAccounts)?;
        let passkey = self.library.finish_sign_in(answer, state, passkey)?;
        self.seal.spend(opened, now)?;
        Ok(passkey)
    }
}

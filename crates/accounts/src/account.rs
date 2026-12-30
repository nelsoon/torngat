//! What is stored of an account, and the two records that answer each other.
//!
//! Who may let somebody enrol writes a [`CodeRecord`], one at a time: it has the hash of an answer
//! that only the code gives. Whoever serves the sign-ins writes the [`Account`], which keeps the answer
//! of the code it was last enrolled with. The account is open only while its answer is the one that the
//! newest code record waits for. So a new code blocks the account by itself, with no write to it, and
//! whoever can write the account alone cannot lift that: the answer is not known before the code is used.
//!
//! Nothing here reads or writes. Each act takes the two records as they were read together and gives
//! what is to be stored, in one transaction on the condition that both are still as they were read, or
//! still not there. A use goes over the one in its place ([`Use::place`]), on no condition.

use serde::{Deserialize, Serialize, de::DeserializeOwned};
use time::{Duration, OffsetDateTime, serde::rfc3339};
use uuid::Uuid;

use crate::code::answers;
use crate::stored::{VERSION, version};
use crate::{Enrolling, EnrolmentCode, ForProgram, LIFETIME, Passkey, Refused};

/// Passkeys of one account.
pub const MAX_PASSKEYS: usize = 4;
/// Characters of the name that a person gives a passkey.
pub const MAX_LABEL: usize = 64;
/// Longest record of any kind here, in bytes.
pub const MAX_RECORD_LEN: usize = 12 << 10;
/// The last sign-ins, and the last changes of the passkeys, that are kept. Apart, so that no number of
/// sign-ins pushes a change out.
pub const SIGN_INS_KEPT: u64 = 256;
pub const CHANGES_KEPT: u64 = 64;

/// The newest code of an account, used or not. Never removed while the account is there: without it
/// nothing says that the account is open.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CodeRecord {
    #[serde(deserialize_with = "version")]
    version: u32,
    organization: Uuid,
    /// The account it enrols for, there or not.
    account: Uuid,
    kind: CodeKind,
    /// The code's id.
    code: String,
    /// [`EnrolmentCode::lock`].
    lock: String,
    #[serde(with = "rfc3339")]
    create_time: OffsetDateTime,
    #[serde(with = "rfc3339")]
    expire_time: OffsetDateTime,
}

/// What a code is for. Whoever makes one decides whether it may be, and whoever takes one whether it
/// may be used now.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CodeKind {
    /// Makes an account where there is none.
    First,
    /// Puts one new passkey in the place of all that an account has, or makes the account.
    Recovery,
}

/// An account, as whoever serves the sign-ins stores it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Account {
    #[serde(deserialize_with = "version")]
    version: u32,
    organization: Uuid,
    uid: Uuid,
    /// [`EnrolmentCode::answer`] of the code it was last enrolled with.
    answer: String,
    passkeys: Vec<Held>,
    /// How many there ever were, those refused for their counter and the proofs too.
    sign_ins: u64,
    /// How often its passkeys changed.
    changes: u64,
    /// When a sign-in was last refused for its counter.
    #[serde(with = "rfc3339::option")]
    counter_back_time: Option<OffsetDateTime>,
}

/// What there is at an account's place.
pub enum Found {
    Nothing,
    /// Something, and not an account of this organization that can be read.
    Unreadable,
    Account(Account),
}

/// A passkey with what its person and we know of it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    label: String,
    #[serde(with = "rfc3339")]
    enrol_time: OffsetDateTime,
    #[serde(with = "rfc3339::option")]
    last_use_time: Option<OffsetDateTime>,
    passkey: Passkey,
}

/// Something that was done with an account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Use {
    #[serde(deserialize_with = "version")]
    version: u32,
    /// The first of its kind is 0, and again the first after an account that was lost or could not be
    /// read: what is kept is to be ordered by `time`.
    number: u64,
    #[serde(with = "rfc3339")]
    time: OffsetDateTime,
    what: What,
    /// The name of the passkey.
    label: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum What {
    SignIn,
    /// A passkey was shown for what may not have come: another one to be enrolled, or the sign-in of a
    /// program.
    Proved,
    /// The signature held and the counter had not risen.
    CounterBack,
    /// The account was made, with its first passkey.
    Made,
    /// Every passkey went, if there were any, and one came.
    Recovered,
    /// One more came, by the account itself.
    Added,
    /// One went.
    Removed,
}

shows_nothing!(CodeRecord, Account, Found, Use);

/// What is stored for `record`.
pub(crate) fn encode(record: &impl Serialize) -> Result<Vec<u8>, Refused> {
    serde_json::to_vec(record).map_err(|_| Refused::Unusable)
}

pub(crate) fn decode<T: DeserializeOwned>(value: &[u8]) -> Option<T> {
    if value.len() > MAX_RECORD_LEN {
        return None;
    }
    serde_json::from_slice(value).ok()
}

impl CodeRecord {
    /// A code for the first passkey of an account that is still to be made in `organization`, and what is
    /// stored of it. Not to be stored where there is an account: it would block that one, and no use of
    /// the code takes its place.
    pub fn first(
        organization: Uuid,
        lasts: Duration,
        now: OffsetDateTime,
    ) -> Result<(EnrolmentCode, Self), Refused> {
        let account = Uuid::new_v4();
        Self::for_account(organization, account, CodeKind::First, lasts, now)
    }

    /// A code to recover the account of `organization`. From when what is stored of it is written, over
    /// `newest`, no passkey signs in.
    ///
    /// One of the two records is enough to know the account, `newest` first, which is not written by
    /// whoever serves the sign-ins. Where neither can be read, or there never was an account, it gets a
    /// new uid.
    pub fn recovery(
        organization: Uuid,
        newest: Option<&Self>,
        account: &Found,
        lasts: Duration,
        now: OffsetDateTime,
    ) -> Result<(EnrolmentCode, Self), Refused> {
        let uid = match (newest, account) {
            (Some(code), _) => code.account,
            (None, Found::Account(account)) => account.uid,
            (None, Found::Unreadable | Found::Nothing) => Uuid::new_v4(),
        };
        Self::for_account(organization, uid, CodeKind::Recovery, lasts, now)
    }

    /// A code for the account `account`, whose uid the caller knows whatever is stored of it, as that of a
    /// [`crate::User`]. What [`CodeRecord::first`] and [`CodeRecord::recovery`] say of when to store it holds
    /// here too, by `kind`.
    pub fn for_account(
        organization: Uuid,
        account: Uuid,
        kind: CodeKind,
        lasts: Duration,
        now: OffsetDateTime,
    ) -> Result<(EnrolmentCode, Self), Refused> {
        if lasts <= Duration::ZERO || lasts > EnrolmentCode::MAX_TTL {
            return Err(Refused::Unusable);
        }
        let code = EnrolmentCode::generate().map_err(|_| Refused::Unusable)?;
        let record = Self {
            version: VERSION,
            organization,
            account,
            kind,
            code: code.id().to_owned(),
            lock: code.lock(),
            create_time: now,
            expire_time: now + lasts,
        };
        Ok((code, record))
    }

    /// The record stored for `organization`, as there is now under its name; `None` when it is another's
    /// or cannot be read. Then no account there is open.
    pub fn decode(organization: Uuid, value: &[u8]) -> Option<Self> {
        decode(value).filter(|r: &Self| r.organization == organization)
    }

    /// The same at a place that is for the account `account` alone, as that of a [`crate::User`]: `None` for
    /// the code of any other too.
    pub fn decode_of(organization: Uuid, account: Uuid, value: &[u8]) -> Option<Self> {
        Self::decode(organization, value).filter(|r| r.account == account)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        encode(self)
    }

    pub fn kind(&self) -> CodeKind {
        self.kind
    }

    /// When the code ends that this is of.
    pub fn expire_time(&self) -> OffsetDateTime {
        self.expire_time
    }

    /// Whether the code that this is of can still be used: it is not past its end and not used. Only the
    /// account tells that it was used: any code where there is no account, and a recovery's over one that
    /// cannot be read, is taken until its end.
    pub fn waits(&self, account: &Found, now: OffsetDateTime) -> bool {
        let in_the_way = match (self.kind, account) {
            (_, Found::Nothing) | (CodeKind::Recovery, Found::Unreadable) => false,
            (CodeKind::First, _) => true,
            (CodeKind::Recovery, Found::Account(a)) => answers(&a.answer, &self.lock),
        };
        !in_the_way && now < self.expire_time
    }

    /// Who enrols with `code`, for both steps ([`crate::Passkeys::enrol`]): if it is the newest, and
    /// [`CodeRecord::waits`].
    pub fn takes(
        &self,
        code: &EnrolmentCode,
        account: &Found,
        now: OffsetDateTime,
    ) -> Result<Enrolling, Refused> {
        if !code.matches(&self.lock) || !self.waits(account, now) {
            return Err(Refused::Code);
        }
        Ok(Enrolling {
            organization: self.organization,
            account: self.account,
            code: Some(self.code.clone()),
            changes: None,
            generation: None,
        })
    }

    /// The account once `passkey` was confirmed ([`crate::Passkeys::confirm`]) and `code` is used up: with
    /// that passkey alone, and open.
    pub fn enrolled(
        &self,
        code: &EnrolmentCode,
        account: &Found,
        passkey: Passkey,
        label: &str,
        now: OffsetDateTime,
    ) -> Result<(Account, Use), Refused> {
        self.takes(code, account, now)?;
        if !is_label(label) {
            return Err(Refused::Malformed);
        }
        let (sign_ins, changes) = match account {
            Found::Account(a) => (a.sign_ins, a.changes),
            Found::Nothing | Found::Unreadable => (0, 0),
        };
        let new = Account {
            version: VERSION,
            organization: self.organization,
            uid: self.account,
            answer: code.answer().to_string(),
            passkeys: vec![Held {
                label: label.to_owned(),
                enrol_time: now,
                last_use_time: None,
                passkey,
            }],
            sign_ins,
            changes: changes.saturating_add(1),
            counter_back_time: None,
        };
        let what = match self.kind {
            CodeKind::First => What::Made,
            CodeKind::Recovery => What::Recovered,
        };
        Ok((new, Use::new(changes, what, label, now)))
    }
}

impl Found {
    /// `stored` is the value at the account's place in `organization`, if there is one.
    pub fn decode(organization: Uuid, stored: Option<&[u8]>) -> Self {
        let Some(value) = stored else {
            return Self::Nothing;
        };
        Account::decode(organization, value).map_or(Self::Unreadable, Self::Account)
    }

    /// The same at a place that is for the account `uid` alone, as that of a [`crate::User`]: another
    /// account there is one that cannot be read.
    pub fn decode_of(organization: Uuid, uid: Uuid, stored: Option<&[u8]>) -> Self {
        match Self::decode(organization, stored) {
            Self::Account(a) if a.uid != uid => Self::Unreadable,
            found => found,
        }
    }
}

fn is_label(label: &str) -> bool {
    let count = label.chars().count();
    (1..=MAX_LABEL).contains(&count) && !label.chars().any(char::is_control)
}

impl Account {
    /// The account stored for `organization`, as there is now under its name; `None` when it is another's
    /// or cannot be read.
    pub fn decode(organization: Uuid, value: &[u8]) -> Option<Self> {
        let account: Self = decode(value)?;
        let held = &account.passkeys;
        let twice = held.iter().enumerate().any(|(n, h)| {
            let id = h.passkey.credential_id();
            held[..n].iter().any(|o| o.passkey.credential_id() == id)
        });
        let whole = (1..=MAX_PASSKEYS).contains(&held.len())
            && !twice
            && held.iter().all(|h| is_label(&h.label));
        (whole && account.organization == organization).then_some(account)
    }

    /// The same at a place that is for the account `uid` alone, as that of a [`crate::User`]: `None` for any
    /// other account too.
    pub fn decode_of(organization: Uuid, uid: Uuid, value: &[u8]) -> Option<Self> {
        Self::decode(organization, value).filter(|a| a.uid == uid)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        encode(self)
    }

    pub fn uid(&self) -> Uuid {
        self.uid
    }

    /// The name of each passkey, when it was enrolled and when it last signed in.
    pub fn labels(&self) -> impl Iterator<Item = (&str, OffsetDateTime, Option<OffsetDateTime>)> {
        let held = self.passkeys.iter();
        held.map(|h| (h.label.as_str(), h.enrol_time, h.last_use_time))
    }

    /// How many sign-ins there ever were, those refused for their counter and the proofs too.
    pub fn uses(&self) -> u64 {
        self.sign_ins
    }

    /// How often its passkeys changed.
    pub fn changes(&self) -> u64 {
        self.changes
    }

    pub fn counter_back_time(&self) -> Option<OffsetDateTime> {
        self.counter_back_time
    }

    /// The id of the code that this account has answered, if it is open: `code` is the newest code record
    /// as it is stored now. What was let in under another id was let in before a recovery.
    pub fn opened_by<'a>(&self, code: Option<&'a CodeRecord>) -> Result<&'a str, Refused> {
        let ours = |c: &&CodeRecord| {
            (c.organization, c.account) == (self.organization, self.uid)
                && answers(&self.answer, &c.lock)
        };
        Ok(&code.filter(ours).ok_or(Refused::Blocked)?.code)
    }

    /// The passkeys that sign in, if the account is open, as [`Account::opened_by`] says.
    pub fn passkeys(&self, code: Option<&CodeRecord>) -> Result<Vec<Passkey>, Refused> {
        self.opened_by(code)?;
        Ok(self.passkeys.iter().map(|h| h.passkey.clone()).collect())
    }

    /// The account after a sign-in that held, with `passkey` as [`crate::Passkeys::finish_sign_in`] gave it.
    pub fn signed_in(&self, passkey: Passkey, now: OffsetDateTime) -> Result<(Self, Use), Refused> {
        self.used(passkey, What::SignIn, now)
    }

    /// The same of a proof ([`crate::Passkeys::finish_proof`]), which is counted among the sign-ins.
    pub fn proved(&self, passkey: Passkey, now: OffsetDateTime) -> Result<(Self, Use), Refused> {
        self.used(passkey, What::Proved, now)
    }

    /// The account after the sign-in of a program by the code that `of` is of ([`crate::Passkeys::redeemed`]).
    /// Refused once anything was done with the account since that code was given, this sign-in too: what
    /// makes it do once is that the account is written with the program's session, as it was read. Refused too
    /// when `generation`, that of the local user whose account it is, is another by now.
    pub fn redeemed(
        &self,
        of: &ForProgram,
        code: Option<&CodeRecord>,
        generation: Option<u64>,
        now: OffsetDateTime,
    ) -> Result<(Self, Use), Refused> {
        if *of != ForProgram::of(self, code, &of.credential_id, generation)? {
            return Err(Refused::Code);
        }
        let mut held = self.passkeys.iter();
        let held = held.find(|h| h.passkey.credential_id() == of.credential_id);
        let passkey = held.ok_or(Refused::NotTheAccounts)?.passkey.clone();
        self.signed_in(passkey, now)
    }

    fn used(
        &self,
        passkey: Passkey,
        what: What,
        now: OffsetDateTime,
    ) -> Result<(Self, Use), Refused> {
        let mut after = self.clone();
        let id = passkey.credential_id();
        let mut held = after.passkeys.iter_mut();
        let held = held.find(|h| h.passkey.credential_id() == id);
        let held = held.ok_or(Refused::NotTheAccounts)?;
        let used = Use::new(self.sign_ins, what, &held.label, now);
        (held.passkey, held.last_use_time) = (passkey, Some(now));
        after.sign_ins = self.sign_ins.saturating_add(1);
        Ok((after, used))
    }

    /// Who enrols another passkey for the account, for both steps, if it is open. To be told only to
    /// whoever has just signed in with one it has.
    pub fn adds(&self, code: Option<&CodeRecord>) -> Result<Enrolling, Refused> {
        Ok(Enrolling {
            organization: self.organization,
            account: self.uid,
            code: Some(self.opened_by(code)?.to_owned()),
            changes: Some(self.changes),
            generation: None,
        })
    }

    pub fn has_room(&self) -> Result<(), Refused> {
        let room = self.passkeys.len() < MAX_PASSKEYS;
        room.then_some(()).ok_or(Refused::Full)
    }

    /// The account with `passkey` too, once that was confirmed ([`crate::Passkeys::confirm`]) for who
    /// [`Account::adds`] says.
    pub fn added(
        &self,
        passkey: Passkey,
        label: &str,
        now: OffsetDateTime,
    ) -> Result<(Self, Use), Refused> {
        self.has_room()?;
        if !is_label(label) {
            return Err(Refused::Malformed);
        }
        for held in &self.passkeys {
            if held.label == label {
                return Err(Refused::NameTaken);
            }
            if held.passkey.credential_id() == passkey.credential_id() {
                return Err(Refused::NotAsked);
            }
        }
        let mut passkeys = self.passkeys.clone();
        passkeys.push(Held {
            label: label.to_owned(),
            enrol_time: now,
            last_use_time: None,
            passkey,
        });
        Ok(self.changed(passkeys, What::Added, label, now))
    }

    /// The account without its passkey `label`, blocked or not. Never without any. Its session is to end
    /// in the same write: it could be of that passkey.
    pub fn removed(&self, label: &str, now: OffsetDateTime) -> Result<(Self, Use), Refused> {
        let mut passkeys = self.passkeys.clone();
        passkeys.retain(|h| h.label != label);
        if passkeys.len() == self.passkeys.len() {
            return Err(Refused::NotTheAccounts);
        }
        if passkeys.is_empty() {
            return Err(Refused::Last);
        }
        Ok(self.changed(passkeys, What::Removed, label, now))
    }

    fn changed(
        &self,
        passkeys: Vec<Held>,
        what: What,
        label: &str,
        now: OffsetDateTime,
    ) -> (Self, Use) {
        let after = Self {
            passkeys,
            changes: self.changes.saturating_add(1),
            ..self.clone()
        };
        (after, Use::new(self.changes, what, label, now))
    }

    /// The account after a sign-in that was refused with [`Refused::CounterBack`]. No passkey goes: it
    /// could be the last. `None` when one was recorded less than a [`LIFETIME`] ago: the same answer can
    /// be sent again for that long.
    pub fn counter_back(&self, credential_id: &[u8], now: OffsetDateTime) -> Option<(Self, Use)> {
        if self.counter_back_time.is_some_and(|t| now - t < LIFETIME) {
            return None;
        }
        let mut held = self.passkeys.iter();
        let held = held.find(|h| h.passkey.credential_id() == credential_id)?;
        let used = Use::new(self.sign_ins, What::CounterBack, &held.label, now);
        let after = Self {
            sign_ins: self.sign_ins.saturating_add(1),
            counter_back_time: Some(now),
            ..self.clone()
        };
        Some((after, used))
    }
}

impl Use {
    fn new(number: u64, what: What, label: &str, time: OffsetDateTime) -> Self {
        Self {
            version: VERSION,
            number,
            time,
            what,
            label: label.to_owned(),
        }
    }

    pub fn decode(value: &[u8]) -> Option<Self> {
        decode(value)
    }

    pub fn encode(&self) -> Result<Vec<u8>, Refused> {
        encode(self)
    }

    /// The two last parts of its key. The places are used in turn, so the oldest goes without being
    /// looked for.
    pub fn place(&self) -> (&'static str, String) {
        let (of, kept) = match self.what {
            What::SignIn | What::Proved | What::CounterBack => ("signins", SIGN_INS_KEPT),
            What::Made | What::Recovered | What::Added | What::Removed => ("changes", CHANGES_KEPT),
        };
        (of, format!("{:03}", self.number % kept))
    }

    pub fn number(&self) -> u64 {
        self.number
    }

    pub fn what(&self) -> What {
        self.what
    }
}

//! Accounts that Torngat keeps itself: how one is proved with a passkey, and how a passkey is
//! enrolled. The API server alone uses it (#557).
//!
//! No I/O, no clock (the time is an argument), no route, no permission: the caller reads, this crate
//! answers, the caller writes. It is told an organization, an account and its passkeys, and does not
//! know what the account is for.
//!
//! - [`Passkeys`]: the challenges and the checks of a sign-in and of the two steps of an enrolment.
//! - [`Passkey`]: what is stored of a passkey, in a form of our own.
//! - [`EnrolmentCode`]: the one-time code that lets somebody enrol.
//! - [`browser`]: how a session of a browser is bound to a key that the browser keeps.
//! - [`Account`] and [`CodeRecord`]: what is stored of an account by whoever serves the sign-ins, and by
//!   whoever may let somebody enrol; [`Use`]: what was done with it.
//! - [`User`]: who a local user is, whose [`Account`] has the same uid.
//!
//! A stranger's bytes reach this code first. Every input is bounded before it is read, a refusal is
//! one of a closed list with no field ([`Refused`]), and no `Debug` shows what somebody sent.

#![forbid(unsafe_code)]

/// `Debug` that names the type and shows nothing of it.
macro_rules! shows_nothing {
    ($($name:ty),+) => {$(
        impl std::fmt::Debug for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}

mod account;
mod answer;
pub mod browser;
mod ceremony;
mod code;
mod group;
mod passkey;
mod seal;
mod stored;
#[cfg(any(test, feature = "test-util"))]
#[path = "tests/device.rs"]
#[allow(clippy::unwrap_used, missing_debug_implementations)]
pub mod testing;
#[cfg(test)]
mod tests;
mod user;

pub use account::{
    Account, CHANGES_KEPT, CodeKind, CodeRecord, Found, MAX_LABEL, MAX_PASSKEYS, MAX_RECORD_LEN,
    SIGN_INS_KEPT, Use, What,
};
pub use answer::{EnrolmentAnswer, SignInAnswer};
pub use ceremony::{Asked, Enrolling, ForProgram, Passkeys};
pub use code::EnrolmentCode;
pub use group::Group;
pub use seal::LIFETIME;
pub use stored::Passkey;
pub use user::{MAX_DISPLAY_NAME, MAX_GROUPS, User};

/// Why something is refused: for the caller's log and records. A stranger is told one text for all
/// of them, except [`Refused::AskAgain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refused {
    /// The sealed challenge is past its end, not of this program (a restart), or of a form it does
    /// not read. A new challenge helps.
    AskAgain,
    /// The challenge is for another purpose, organization, account or code, or was used before.
    Challenge,
    /// Too long, not of the form it must have, or with something after its end.
    Malformed,
    /// Made for another site or another origin.
    Origin,
    /// Made in a page that another site shows in a frame.
    Framed,
    /// The device did not check who holds it, or nobody touched it.
    NotVerified,
    /// Not one of the algorithms asked for, or a passkey the account has already.
    NotAsked,
    /// The two backup flags contradict each other or what was enrolled.
    Backup,
    /// The passkey is not one of the account's, or it names another account.
    NotTheAccounts,
    Signature,
    /// The account waits for a code to be used, or was never opened by one.
    Blocked,
    /// Not the newest code of the account, past its end, or used.
    Code,
    /// The account has as many passkeys as it can.
    Full,
    /// Another of its passkeys has that name.
    NameTaken,
    /// The passkey is the account's last.
    Last,
    /// The signature holds and the counter did not rise: the passkey may have been copied.
    CounterBack,
    /// The name or origin of the site cannot be used, or the system gave no random bytes.
    Unusable,
}

/// Base64url without padding, strictly.
pub(crate) mod base64url {
    use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
    use serde::{Deserialize as _, Deserializer, Serializer, de::Error as _};

    pub fn encode(bytes: impl AsRef<[u8]>) -> String {
        URL_SAFE_NO_PAD.encode(bytes)
    }

    pub fn decode(text: &str) -> Option<Vec<u8>> {
        URL_SAFE_NO_PAD.decode(text).ok()
    }

    pub fn serialize<S: Serializer>(bytes: &[u8], s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&encode(bytes))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<u8>, D::Error> {
        decode(&String::deserialize(d)?).ok_or_else(|| D::Error::custom("not base64url"))
    }
}

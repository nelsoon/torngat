//! An organization's emergency account: its sign-in with a passkey, and the code with which it gets its
//! first one.
//!
//! The sign-in is on the pages of the web interface's sign-in: a page asks for a challenge
//! (`POST /v1/orgs/{org}/emergency:challenge`), has the browser answer it, and hands the answer in
//! (`POST /v1/orgs/{org}/emergency:signIn`) for a session.
//!
//! A program on the person's computer is signed in on the same pages. It makes a secret and gives the page the
//! secret's hash, for which the page asks for the challenge (`?purpose=program&program=`); the answer handed
//! in (`emergency:signInProgram`) gives a code, no session. The page hands the code to the program, which
//! sends it with the secret (`POST /v1/orgs/{org}/emergency:redeem`) for its session.
//!
//! The platform's operator makes a code ([`EmergencyCode`]) and hands it over. On the same pages it is
//! used in three requests, each with the code: `emergency:beginEnrolment` asks for a challenge,
//! `emergency:enrol` hands in what `navigator.credentials.create()` answered, and
//! `emergency:confirmEnrolment` the answer to one sign-in with the new passkey. Nothing is recorded before
//! the last.
//!
//! The account itself enrols another passkey on the same pages by the same three requests, without a code:
//! the first hands in the answer of a passkey that it has to a challenge asked for with
//! `?purpose=enrolment`, and the others go on by what is sealed. The passkey is then one more, and not the
//! only one; that a passkey was shown is recorded at the first request. An administrator of the
//! organization removes one (`POST /v1/orgs/{org}/emergency:removePasskey`).
//!
//! The local users of an organization ([`crate::user`]) sign in and enrol passkeys by the same requests, each
//! with `?account=user` ([`AccountKind`]). With their code they send their name. What an administrator gave
//! them is a code of a user, and the passkey is one of that user.
//!
//! Bytes are base64url text without padding, as a browser writes them.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Name;

/// Whose account such a request is for, its query's `account`. A passkey or a code of the other kind does
/// not do.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum AccountKind {
    /// The organization's emergency account.
    #[default]
    Emergency,
    /// That of one of the organization's local users.
    User,
}

impl AccountKind {
    /// Refuses a request for such an account that says who the user is where nothing needs it, or does not
    /// where it is `with_code`. Without a code, what it is done with says it.
    pub fn check_user(self, user: Option<&Name>, with_code: bool) -> Result<(), EmergencyError> {
        let needed = self == Self::User && with_code;
        let right = user.is_some() == needed;
        right.then_some(()).ok_or(EmergencyError::UserOfCode)
    }
}

/// Longest name of a passkey, in characters.
pub const MAX_PASSKEY_NAME: usize = 64;
/// How long a code can be used unless the request says otherwise, and at most.
pub const DEFAULT_CODE_TTL_SECONDS: u64 = 24 * 60 * 60;
pub const MAX_CODE_TTL_SECONDS: u64 = 7 * 24 * 60 * 60;
/// And at least.
pub const MIN_CODE_TTL_SECONDS: u64 = 60;

/// The `purpose` of `POST /v1/orgs/{org}/emergency:challenge`. The answer does for nothing else.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ChallengePurpose {
    /// To sign in.
    #[default]
    SignIn,
    /// To begin the enrolment of another passkey.
    Enrolment,
    /// To sign a program in, the one whose secret has the hash in the query's `program`.
    Program,
}

/// The answer to `POST /v1/orgs/{org}/emergency:challenge`: what a page gives to
/// `navigator.credentials.get()`. It lists no passkey, and is the same whether there is such an
/// organization or account.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmergencyChallenge {
    /// The `challenge`.
    pub challenge: String,
    /// The `rpId`: the name that the passkeys are bound to.
    pub rp_id: String,
    /// Sent back with the answer, as it is.
    pub sealed: String,
    /// The seconds it can be answered in.
    pub expires_in: u64,
}

/// Body of `POST /v1/orgs/{org}/emergency:signIn`: the browser's answer, by its own names for the
/// parts.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EmergencySignInRequest {
    /// Of the challenge.
    pub sealed: String,
    /// `rawId`.
    pub credential_id: String,
    /// `response.clientDataJSON`.
    pub client_data_json: String,
    /// `response.authenticatorData`.
    pub authenticator_data: String,
    /// `response.signature`.
    pub signature: String,
    /// `response.userHandle`.
    pub user_handle: String,
}

/// The answer to `POST /v1/orgs/{org}/emergency:signInProgram`, whose body is that of `emergency:signIn`:
/// what the page hands to the program. It is worth nothing without that program's secret, and does once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmergencyProgramCode {
    pub code: String,
    /// The seconds it can be used in.
    pub expires_in: u64,
}

/// Body of `POST /v1/orgs/{org}/emergency:redeem`. Its answer is that of `POST /v1/orgs/{org}/sessions`,
/// with the session's token.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RedeemEmergencyProgramCode {
    pub code: String,
    /// The secret of this sign-in, 43 characters of base64url: the challenge was asked for with its
    /// SHA-256, in base64url too, as `S256` of RFC 7636 has it.
    pub secret: String,
}

/// Body of `POST /v1/platform/organizations/{org}:newSetupCode` and of `:recoverEmergencyAccount`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NewEmergencyCode {
    /// How long the code can be used, in seconds: 60 to 604800, 86400 if absent.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttl_seconds: Option<u64>,
}

impl NewEmergencyCode {
    pub fn validate(&self) -> Result<(), EmergencyError> {
        let lasts = self.ttl().whole_seconds().unsigned_abs();
        let known = (MIN_CODE_TTL_SECONDS..=MAX_CODE_TTL_SECONDS).contains(&lasts);
        known.then_some(()).ok_or(EmergencyError::Ttl)
    }

    pub fn ttl(&self) -> time::Duration {
        let seconds = self.ttl_seconds.unwrap_or(DEFAULT_CODE_TTL_SECONDS);
        time::Duration::seconds(i64::try_from(seconds).unwrap_or(i64::MAX))
    }
}

/// A code with which one passkey is enrolled as the organization's emergency account. Only its hash is
/// stored: it is shown this once. The newest one alone can be used, once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmergencyCode {
    pub code: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
}

/// Body of `POST /v1/orgs/{org}/emergency:beginEnrolment`: a code, or the answer of a passkey that the
/// account has.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct BeginEmergencyEnrolment {
    /// The name of the local user whose code it is: with one of a user, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Name>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// To a challenge of `emergency:challenge?purpose=enrolment`: that of a sign-in does not do.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub answer: Option<EmergencySignInRequest>,
}

impl BeginEmergencyEnrolment {
    pub fn validate(&self) -> Result<(), EmergencyError> {
        let one = self.code.is_some() != self.answer.is_some();
        one.then_some(()).ok_or(EmergencyError::CodeOrAnswer)
    }
}

/// The answer to `POST /v1/orgs/{org}/emergency:beginEnrolment`: what a page gives to
/// `navigator.credentials.create()`. It asks for a passkey that is found without a list
/// (`residentKey: "required"`) and for the check of who holds it (`userVerification: "required"`), and
/// for no attestation.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmergencyEnrolment {
    /// The `challenge`.
    pub challenge: String,
    /// `rp.id`: the name that the passkey is bound to, for ever.
    pub rp_id: String,
    /// `user.id`.
    pub user_id: String,
    /// `user.name` and `user.displayName`: what the device shows.
    pub user_name: String,
    /// The `alg` of each of `pubKeyCredParams`, the first preferred.
    pub algorithms: Vec<i64>,
    /// The `id` of each of `excludeCredentials`: the passkeys that the account has already. Not with a
    /// code, which replaces them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exclude_credentials: Vec<String>,
    /// Sent back with the answer, as it is.
    pub sealed: String,
    /// The seconds it can be answered in.
    pub expires_in: u64,
}

/// Body of `POST /v1/orgs/{org}/emergency:enrol`. Its answer is an [`EmergencyChallenge`], for one
/// sign-in with the new passkey.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EnrolEmergencyPasskey {
    /// The name of the local user whose code it is: with one of a user, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Name>,
    /// If it was begun with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// Of the challenge.
    pub sealed: String,
    /// `response.clientDataJSON`.
    pub client_data_json: String,
    /// `response.attestationObject`.
    pub attestation_object: String,
}

/// Body of `POST /v1/orgs/{org}/emergency:confirmEnrolment`. From its answer on the passkey is the
/// account's: the only one, and the code is used; or one more, without a code.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConfirmEmergencyEnrolment {
    /// The name of the local user whose code it is: with one of a user, and only then.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub user: Option<Name>,
    /// If it was begun with one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<String>,
    /// What the passkey is called: where it is kept, not whose it is. 1 to 64 characters, no space first
    /// or last, and not the name of another of the account's.
    pub name: String,
    /// The answer to the challenge of `emergency:enrol`.
    pub answer: EmergencySignInRequest,
}

impl ConfirmEmergencyEnrolment {
    pub fn validate(&self) -> Result<(), EmergencyError> {
        let count = self.name.chars().count();
        let shown = (1..=MAX_PASSKEY_NAME).contains(&count);
        let shown = shown && !self.name.chars().any(crate::is_hidden);
        let shown = shown && self.name.trim() == self.name;
        shown.then_some(()).ok_or(EmergencyError::PasskeyName)
    }
}

/// Body of `POST /v1/orgs/{org}/emergency:removePasskey`. The last one is not removed. The account's
/// session ends.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RemoveEmergencyPasskey {
    pub name: String,
}

/// An organization's emergency account, as `GET /v1/orgs/{org}/emergency` answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmergencyAccount {
    pub state: EmergencyState,
    /// Until when the newest code can be used, if it was not used.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub code_expire_time: Option<OffsetDateTime>,
    /// Its passkeys, four at most. While the account is `blocked` they do not sign in.
    pub passkeys: Vec<EmergencyPasskey>,
    /// How often one of its passkeys was ever used, and how often they changed.
    pub uses: u64,
    pub changes: u64,
    /// When a passkey was last refused as its counter went back: there may be a copy of it.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub counter_back_time: Option<OffsetDateTime>,
}

/// What the platform's operator sees of an organization's emergency account, as
/// `GET /v1/platform/organizations/{org}/emergency` answers: whether somebody can sign in with it. What
/// its passkeys are called and when they were used is the organization's own.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmergencyAccountStatus {
    pub state: EmergencyState,
    /// While it is `open`, a time from which on it was: when the oldest passkey that it still has was
    /// enrolled. It can have been open before, by one that was removed.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub open_since: Option<OffsetDateTime>,
    /// How many passkeys sign in: none unless it is `open`.
    pub passkey_count: u32,
    /// Until when the newest code can be used, if it was not used.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub code_expire_time: Option<OffsetDateTime>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum EmergencyState {
    /// There is no account.
    None,
    /// Its passkeys sign in.
    Open,
    /// No passkey signs in: it waits for a code of the platform's operator to be used, or cannot be read.
    Blocked,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct EmergencyPasskey {
    pub name: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub last_use_time: Option<OffsetDateTime>,
}

/// What is wrong with such a request. No message repeats a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum EmergencyError {
    #[error("ttl_seconds must be between {MIN_CODE_TTL_SECONDS} and {MAX_CODE_TTL_SECONDS}")]
    Ttl,
    #[error(
        "name must be 1 to {MAX_PASSKEY_NAME} characters, none of them a control or hidden one, and no \
         space first or last"
    )]
    PasskeyName,
    #[error("send either code or answer")]
    CodeOrAnswer,
    #[error("send user with the code of a local user, and only then")]
    UserOfCode,
}

/// Nothing of what is in it.
macro_rules! shows_nothing {
    ($($name:ty),+) => {$(
        impl fmt::Debug for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.debug_struct(stringify!($name)).finish_non_exhaustive()
            }
        }
    )+};
}

shows_nothing!(
    EmergencyChallenge,
    EmergencySignInRequest,
    EmergencyProgramCode,
    RedeemEmergencyProgramCode,
    EmergencyCode,
    BeginEmergencyEnrolment,
    EmergencyEnrolment,
    EnrolEmergencyPasskey,
    ConfirmEmergencyEnrolment
);

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_emergency_sign_in_known_answers() {
        let s = |s: &str| s.to_owned();
        let challenge = EmergencyChallenge {
            challenge: s("Y2hhbGxlbmdl"),
            rp_id: s("login.example"),
            sealed: s("c2VhbGVk"),
            expires_in: 60,
        };
        let known = concat!(
            r#"{"challenge":"Y2hhbGxlbmdl","rp_id":"login.example","sealed":"c2VhbGVk","#,
            r#""expires_in":60}"#
        );
        assert_eq!(serde_json::to_string(&challenge).unwrap(), known);
        let read: EmergencyChallenge = serde_json::from_str(known).unwrap();
        assert_eq!(read, challenge);

        let answer = EmergencySignInRequest {
            sealed: s("c2VhbGVk"),
            credential_id: s("aWQ"),
            client_data_json: s("e30"),
            authenticator_data: s("ZGF0YQ"),
            signature: s("c2ln"),
            user_handle: s("dXNlcg"),
        };
        let known = concat!(
            r#"{"sealed":"c2VhbGVk","credential_id":"aWQ","client_data_json":"e30","#,
            r#""authenticator_data":"ZGF0YQ","signature":"c2ln","user_handle":"dXNlcg"}"#
        );
        assert_eq!(serde_json::to_string(&answer).unwrap(), known);
        let read = |text: &str| serde_json::from_str::<EmergencySignInRequest>(text);
        assert_eq!(read(known).unwrap(), answer);
        assert!(read(&known.replacen('{', r#"{"more":1,"#, 1)).is_err());
        assert!(read(&known.replacen(r#""signature":"c2ln","#, "", 1)).is_err());

        let shown = format!("{challenge:?} {answer:?}");
        let nothing = "EmergencyChallenge { .. } EmergencySignInRequest { .. }";
        assert_eq!(shown, nothing);
    }

    #[test]
    fn a_program_s_sign_in_known_answers() {
        let s = |s: &str| s.to_owned();
        let given = EmergencyProgramCode {
            code: s("c2VhbGVk.dGFn"),
            expires_in: 60,
        };
        known(&given, r#"{"code":"c2VhbGVk.dGFn","expires_in":60}"#);
        let sent = RedeemEmergencyProgramCode {
            code: s("c2VhbGVk.dGFn"),
            secret: s("c2VjcmV0"),
        };
        let text = r#"{"code":"c2VhbGVk.dGFn","secret":"c2VjcmV0"}"#;
        known(&sent, text);
        let more = text.replacen('{', r#"{"more":1,"#, 1);
        assert!(serde_json::from_str::<RedeemEmergencyProgramCode>(&more).is_err());
        known(&ChallengePurpose::Program, r#""program""#);
        let shown = format!("{given:?} {sent:?}");
        let nothing = "EmergencyProgramCode { .. } RedeemEmergencyProgramCode { .. }";
        assert_eq!(shown, nothing);
    }

    fn known<T: Serialize + serde::de::DeserializeOwned + PartialEq + fmt::Debug>(
        value: &T,
        text: &str,
    ) {
        assert_eq!(serde_json::to_string(value).unwrap(), text);
        assert_eq!(serde_json::from_str::<T>(text).unwrap(), *value);
    }

    /// A user's code comes with the user's name, and nothing else does.
    #[test]
    fn a_user_s_enrolment_known_answers() {
        assert_eq!(AccountKind::default(), AccountKind::Emergency);
        known(&AccountKind::Emergency, r#""emergency""#);
        known(&AccountKind::User, r#""user""#);
        let ann = Name::new("ann").unwrap();
        let begin = BeginEmergencyEnrolment {
            user: Some(ann.clone()),
            code: Some("c".to_owned()),
            answer: None,
        };
        known(&begin, r#"{"user":"ann","code":"c"}"#);
        let enrol = EnrolEmergencyPasskey {
            user: Some(ann.clone()),
            code: Some("c".to_owned()),
            sealed: "c2U".to_owned(),
            client_data_json: "e30".to_owned(),
            attestation_object: "b2I".to_owned(),
        };
        let text = concat!(
            r#"{"user":"ann","code":"c","sealed":"c2U","client_data_json":"e30","#,
            r#""attestation_object":"b2I"}"#
        );
        known(&enrol, text);
        let unnamed = r#"{"user":"Ann","code":"c"}"#;
        assert!(serde_json::from_str::<BeginEmergencyEnrolment>(unnamed).is_err());
        for (kind, name, with_code, right) in [
            (AccountKind::User, true, true, true),
            (AccountKind::User, false, false, true),
            (AccountKind::User, false, true, false),
            (AccountKind::User, true, false, false),
            (AccountKind::Emergency, false, true, true),
            (AccountKind::Emergency, false, false, true),
            (AccountKind::Emergency, true, true, false),
        ] {
            let told = kind.check_user(name.then_some(&ann), with_code);
            let why = (!right).then_some(EmergencyError::UserOfCode);
            assert_eq!(told.err(), why, "{kind:?} {name} {with_code}");
        }
    }

    /// The forms without a code.
    fn by_the_account_itself(answer: EmergencySignInRequest, mut asked: EmergencyEnrolment) {
        let sent = serde_json::to_string(&answer).unwrap();
        let mut begin = BeginEmergencyEnrolment {
            user: None,
            code: None,
            answer: Some(answer.clone()),
        };
        known(&begin, &format!(r#"{{"answer":{sent}}}"#));
        assert_eq!(begin.validate(), Ok(()));
        begin.code = Some("c".to_owned());
        assert_eq!(begin.validate(), Err(EmergencyError::CodeOrAnswer));
        (begin.code, begin.answer) = (None, None);
        assert_eq!(begin.validate(), Err(EmergencyError::CodeOrAnswer));
        asked.exclude_credentials = vec!["aWQ".to_owned()];
        let text = serde_json::to_string(&asked).unwrap();
        known(&asked, &text);
        assert!(text.contains(r#""algorithms":[-7,-257],"exclude_credentials":["aWQ"],"#));
        let enrol = EnrolEmergencyPasskey {
            user: None,
            code: None,
            sealed: "c2U".to_owned(),
            client_data_json: "e30".to_owned(),
            attestation_object: "b2I".to_owned(),
        };
        let text = r#"{"sealed":"c2U","client_data_json":"e30","attestation_object":"b2I"}"#;
        known(&enrol, text);
        let name = "vault".to_owned();
        let confirm = ConfirmEmergencyEnrolment {
            user: None,
            code: None,
            name: name.clone(),
            answer,
        };
        known(&confirm, &format!(r#"{{"name":"vault","answer":{sent}}}"#));
        known(&RemoveEmergencyPasskey { name }, r#"{"name":"vault"}"#);
        known(&ChallengePurpose::default(), r#""sign_in""#);
        known(&ChallengePurpose::Enrolment, r#""enrolment""#);
    }

    #[test]
    fn the_emergency_enrolment_known_answers() {
        let s = |s: &str| s.to_owned();
        let at = OffsetDateTime::UNIX_EPOCH;
        known(&NewEmergencyCode::default(), "{}");
        let lasts = |ttl_seconds| NewEmergencyCode { ttl_seconds };
        known(&lasts(Some(60)), r#"{"ttl_seconds":60}"#);
        for (ttl, good) in [(None, true), (Some(60), true), (Some(604_800), true)] {
            assert_eq!(lasts(ttl).validate().is_ok(), good, "{ttl:?}");
        }
        for ttl in [0, 59, 604_801, u64::MAX] {
            assert_eq!(
                lasts(Some(ttl)).validate(),
                Err(EmergencyError::Ttl),
                "{ttl}"
            );
        }

        let code = EmergencyCode {
            code: s("torngate1.a.b"),
            expire_time: at,
        };
        let text = r#"{"code":"torngate1.a.b","expire_time":"1970-01-01T00:00:00Z"}"#;
        known(&code, text);
        let begin = BeginEmergencyEnrolment {
            user: None,
            code: Some(s("c")),
            answer: None,
        };
        known(&begin, r#"{"code":"c"}"#);
        let asked = EmergencyEnrolment {
            challenge: s("Y2g"),
            rp_id: s("login.example"),
            user_id: s("dWlk"),
            user_name: s("acme emergency"),
            algorithms: vec![-7, -257],
            exclude_credentials: Vec::new(),
            sealed: s("c2U"),
            expires_in: 60,
        };
        let text = concat!(
            r#"{"challenge":"Y2g","rp_id":"login.example","user_id":"dWlk","#,
            r#""user_name":"acme emergency","algorithms":[-7,-257],"sealed":"c2U","expires_in":60}"#
        );
        known(&asked, text);
        let enrol = EnrolEmergencyPasskey {
            user: None,
            code: Some(s("c")),
            sealed: s("c2U"),
            client_data_json: s("e30"),
            attestation_object: s("b2I"),
        };
        let text =
            r#"{"code":"c","sealed":"c2U","client_data_json":"e30","attestation_object":"b2I"}"#;
        known(&enrol, text);
        let mut confirm = ConfirmEmergencyEnrolment {
            user: None,
            code: Some(s("c")),
            name: s("safe, head office"),
            answer: EmergencySignInRequest {
                sealed: s("c2U"),
                credential_id: s("aWQ"),
                client_data_json: s("e30"),
                authenticator_data: s("ZGF"),
                signature: s("c2l"),
                user_handle: s("dXM"),
            },
        };
        let text = concat!(
            r#"{"code":"c","name":"safe, head office","answer":{"sealed":"c2U","#,
            r#""credential_id":"aWQ","client_data_json":"e30","authenticator_data":"ZGF","#,
            r#""signature":"c2l","user_handle":"dXM"}}"#
        );
        known(&confirm, text);
        assert_eq!(confirm.validate(), Ok(()));
        let long = "é".repeat(MAX_PASSKEY_NAME);
        for (name, good) in [(long.clone(), true), (long + "e", false), (s(""), false)] {
            confirm.name = name;
            assert_eq!(confirm.validate().is_ok(), good);
        }
        for hidden in [
            "a\nb",
            "a\u{202e}b",
            "blue key ",
            " blue key",
            " ",
            "safe\u{a0}",
        ] {
            confirm.name = s(hidden);
            assert_eq!(confirm.validate(), Err(EmergencyError::PasskeyName));
        }
        let shown = format!("{code:?} {begin:?} {asked:?} {enrol:?} {confirm:?}");
        by_the_account_itself(confirm.answer.clone(), asked.clone());
        assert_eq!(shown.matches("{ .. }").count(), 5, "{shown}");
        assert!(
            !shown.contains("torngate1") && !shown.contains("c2U"),
            "{shown}"
        );

        let account = EmergencyAccount {
            state: EmergencyState::Open,
            code_expire_time: None,
            passkeys: vec![EmergencyPasskey {
                name: s("safe"),
                create_time: at,
                last_use_time: Some(at),
            }],
            uses: 2,
            changes: 1,
            counter_back_time: None,
        };
        let text = concat!(
            r#"{"state":"open","passkeys":[{"name":"safe","create_time":"1970-01-01T00:00:00Z","#,
            r#""last_use_time":"1970-01-01T00:00:00Z"}],"uses":2,"changes":1}"#
        );
        known(&account, text);

        let mut status = EmergencyAccountStatus {
            state: EmergencyState::Open,
            open_since: Some(at),
            passkey_count: 2,
            code_expire_time: None,
        };
        let text = r#"{"state":"open","open_since":"1970-01-01T00:00:00Z","passkey_count":2}"#;
        known(&status, text);
        (status.state, status.open_since) = (EmergencyState::None, None);
        (status.passkey_count, status.code_expire_time) = (0, Some(at));
        let text =
            r#"{"state":"none","passkey_count":0,"code_expire_time":"1970-01-01T00:00:00Z"}"#;
        known(&status, text);
    }
}

//! Session tokens: Torngat's own credential for a person who signed in.
//!
//! Text form: `torngatu1.<holder>.<id>.<secret>`
//! - `holder`: whose session it is, a SHA-256 (64 hex, [`Holder`]); not secret.
//! - `id`: 16 random bytes (32 hex). With `holder`, the lookup key; not secret.
//! - `secret`: 32 random bytes (64 hex). Only its SHA-256 is stored.
//!
//! A person's session at another organization than their own has a text of its own, which names their
//! organization too ([`SwitchToken`], #559).
//!
//! The secret's size, hash at rest and constant-time comparison are a join token's
//! ([`crate::token`]). The customers' API makes and takes them (#558).

use std::fmt;

use uuid::Uuid;
use zeroize::Zeroizing;

use crate::token::dotted;
use crate::{PkiError, digest_eq, hex, hex_sha256, random, unhex};

/// Another than the join and the renewal tokens', so that none is taken for another.
pub const SESSION_PREFIX: &str = "torngatu1";
/// Another again: a session at home is never taken for one at another organization, nor the reverse.
pub const SWITCH_PREFIX: &str = "torngatv1";

/// Whose session it is: a label of the person or of the service, the same for all their sessions, and no
/// secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Holder(String);

impl Holder {
    /// The person `subject` of the identity provider whose record has the uid `provider_uid`:
    /// SHA-256 over `torngat/subject/v1`, a zero byte, the uid as text (lowercase, with hyphens),
    /// a zero byte, and the subject.
    pub fn person(provider_uid: Uuid, subject: &str) -> Self {
        let uid = provider_uid.hyphenated();
        Self(hex_sha256(
            format!("torngat/subject/v1\0{uid}\0{subject}").as_bytes(),
        ))
    }

    /// The super admin of the organization `org`: SHA-256 over `torngat/emergency/v1`, a zero byte
    /// and the organization's name. Of the name, as whoever looks the session up knows no uid yet; the
    /// session's record has it.
    pub fn super_admin(org: &torngat_api::Name) -> Self {
        Self(hex_sha256(
            format!("torngat/emergency/v1\0{org}").as_bytes(),
        ))
    }

    /// The service account with the uid `service`, which acts as the account with the uid `account` of
    /// another organization: SHA-256 over `torngat/service/v1`, a zero byte, the first uid as text
    /// (lowercase, with hyphens), a zero byte, and the second.
    pub fn service(service: Uuid, account: Uuid) -> Self {
        let (service, account) = (service.hyphenated(), account.hyphenated());
        Self(hex_sha256(
            format!("torngat/service/v1\0{service}\0{account}").as_bytes(),
        ))
    }

    /// Its 64 hex digits, as the 2 and the 62 that are two segments of a store key: one segment
    /// has at most 63 characters.
    pub fn parts(&self) -> (&str, &str) {
        self.0.split_at(2)
    }

    /// Its session `id`.
    pub fn session(self, id: &str) -> Result<SessionId, PkiError> {
        unhex::<16>(id).ok_or(PkiError::BadSessionToken)?;
        let id = id.to_owned();
        Ok(SessionId { holder: self, id })
    }
}

/// Which session: what its record is looked up with. Shown as `<holder>.<id>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionId {
    holder: Holder,
    id: String,
}

impl SessionId {
    pub fn parse(holder: &str, id: &str) -> Result<Self, PkiError> {
        unhex::<32>(holder).ok_or(PkiError::BadSessionToken)?;
        Holder(holder.to_owned()).session(id)
    }

    pub fn holder(&self) -> &Holder {
        &self.holder
    }

    /// The session's own part, which tells it from its holder's others.
    pub fn id(&self) -> &str {
        &self.id
    }
}

impl fmt::Display for SessionId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.holder.0, self.id)
    }
}

/// A session token as its holder has it. The secret is erased when the token is dropped and leaves
/// it only through [`SessionToken::encode`].
pub struct SessionToken {
    id: SessionId,
    secret: Zeroizing<[u8; 32]>,
}

impl fmt::Debug for SessionToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SessionToken")
            .field("id", &format_args!("{}", self.id))
            .finish_non_exhaustive()
    }
}

impl SessionToken {
    pub fn generate(holder: Holder) -> Result<Self, PkiError> {
        Ok(Self {
            id: SessionId {
                holder,
                id: hex(&random::<16>()?),
            },
            secret: Zeroizing::new(random::<32>()?),
        })
    }

    pub fn id(&self) -> &SessionId {
        &self.id
    }

    /// The text its holder sends, erased when dropped.
    pub fn encode(&self) -> Zeroizing<String> {
        let secret = self.secret_hex();
        dotted(&[SESSION_PREFIX, &self.id.holder.0, &self.id.id, &secret])
    }

    fn secret_hex(&self) -> Zeroizing<String> {
        Zeroizing::new(hex(self.secret.as_ref()))
    }

    /// Parses the text form, exactly: no space around it.
    pub fn parse(s: &str) -> Result<Self, PkiError> {
        let mut it = s.split('.');
        if it.next() != Some(SESSION_PREFIX) {
            return Err(PkiError::BadSessionToken);
        }
        Self::of_parts(it)
    }

    /// Of what follows the prefix: the holder, the id and the secret, and nothing more.
    fn of_parts<'a>(mut it: impl Iterator<Item = &'a str>) -> Result<Self, PkiError> {
        let (Some(holder), Some(id), Some(secret), None) =
            (it.next(), it.next(), it.next(), it.next())
        else {
            return Err(PkiError::BadSessionToken);
        };
        let secret = Zeroizing::new(unhex::<32>(secret).ok_or(PkiError::BadSessionToken)?);
        let id = SessionId::parse(holder, id)?;
        Ok(Self { id, secret })
    }

    /// What is stored of the secret: its SHA-256, lowercase hex.
    pub fn secret_sha256(&self) -> String {
        hex_sha256(self.secret.as_ref())
    }

    /// Whether the secret is the one whose SHA-256 is `stored`. Without one (no such session) the
    /// same hash and constant-time comparison are made, and the answer is no.
    pub fn proves(&self, stored: Option<&str>) -> bool {
        const NONE: &str = "0000000000000000000000000000000000000000000000000000000000000000";
        digest_eq(stored.unwrap_or(NONE), &self.secret_sha256()) & stored.is_some()
    }
}

/// The token of a switch: a session that a person of the organization `home` has at another one, which
/// their session at home made, or that a service of `home` has there. Text form: `torngatv1.<home>.<holder>.<id>.<secret>`, the last three as
/// in a [`SessionToken`].
///
/// `home` is where the record is looked up, and proves nothing: the secret does.
#[derive(Debug)]
pub struct SwitchToken {
    pub home: torngat_api::Name,
    pub session: SessionToken,
}

impl SwitchToken {
    /// The text its holder sends, erased when dropped.
    pub fn encode(&self) -> Zeroizing<String> {
        let (id, secret) = (&self.session.id, self.session.secret_hex());
        let home = self.home.as_str();
        dotted(&[SWITCH_PREFIX, home, &id.holder.0, &id.id, &secret])
    }

    /// Parses the text form, exactly: no space around it.
    pub fn parse(s: &str) -> Result<Self, PkiError> {
        let rest = s
            .strip_prefix(SWITCH_PREFIX)
            .and_then(|s| s.strip_prefix('.'));
        let (home, session) = rest
            .and_then(|rest| rest.split_once('.'))
            .ok_or(PkiError::BadSessionToken)?;
        Ok(Self {
            home: torngat_api::Name::new(home).map_err(|_| PkiError::BadSessionToken)?,
            session: SessionToken::of_parts(session.split('.'))?,
        })
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;
    use crate::{CaHash, JoinToken, RenewalToken};

    const HOLDER: &str = "8affd3fbc3028d0e54b22a9e377e530f8e24ad7461e3917c01a5b7669f633a22";

    fn ann() -> Holder {
        Holder::person(Uuid::from_u128(7), "ann")
    }

    /// Formats that are stored or held by clients: vectors are only ever added.
    #[test]
    fn the_session_token_known_answer() {
        assert_eq!(ann().0, HOLDER);
        assert_eq!(ann().parts(), HOLDER.split_at(2));
        assert_eq!(
            Holder::person(Uuid::from_u128(7), "é \"x\"").0,
            "162a162509aca03336f07de7ea8f21327056bb51d9f3e5eb21f4ac8113a9a94c"
        );
        let (id, secret) = ("05".repeat(16), "09".repeat(32));
        let text = format!("torngatu1.{HOLDER}.{id}.{secret}");
        let token = SessionToken::parse(&text).unwrap();
        assert_eq!(token.encode().as_str(), text);
        assert_eq!((token.id().holder(), token.id().id()), (&ann(), &*id));
        assert_eq!(token.id().to_string(), format!("{HOLDER}.{id}"));
        let digest = "8c0cc17a04942cc4f8e0fe0b302606d3108860c126428ba2ceeb5f9ed41c2b05";
        assert_eq!(token.secret_sha256(), digest);
        assert!(token.proves(Some(digest)));
    }

    /// A format, so it never changes: SHA-256 as `sha256sum` gives it.
    #[test]
    fn the_super_admin_holder_known_answer() {
        let of = |org| Holder::super_admin(&torngat_api::Name::new(org).unwrap());
        assert_eq!(
            of("acme").0,
            "78f1414fc1cdc233d990a1bcd08d1a924f0cc2661d345effab7714f690c222a3"
        );
        assert_ne!(of("acme"), of("acm"));
    }

    /// A format too. Which of the two acts as the other counts.
    #[test]
    fn the_service_holder_known_answer() {
        let of = |service, account| {
            Holder::service(Uuid::from_u128(service), Uuid::from_u128(account)).0
        };
        assert_eq!(
            of(8, 7),
            "12f0f966c9c730b6376c145996bb7141f96e1b8de7dff0f1ea9a1b0e2882fed7"
        );
        assert_eq!(
            of(7, 8),
            "603d4766fdecc14e5926a74ead3b935b353c1e51827bb825ad8cec7169b54427"
        );
    }

    #[test]
    fn a_session_token_is_taken_in_its_exact_form_alone() {
        let token = SessionToken::generate(ann()).unwrap();
        let s = token.encode();
        assert_eq!(s.len(), 172);
        assert_eq!(SessionToken::parse(&s).unwrap().encode(), s);
        let id = token.id().id();
        let renewal = RenewalToken::generate(torngat_api::Name::new("n1").unwrap());
        let renewal = renewal.unwrap().encode();
        let join = JoinToken::generate().unwrap().encode(&CaHash([7; 32]));
        assert!(JoinToken::parse(&s).is_err() && RenewalToken::parse(&s).is_err());
        for bad in [
            "",
            "torngatu1",
            &join,
            &renewal,
            &s.replacen("torngatu1", "torngatu2", 1),
            &s.replacen(HOLDER, &HOLDER[2..], 1),
            &s.replacen(HOLDER, "", 1),
            &s.replacen(HOLDER, &HOLDER.to_uppercase(), 1),
            &s.replacen(id, &id[2..], 1),
            &s.replacen(id, &format!("/{}", &id[1..]), 1),
            &format!("{}.x", s.as_str()),
            &format!("{}\n", s.as_str()),
            &format!(" {}", s.as_str()),
            &s.to_uppercase(),
            &s[..s.len() - 1],
        ] {
            assert!(SessionToken::parse(bad).is_err());
        }
    }

    #[test]
    fn a_session_token_hides_its_secret() {
        let token = SessionToken::generate(ann()).unwrap();
        let secret = hex(token.secret.as_ref());
        for shown in [format!("{token:?}"), format!("{token:#?}")] {
            assert!(shown.contains(HOLDER) && !shown.contains(&secret));
            assert!(!shown.contains(&token.secret_sha256()));
        }
        let cut = SessionToken::parse(&token.encode()[1..]).unwrap_err();
        assert_eq!(cut.to_string(), "malformed session token");
    }

    /// A format that clients hold: vectors are only ever added.
    #[test]
    fn the_switch_token_known_answer() {
        let (id, secret) = ("05".repeat(16), "09".repeat(32));
        let text = format!("torngatv1.acme.{HOLDER}.{id}.{secret}");
        let token = SwitchToken::parse(&text).unwrap();
        assert_eq!(token.encode().as_str(), text);
        assert_eq!(token.home.as_str(), "acme");
        let own = SessionToken::parse(&format!("torngatu1.{HOLDER}.{id}.{secret}")).unwrap();
        assert_eq!(token.session.id(), own.id());
        assert!(token.session.proves(Some(&own.secret_sha256())));
    }

    /// Nor is it taken for a session at home, or a session at home for it.
    #[test]
    fn a_switch_token_is_taken_in_its_exact_form_alone() {
        let home = torngat_api::Name::new("acme").unwrap();
        let session = SessionToken::generate(ann()).unwrap();
        let own = session.encode();
        let s = SwitchToken { home, session }.encode();
        assert_eq!(SwitchToken::parse(&s).unwrap().encode(), s);
        assert!(SessionToken::parse(&s).is_err());
        for bad in [
            "",
            "torngatv1",
            "torngatv1.acme",
            &own,
            &own.replacen("torngatu1", "torngatv1", 1),
            &s.replacen("torngatv1", "torngatu1", 1),
            &s.replacen("torngatv1.", "torngatv1", 1),
            &s.replacen("acme", "", 1),
            &s.replacen("acme", "ac/me", 1),
            &s.replacen("acme", "ac.me", 1),
            &s.replacen("acme", "Acme", 1),
            &s.replacen("acme", &"a".repeat(64), 1),
            &format!("{}.x", s.as_str()),
            &format!("{}\n", s.as_str()),
            &format!(" {}", s.as_str()),
            &s[..s.len() - 1],
        ] {
            assert!(SwitchToken::parse(bad).is_err(), "{bad}");
        }
        let token = SwitchToken::parse(&s).unwrap();
        let shown = format!("{token:?} {token:#?}");
        assert!(shown.contains("acme") && !shown.contains(&*token.session.secret_hex()));
        assert!(!shown.contains(&token.session.secret_sha256()));
    }

    #[test]
    fn a_session_is_proved_by_its_own_secret_alone() {
        let [token, other] = [(); 2].map(|()| SessionToken::generate(ann()).unwrap());
        assert_ne!(token.id(), other.id());
        assert!(token.proves(Some(&token.secret_sha256())));
        assert!(!other.proves(Some(&token.secret_sha256())));
        assert!(!token.proves(None) && !token.proves(Some("")));
    }
}

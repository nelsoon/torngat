//! Sessions of people who signed in: what a client sends once, with the token of an identity
//! provider, and the session it gets for every other request
//! (`POST /v1/orgs/{org}/sessions`); and what it sends with that session for one at another
//! organization, a visit (`POST /v1/orgs/{org}/visits`).

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Name;
use crate::outside::{OutsideError, two_customers};
use crate::whoami::WhoAmI;

/// The reason in a `401`: the session is over, and a new sign-in gives another. Of a visit, a new visit
/// does, for as long as the session at home lasts and the two organizations agree.
pub const SESSION_ENDED: &str = "SESSION_ENDED";
/// The reason in a `429`: the organization has as many sessions as it can.
pub const ORGANIZATION_SESSIONS_FULL: &str = "ORGANIZATION_SESSIONS_FULL";
/// The reason in a `429` to the web interface: the person has as many sessions as they can, none of
/// them of a browser. A sign-in in a browser ends no other kind of session.
pub const PERSON_SESSIONS_FULL: &str = "PERSON_SESSIONS_FULL";

/// The `client` of the web interface. Its session is in a cookie, and works nowhere else.
pub const WEB_CLIENT: &str = "web";
/// What the `nonce` of the web interface's sign-ins begins with: a provider's token with such a one
/// makes a session of the web interface and no other, and one without it makes none.
pub const WEB_NONCE_PREFIX: &str = "torngatw1.";

/// Body of `POST /v1/orgs/{org}/sessions`, by its `grant`: what the session is asked with. A grant
/// or a field that is not known is refused.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "grant", rename_all = "snake_case", deny_unknown_fields)]
pub enum CreateSessionRequest {
    /// The token of an identity provider of the organization, sent as the request's bearer and
    /// never in the body.
    ProviderToken {
        /// The program that asks, for people to tell their sessions apart: `cli`. `web` is the web
        /// interface's alone, whose session is answered in a cookie.
        client: Name,
    },
}

/// Body of `POST /v1/orgs/{org}/visits`: a session for the caller at another organization, by their
/// session at their own, which is the one in the path. Both must have agreed to it
/// (`outsideOrganizations`), and then the session alone gives nothing there: a role does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateVisitRequest {
    /// The name of the other organization.
    pub organization: Name,
}

impl CreateVisitRequest {
    /// Checks it for a person of the organization `home`.
    pub fn validate_from(&self, home: &Name) -> Result<(), OutsideError> {
        two_customers(home, &self.organization)
    }
}

/// A session as the API shows it. It never lasts longer than the token it was made from; one of the
/// web interface lasts as long as its organization says (`web_session_seconds`), and at most a day from
/// that token's issue. A visit never lasts longer than the session that it was made with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SessionInfo {
    /// 32 hex digits, no secret.
    pub id: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
    /// The seconds left when this was answered, for a client whose clock is wrong.
    pub expires_in: u64,
    pub client: Name,
}

/// The answer to `POST /v1/orgs/{org}/sessions`, and to `POST /v1/orgs/{org}/visits`. Only the token's
/// hash is stored: it is shown this once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CreateSessionResponse {
    /// The full token text, the bearer of every other request. A plain text, which is not erased
    /// when dropped: who makes or keeps it moves it to a type that is. Left out for the web interface,
    /// which has it in the answer's cookie alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    pub session: SessionInfo,
    pub who: WhoAmI,
}

/// Neither the token nor who it is.
impl fmt::Debug for CreateSessionResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CreateSessionResponse")
            .field("session", &self.session)
            .finish_non_exhaustive()
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    #[test]
    fn the_session_request_known_answer() {
        let request = CreateSessionRequest::ProviderToken {
            client: Name::new("cli").unwrap(),
        };
        let known = r#"{"grant":"provider_token","client":"cli"}"#;
        assert_eq!(serde_json::to_string(&request).unwrap(), known);
        let read = serde_json::from_str::<CreateSessionRequest>;
        assert_eq!(read(known).unwrap(), request);
        for bad in [
            r#"{"client":"cli"}"#,
            r#"{"grant":"provider_token"}"#,
            r#"{"grant":"account_key","client":"cli"}"#,
            r#"{"grant":"provider_token","client":"C L I"}"#,
            r#"{"grant":"provider_token","client":"cli","home":"acme"}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn the_visit_request_known_answer() {
        let name = |s| Name::new(s).unwrap();
        let to = |s| CreateVisitRequest {
            organization: name(s),
        };
        let known = r#"{"organization":"beta"}"#;
        assert_eq!(serde_json::to_string(&to("beta")).unwrap(), known);
        let read = serde_json::from_str::<CreateVisitRequest>;
        assert_eq!(read(known).unwrap(), to("beta"));
        for bad in [
            "{}",
            r#"{"organization":"B E"}"#,
            r#"{"organization":"beta","client":"web"}"#,
            r#"{"organization":"beta","account":"ci"}"#,
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
        // Between two customers, never the platform's own organization.
        let acme = name("acme");
        assert!(to("beta").validate_from(&acme).is_ok());
        assert!(to("acme").validate_from(&acme).is_err());
        assert!(to("system").validate_from(&acme).is_err());
        assert!(to("beta").validate_from(&name("system")).is_err());
    }

    #[test]
    fn the_session_answer_known_answer_and_its_debug_without_the_token() {
        let name = |s| Name::new(s).unwrap();
        let answer = CreateSessionResponse {
            token: Some("the-secret-text".into()),
            session: SessionInfo {
                id: "05".repeat(16),
                create_time: OffsetDateTime::UNIX_EPOCH,
                expire_time: OffsetDateTime::UNIX_EPOCH + time::Duration::MINUTE,
                expires_in: 60,
                client: name("cli"),
            },
            who: WhoAmI::AdminKey {
                name: name("laptop"),
            },
        };
        let known = concat!(
            r#"{"token":"the-secret-text","session":{"id":"05050505050505050505050505050505","#,
            r#""create_time":"1970-01-01T00:00:00Z","expire_time":"1970-01-01T00:01:00Z","#,
            r#""expires_in":60,"client":"cli"},"who":{"kind":"admin_key","name":"laptop"}}"#
        );
        assert_eq!(serde_json::to_string(&answer).unwrap(), known);
        let read: CreateSessionResponse = serde_json::from_str(known).unwrap();
        assert_eq!(read, answer);
        let shown = format!("{answer:?} {answer:#?}");
        assert!(!shown.contains("secret-text") && !shown.contains("laptop"));
        let reasons = [SESSION_ENDED, ORGANIZATION_SESSIONS_FULL];
        assert_eq!(reasons, ["SESSION_ENDED", "ORGANIZATION_SESSIONS_FULL"]);
        assert_eq!(PERSON_SESSIONS_FULL, "PERSON_SESSIONS_FULL");
        // The web interface's has no token, and no word of one.
        let web = CreateSessionResponse {
            token: None,
            ..answer
        };
        let known = known.replacen(r#""token":"the-secret-text","#, "", 1);
        assert_eq!(serde_json::to_string(&web).unwrap(), known);
        let read: CreateSessionResponse = serde_json::from_str(&known).unwrap();
        assert_eq!(read, web);
        assert_eq!((WEB_CLIENT, WEB_NONCE_PREFIX), ("web", "torngatw1."));
    }
}

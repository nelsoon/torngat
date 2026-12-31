//! Sessions of people who signed in: what a client sends once, with the token of an identity
//! provider, and the session it gets for every other request
//! (`POST /v1/orgs/{org}/sessions`); and what it sends with that session for one at another
//! organization, a switch (`POST /v1/orgs/{org}/sessions:switch`). A service account asks for a switch too, with its
//! key.

use std::fmt;

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Name;
use crate::external::{ExternalError, ExternalId, two_customers};
use crate::whoami::WhoAmI;

/// The reason in a `401`: the session lets nobody in. One whose `renewable_until` is ahead is renewed, and
/// goes on; after that, or when its renewal is told this too, a new sign-in gives another. Of a switch, a
/// new switch does, for as long as the session at home lasts and the two organizations agree.
pub const SESSION_ENDED: &str = "SESSION_ENDED";
/// The reason in a `429`: the organization has as many sessions as it can.
pub const ORGANIZATION_SESSIONS_FULL: &str = "ORGANIZATION_SESSIONS_FULL";
/// The reason in a `429` to the web interface: the person has as many sessions as they can, none of
/// them of a browser. A sign-in in a browser ends no other kind of session.
pub const PERSON_SESSIONS_FULL: &str = "PERSON_SESSIONS_FULL";
/// The reason in a `503` to a sign-in with a provider's code: there is no session, and the code may be
/// used up. A new sign-in, with another code, may do; if not, an administrator of the organization looks
/// at the provider.
pub const SIGN_IN_NOT_FINISHED: &str = "SIGN_IN_NOT_FINISHED";
/// The reason in a `429` to a service account: it has as many sessions as it can as that account of the
/// other organization. None of them is ended for a new one: one session is for many requests.
pub const SERVICE_SESSIONS_FULL: &str = "SERVICE_SESSIONS_FULL";

/// The `client` of the web interface. Its session is in a cookie, and works nowhere else.
pub const WEB_CLIENT: &str = "web";
/// What the `nonce` of the web interface's sign-ins begins with: a provider's token with such a one
/// makes a session of the web interface and no other, and one without it makes none.
pub const WEB_NONCE_PREFIX: &str = "torngatw1.";
/// What the `nonce` of every other client's sign-ins is: this, and the SHA-256 of a secret as `S256` of
/// RFC 7636 has it (of its 43 characters, in base64url without padding). The secret is sent once, with the
/// token: a token that a refresh gave, which has that `nonce` or none, makes no session.
pub const PROGRAM_NONCE_PREFIX: &str = "torngatc1.";

/// Body of `POST /v1/orgs/{org}/sessions`, by its `grant`: what the session is asked with. A grant
/// or a field that is not known is refused.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(tag = "grant", rename_all = "snake_case", deny_unknown_fields)]
pub enum CreateSessionRequest {
    /// The token of an identity provider of the organization, sent as the request's bearer and
    /// never in the body.
    ProviderToken {
        /// The program that asks, for people to tell their sessions apart: `cli`. `web` is the web
        /// interface's alone, whose session is answered in a cookie.
        client: Name,
        /// The secret of this sign-in, 43 characters of base64url: the `nonce` that the provider was
        /// asked with is `torngatc1.` and its SHA-256, in base64url too. For every client but `web`,
        /// which sends none.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        secret: Option<String>,
    },
    /// A session that there is, for longer: with a new token of the same person from the same
    /// identity provider, sent as the request's bearer. The session keeps its id, its token and
    /// its `renewable_until`; its answer has no token.
    Renewal {
        /// The full token text of the session.
        session: String,
    },
    /// The code that an identity provider of the organization gave the browser, for a provider that
    /// signs people in only with a client that has a secret: the API asks the provider for the token,
    /// as `server_finishes` of `GET /v1/orgs/{org}/signIn` says. Without a bearer. For the web
    /// interface's pages of the sign-in alone. A code works once: it is sent
    /// again only after an answer with `Retry-After`, any other may have used it up.
    ProviderCode {
        /// `web`.
        client: Name,
        /// The name of the provider that the browser came back from.
        provider: Name,
        /// The code, as it came.
        code: String,
        /// Of PKCE (RFC 7636): what the page kept when it sent the browser away, 43 to 128 characters.
        code_verifier: String,
        /// The `nonce` that the provider was asked with, which begins with `torngatw1.`: the token has
        /// to have the same.
        nonce: String,
    },
}

/// No secret, and which grant.
impl fmt::Debug for CreateSessionRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ProviderToken { client, .. } => {
                let mut shown = f.debug_struct("ProviderToken");
                shown.field("client", client).finish_non_exhaustive()
            }
            Self::Renewal { .. } => f.debug_struct("Renewal").finish_non_exhaustive(),
            Self::ProviderCode {
                client, provider, ..
            } => {
                let mut shown = f.debug_struct("ProviderCode");
                shown.field("client", client).field("provider", provider);
                shown.finish_non_exhaustive()
            }
        }
    }
}

/// Body of `POST /v1/orgs/{org}/sessions:switch`: a session for a person at another organization. The
/// path has their own, and they ask with their session there. Both organizations must have agreed to it
/// (`externalOrganizations`), and then the session alone gives nothing: a role does.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SwitchSessionRequest {
    /// The name of the other organization.
    pub organization: Name,
}

impl SwitchSessionRequest {
    /// Checks it for a caller of the organization `home`.
    pub fn validate_from(&self, home: &Name) -> Result<(), ExternalError> {
        two_customers(home, &self.organization)
    }
}

/// Body of `POST /v1/orgs/{org}/sessions:impersonate`: a session in which a service account of the path's
/// organization acts as a service account of another one, which trusts it. It asks with its key, and the
/// session works only on a connection with the same key. Both organizations must have agreed to it
/// (`externalOrganizations`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ImpersonateRequest {
    /// The name of the other organization.
    pub organization: Name,
    /// The name there of the account to act as.
    pub service_account: Name,
    /// The external ID that the caller's own organization has for the other one (`externalOrganizations`
    /// of the caller's account). Send the one of the customer that you work for, never one that a
    /// customer sent you.
    pub external_id: ExternalId,
}

impl ImpersonateRequest {
    /// Checks it for a caller of the organization `home`.
    pub fn validate_from(&self, home: &Name) -> Result<(), ExternalError> {
        two_customers(home, &self.organization)
    }
}

/// A session as the API shows it. One of the web interface lasts as long as its organization says
/// (`web_session_seconds`). Any other is taken until the provider's token ends, and can be renewed for as
/// long as the organization says (`cli_session_seconds`). Both count from the sign-in, as the provider's
/// token dates it. A person's switch never lasts longer than the session that it was made with did then; a
/// service account's lasts an hour, and never longer than the key that it was made with.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SessionInfo {
    /// 32 hex digits, no secret.
    pub id: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    /// Until when it is taken, unless it is renewed.
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
    /// The seconds left when this was answered, for a client whose clock is wrong.
    pub expires_in: u64,
    /// Until when it can be renewed, which no renewal changes: then a new sign-in is needed. Left out for
    /// a session that is not renewed.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub renewable_until: Option<OffsetDateTime>,
    /// The seconds left of that when this was answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub renewable_for: Option<u64>,
    pub client: Name,
    /// Of a session of the web interface: whether its browser binds it, so that a copy of its cookie is
    /// refused elsewhere. Some browsers do so by themselves, seconds after the sign-in; nothing has to be
    /// set. Left out for any other session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub browser_bound: Option<bool>,
}

/// What a browser is told that binds its session ("Device Bound Session Credentials"): the answer to its own
/// two requests, `POST /v1/orgs/{org}/sessions/current:register` and `:refresh`. No other client asks them.
/// The names are those of that draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum BrowserSession {
    /// It goes on.
    Instructions(BrowserInstructions),
    /// It is over for the browser, which asks no more.
    Over {
        session_identifier: Name,
        /// `false`.
        #[serde(rename = "continue")]
        goes_on: bool,
    },
}

/// How the browser goes on with a session.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BrowserInstructions {
    /// The name of the organization.
    pub session_identifier: Name,
    /// Where it asks for the next pass.
    pub refresh_url: String,
    pub scope: BrowserScope,
    /// The cookie that is good for some minutes, for which it asks again.
    pub credentials: Vec<BrowserCredential>,
    /// The names of the hosts whose pages wait for a new pass.
    pub allowed_refresh_initiators: Vec<String>,
}

/// Which requests need the pass: those of this organization.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BrowserScope {
    pub origin: String,
    pub include_site: bool,
    pub scope_specification: Vec<BrowserScopeRule>,
}

/// One rule of the scope: a later one goes before an earlier one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BrowserScopeRule {
    /// `include` or `exclude`.
    #[serde(rename = "type")]
    pub rule: String,
    pub domain: String,
    pub path: String,
}

/// The cookie of the pass.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct BrowserCredential {
    /// `cookie`.
    #[serde(rename = "type")]
    pub kind: String,
    pub name: String,
    pub attributes: String,
}

/// The answer to `POST /v1/orgs/{org}/sessions`, and to `POST /v1/orgs/{org}/sessions:switch`. Only the token's
/// hash is stored: it is shown this once.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct CreateSessionResponse {
    /// The full token text, the bearer of every other request. A plain text, which is not erased
    /// when dropped: who makes or keeps it moves it to a type that is. Left out for the web interface,
    /// which has it in the answer's cookie alone, and of a renewal, whose caller has it.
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
            secret: None,
        };
        let known = r#"{"grant":"provider_token","client":"cli"}"#;
        assert_eq!(serde_json::to_string(&request).unwrap(), known);
        let read = serde_json::from_str::<CreateSessionRequest>;
        assert_eq!(read(known).unwrap(), request);
        // A program's has the secret of its sign-in; a renewal has the session's own text. Neither is shown.
        let with_secret = CreateSessionRequest::ProviderToken {
            client: Name::new("cli").unwrap(),
            secret: Some("s3cret".into()),
        };
        let renewal = CreateSessionRequest::Renewal {
            session: "torngatu1.s3cret".into(),
        };
        for (request, known) in [
            (
                with_secret,
                r#"{"grant":"provider_token","client":"cli","secret":"s3cret"}"#,
            ),
            (
                renewal,
                r#"{"grant":"renewal","session":"torngatu1.s3cret"}"#,
            ),
        ] {
            assert_eq!(serde_json::to_string(&request).unwrap(), known);
            assert_eq!(read(known).unwrap(), request);
            let shown = format!("{request:?} {request:#?}");
            assert!(!shown.contains("s3cret"), "{shown}");
        }
        assert_eq!(PROGRAM_NONCE_PREFIX, "torngatc1.");
        for bad in [
            r#"{"grant":"renewal"}"#,
            r#"{"grant":"renewal","session":"a","client":"cli"}"#,
            r#"{"grant":"renewal","session":null}"#,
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
    fn the_request_with_a_code_known_answer() {
        let name = |s| Name::new(s).unwrap();
        let request = CreateSessionRequest::ProviderCode {
            client: name("web"),
            provider: name("corp"),
            code: "s3cret-code".into(),
            code_verifier: "s3cret-verifier".into(),
            nonce: "torngatw1.n".into(),
        };
        let known = concat!(
            r#"{"grant":"provider_code","client":"web","provider":"corp","code":"s3cret-code","#,
            r#""code_verifier":"s3cret-verifier","nonce":"torngatw1.n"}"#
        );
        assert_eq!(serde_json::to_string(&request).unwrap(), known);
        let read = serde_json::from_str::<CreateSessionRequest>;
        assert_eq!(read(known).unwrap(), request);
        let shown = format!("{request:?} {request:#?}");
        assert!(!shown.contains("s3cret"), "{shown}");
        for field in ["client", "provider", "code", "code_verifier", "nonce"] {
            let mut without: serde_json::Value = serde_json::from_str(known).unwrap();
            without.as_object_mut().unwrap().remove(field);
            let read = serde_json::from_value::<CreateSessionRequest>(without);
            assert!(read.is_err(), "{field}");
        }
        // Where to go with it is nothing that a request says.
        let more = known.replacen('{', r#"{"redirect_uri":"https://a.example","#, 1);
        assert!(read(&more).is_err());
        assert_eq!(SIGN_IN_NOT_FINISHED, "SIGN_IN_NOT_FINISHED");
    }

    #[test]
    fn the_switch_request_known_answer() {
        let name = |s| Name::new(s).unwrap();
        let to = |s| SwitchSessionRequest {
            organization: name(s),
        };
        let known = r#"{"organization":"beta"}"#;
        assert_eq!(serde_json::to_string(&to("beta")).unwrap(), known);
        let read = serde_json::from_str::<SwitchSessionRequest>;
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
    fn the_switch_request_of_a_service_known_answer() {
        let reference = "0123456789abcdef0123456789abcdef";
        let act_as = format!(r#"{{"account":"ci","reference":"{reference}"}}"#);
        let known = format!(r#"{{"organization":"beta","act_as":{act_as}}}"#);
        // The body that a service account sent before it had a request of its own: refused, by the
        // switch and by what took its place.
        let read = serde_json::from_str::<SwitchSessionRequest>;
        assert!(read(&known).is_err());
        assert!(serde_json::from_str::<ImpersonateRequest>(&known).is_err());
    }

    #[test]
    fn the_impersonation_request_known_answer() {
        let external_id = "0123456789abcdef0123456789abcdef";
        let asked = ImpersonateRequest {
            organization: Name::new("beta").unwrap(),
            service_account: Name::new("ci").unwrap(),
            external_id: ExternalId::new(external_id).unwrap(),
        };
        let known = format!(
            r#"{{"organization":"beta","service_account":"ci","external_id":"{external_id}"}}"#
        );
        assert_eq!(serde_json::to_string(&asked).unwrap(), known);
        let read = serde_json::from_str::<ImpersonateRequest>;
        assert_eq!(read(&known).unwrap(), asked);
        for bad in &[
            known.replace(external_id, "0123"),
            known.replace(r#""ci""#, r#""C I""#),
            known.replace('}', r#","client":"cli"}"#),
            known.replace(r#""service_account":"ci","#, ""),
            known.replace(&format!(r#","external_id":"{external_id}""#), ""),
            known.replace(r#""organization":"beta","#, ""),
        ] {
            assert!(read(bad).is_err(), "{bad}");
        }
        // Between two customers, as a switch.
        let acme = Name::new("acme").unwrap();
        assert!(asked.validate_from(&acme).is_ok());
        assert!(asked.validate_from(&asked.organization).is_err());
        assert!(asked.validate_from(&Name::new("system").unwrap()).is_err());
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
                renewable_until: None,
                renewable_for: None,
                client: name("cli"),
                browser_bound: None,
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
        // One that is renewed says until when it can be.
        let mut renewed = web;
        renewed.session.renewable_until = Some(OffsetDateTime::UNIX_EPOCH + time::Duration::HOUR);
        renewed.session.renewable_for = Some(3600);
        let known = known.replacen(
            r#""expires_in":60,"#,
            r#""expires_in":60,"renewable_until":"1970-01-01T01:00:00Z","renewable_for":3600,"#,
            1,
        );
        assert_eq!(serde_json::to_string(&renewed).unwrap(), known);
        let read: CreateSessionResponse = serde_json::from_str(&known).unwrap();
        assert_eq!(read, renewed);
        // Of the web interface's, whether its browser binds it.
        renewed.session.browser_bound = Some(true);
        let known = known.replacen(
            r#""client":"cli""#,
            r#""client":"cli","browser_bound":true"#,
            1,
        );
        assert_eq!(serde_json::to_string(&renewed).unwrap(), known);
        let read: CreateSessionResponse = serde_json::from_str(&known).unwrap();
        assert_eq!(read, renewed);
    }

    /// The names are the draft's: a browser that reads another one ends the session, and says nothing.
    #[test]
    fn what_a_browser_is_told_known_answer() {
        let acme = || Name::new("acme").unwrap();
        let goes_on = BrowserSession::Instructions(BrowserInstructions {
            session_identifier: acme(),
            refresh_url: "/refresh".into(),
            scope: BrowserScope {
                origin: "https://api.example".into(),
                include_site: false,
                scope_specification: vec![BrowserScopeRule {
                    rule: "exclude".into(),
                    domain: "api.example".into(),
                    path: "/".into(),
                }],
            },
            credentials: vec![BrowserCredential {
                kind: "cookie".into(),
                name: "pass".into(),
                attributes: "Path=/".into(),
            }],
            allowed_refresh_initiators: vec!["console.example".into()],
        });
        let over = BrowserSession::Over {
            session_identifier: acme(),
            goes_on: false,
        };
        let known = concat!(
            r#"{"session_identifier":"acme","refresh_url":"/refresh","#,
            r#""scope":{"origin":"https://api.example","include_site":false,"#,
            r#""scope_specification":[{"type":"exclude","domain":"api.example","path":"/"}]},"#,
            r#""credentials":[{"type":"cookie","name":"pass","attributes":"Path=/"}],"#,
            r#""allowed_refresh_initiators":["console.example"]}"#
        );
        let ends = r#"{"session_identifier":"acme","continue":false}"#;
        for (told, known) in [(goes_on, known), (over, ends)] {
            assert_eq!(serde_json::to_string(&told).unwrap(), known);
            let read: BrowserSession = serde_json::from_str(known).unwrap();
            assert_eq!(read, told);
        }
    }
}

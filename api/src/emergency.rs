//! The sign-in of an organization's emergency account, with a passkey, on the pages of the web
//! interface's sign-in: a page asks for a challenge
//! (`POST /v1/orgs/{org}/emergency:challenge`), has the browser answer it, and hands the answer in
//! (`POST /v1/orgs/{org}/emergency:signIn`) for a session.
//!
//! Bytes are base64url text without padding, as a browser writes them.

use std::fmt;

use serde::{Deserialize, Serialize};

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

shows_nothing!(EmergencyChallenge, EmergencySignInRequest);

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
        assert_eq!(
            shown,
            "EmergencyChallenge { .. } EmergencySignInRequest { .. }"
        );
    }
}

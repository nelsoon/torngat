//! Identity providers: the OpenID Connect providers an organization's people sign in with.

use base64::Engine as _;
use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::iam::present;
use crate::image::valid_provider_url;
use crate::{Etag, Name, Object};

/// Most providers an organization has at once, and the platform.
pub const MAX_PROVIDERS_PER_ORGANIZATION: usize = 4;
/// Longest issuer, client id, claim name and scope name, in bytes.
pub const MAX_PROVIDER_TEXT_LEN: usize = 255;
/// Most client ids of a provider.
pub const MAX_AUDIENCES: usize = 4;
/// Most scope names of a provider.
pub const MAX_SCOPES: usize = 8;
/// Longest `ca`, in bytes.
pub const MAX_CA_LEN: usize = 16 << 10;
/// Bounds of `max_token_age_seconds`: 5 minutes to 24 hours.
pub const TOKEN_AGE_SECONDS: std::ops::RangeInclusive<u32> = 300..=86_400;
/// `max_token_age_seconds` when none is given: 1 hour.
pub const DEFAULT_TOKEN_AGE_SECONDS: u32 = 3600;

/// What is wrong with an identity provider. No message repeats a text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum IdentityProviderError {
    #[error(
        "issuer must be an https address of at most {MAX_PROVIDER_TEXT_LEN} bytes, on port 443, \
         without credentials, query or fragment"
    )]
    Issuer,
    #[error(
        "audiences must be 1 to {MAX_AUDIENCES} different client ids of 1 to \
         {MAX_PROVIDER_TEXT_LEN} bytes, without control or hidden characters"
    )]
    Audiences,
    #[error("algorithms must name at least one algorithm, and none twice")]
    Algorithms,
    #[error(
        "groups_claim is longer than {MAX_PROVIDER_TEXT_LEN} bytes or has control or hidden \
         characters"
    )]
    GroupsClaim,
    #[error(
        "ca must be one certificate in PEM (BEGIN CERTIFICATE to END CERTIFICATE) and nothing \
         else, at most {MAX_CA_LEN} bytes"
    )]
    Certificate,
    #[error("max_token_age_seconds must be 300 (5 minutes) to 86400 (24 hours)")]
    TokenAge,
    #[error(
        "scopes must be at most {MAX_SCOPES} different scope names of 1 to \
         {MAX_PROVIDER_TEXT_LEN} bytes, without spaces, quotes or backslashes"
    )]
    Scopes,
    #[error("web_client_id must be one of audiences")]
    WebClient,
    #[error("the issuer of a provider cannot be changed: record another provider")]
    IssuerChanged,
    #[error("the subject_claim of a provider cannot be changed: record another provider")]
    SubjectClaimChanged,
}

/// An identity provider, in its organization's scope.
pub type IdentityProvider = Object<IdentityProviderSpec, IdentityProviderStatus>;

/// The claim of a token that names a person. Two, and neither is one a person can edit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SubjectClaim {
    #[default]
    Sub,
    /// Microsoft Entra ID's object id: the same person whatever the client id, where its `sub` is
    /// not. The issuer must be that of one directory.
    Oid,
}

/// A signature algorithm of tokens, by its name in a token's `alg`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub enum TokenAlgorithm {
    #[serde(rename = "ES256")]
    Es256,
    #[serde(rename = "RS256")]
    Rs256,
    #[serde(rename = "ML-DSA-44")]
    MlDsa44,
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
    #[serde(rename = "ML-DSA-87")]
    MlDsa87,
}

/// It holds no secret. One that Torngat has at a provider is that of the client `web_client_id`, given
/// by `:setWebClientSecret` and shown by no answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IdentityProviderSpec {
    /// The provider's address, compared with a token's `iss` byte for byte. Never changes.
    pub issuer: String,
    /// The client ids accepted in a token's `aud`: each registered at the provider for signing in
    /// to Torngat, and for nothing else, or the tokens of its other uses are accepted too.
    pub audiences: Vec<String>,
    /// Never changes: a grant to a person names them by it.
    #[serde(default)]
    pub subject_claim: SubjectClaim,
    /// The signature algorithms accepted.
    #[serde(default = "default_algorithms")]
    pub algorithms: Vec<TokenAlgorithm>,
    /// The top-level claim that lists a person's groups; empty: no groups are read.
    #[serde(default = "default_groups_claim")]
    pub groups_claim: String,
    /// Set when the provider sends names of groups, not ids: a name can be another group's later. A
    /// note for whoever grants access to a group: the platform decides nothing by it.
    #[serde(default)]
    pub groups_are_names: bool,
    /// One certificate (PEM), the only authority trusted when the provider's keys are fetched, in
    /// place of the system's. A change of it throws away the keys held.
    #[serde(default)]
    pub ca: Option<String>,
    /// How long after its issue a token is accepted, however long the provider made it last.
    #[serde(default = "default_token_age")]
    pub max_token_age_seconds: u32,
    /// Tokens issued before it, by the provider's clock, are refused: everybody signs in again. The
    /// server refuses to set it more than 120 seconds ahead of its own clock.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub tokens_not_before: Option<OffsetDateTime>,
    /// Every token of the provider is refused, and nothing is fetched. Each change of it throws
    /// away the keys held. Changed by the calls `:disable` and `:enable` alone, never by a change of
    /// the spec.
    #[serde(default)]
    pub disabled: bool,
    /// Another number throws away the keys held, and they are fetched again.
    #[serde(default)]
    pub keys_generation: u64,
    /// What clients ask the provider for besides `openid`. Advice to them only.
    #[serde(default)]
    pub scopes: Vec<String>,
    /// The one of `audiences` that the pages of the web interface sign in with: a client registered at
    /// the provider without a secret, as the pages can keep none, or one whose secret was given by
    /// `:setWebClientSecret`. Without it nobody signs in in a browser with this
    /// provider. A session of the web interface is made only of a token for this client. Of an
    /// organization's provider: nobody signs in with the platform's yet.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub web_client_id: Option<String>,
}

fn default_algorithms() -> Vec<TokenAlgorithm> {
    vec![TokenAlgorithm::Es256]
}

fn default_groups_claim() -> String {
    "groups".into()
}

fn default_token_age() -> u32 {
    DEFAULT_TOKEN_AGE_SECONDS
}

/// Whether `issuer` can be a provider's: an https address on port 443, without credentials, query
/// or fragment. Where its host leads is checked when it is fetched.
pub fn valid_issuer(issuer: &str) -> bool {
    issuer.len() <= MAX_PROVIDER_TEXT_LEN && valid_provider_url(issuer) && !issuer.contains('?')
}

/// Whether `ca` is one PEM certificate and nothing else, so that a private key pasted beside it is
/// not stored. Whether it can be used is not looked at here.
fn is_one_certificate(ca: &str) -> bool {
    let inner = ca
        .trim()
        .strip_prefix("-----BEGIN CERTIFICATE-----")
        .and_then(|rest| rest.strip_suffix("-----END CERTIFICATE-----"));
    let Some(inner) = inner.filter(|_| ca.len() <= MAX_CA_LEN) else {
        return false;
    };
    let text: String = inner.split_ascii_whitespace().collect();
    let der = base64::engine::general_purpose::STANDARD.decode(text);
    // A certificate is a DER sequence.
    der.is_ok_and(|der| der.first() == Some(&0x30))
}

fn has_twice<T: PartialEq>(list: &[T]) -> bool {
    list.iter().enumerate().any(|(i, x)| list[..i].contains(x))
}

/// Whether `list` has at most `max` texts, none twice, each of a fit length and of characters that
/// are `ok`.
fn are_texts(list: &[String], max: usize, ok: impl Fn(char) -> bool) -> bool {
    let fits = |s: &String| (1..=MAX_PROVIDER_TEXT_LEN).contains(&s.len()) && s.chars().all(&ok);
    list.len() <= max && list.iter().all(fits) && !has_twice(list)
}

impl IdentityProviderSpec {
    pub fn validate(&self) -> Result<(), IdentityProviderError> {
        use IdentityProviderError as E;
        let shown = |c| !crate::is_hidden(c);
        // RFC 6749, 3.3.
        let in_scope = |c: char| c.is_ascii_graphic() && !matches!(c, '"' | '\\');
        let claim = &self.groups_claim;
        let audiences =
            !self.audiences.is_empty() && are_texts(&self.audiences, MAX_AUDIENCES, shown);
        let algorithms = !self.algorithms.is_empty() && !has_twice(&self.algorithms);
        let groups_claim = claim.len() <= MAX_PROVIDER_TEXT_LEN && claim.chars().all(shown);
        let web_client = self.web_client_id.as_ref();
        let web_client = web_client.is_none_or(|id| self.audiences.contains(id));
        let token_age = TOKEN_AGE_SECONDS.contains(&self.max_token_age_seconds);
        for (ok, error) in [
            (valid_issuer(&self.issuer), E::Issuer),
            (audiences, E::Audiences),
            (algorithms, E::Algorithms),
            (groups_claim, E::GroupsClaim),
            (
                self.ca.as_deref().is_none_or(is_one_certificate),
                E::Certificate,
            ),
            (token_age, E::TokenAge),
            (are_texts(&self.scopes, MAX_SCOPES, in_scope), E::Scopes),
            (web_client, E::WebClient),
        ] {
            if !ok {
                return Err(error);
            }
        }
        Ok(())
    }

    /// Whether a provider of this spec can be given the spec `new`.
    pub fn validate_change(&self, new: &Self) -> Result<(), IdentityProviderError> {
        new.validate()?;
        if new.issuer != self.issuer {
            return Err(IdentityProviderError::IssuerChanged);
        }
        if new.subject_claim != self.subject_claim {
            return Err(IdentityProviderError::SubjectClaimChanged);
        }
        Ok(())
    }

    /// The one certificate (PEM) trusted in place of the system's: `ca`.
    pub fn trusted_certificate(&self) -> Option<&str> {
        self.ca.as_deref()
    }

    /// Whether the keys held for a provider of this spec are thrown away when it gets the spec
    /// `new`.
    pub fn renews_keys(&self, new: &Self) -> bool {
        (&self.ca, self.disabled, self.keys_generation)
            != (&new.ca, new.disabled, new.keys_generation)
    }
}

/// The emergency stop of an identity provider: every token of it is refused from then on. It changes
/// `disabled` and nothing else, and names no version, so that no other change holds it back.
///
/// The body of `POST .../identityProviders/{provider}:disable`; none is `{}`. The server tries it again when one comes between, a bounded number of times, then answers
/// `ABORTED`. While no controller leads, or the store does not answer, it is not made, or not known to
/// be: send it again.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct DisableIdentityProvider {
    /// The caller knows that this is the provider that they signed in with, and that they and everyone
    /// else of it are locked out. Without it a person is refused that, with `WOULD_LOCK_OUT`.
    #[serde(default)]
    pub acknowledge_lock_out: bool,
}

/// Ends the stop of an identity provider: its tokens are accepted again.
///
/// The body of `POST .../identityProviders/{provider}:enable`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct EnableIdentityProvider {
    /// The provider's `metadata.etag` as it was read. Without it the request is refused: one that
    /// comes late must not undo a stop made since.
    #[serde(default)]
    pub etag: Option<Etag>,
}

/// Gives the secret of an identity provider's client `web_client_id`, for a provider that signs nobody in
/// in a browser without it. It takes the place of the one given before.
///
/// The body of `POST .../identityProviders/{provider}:setWebClientSecret`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SetWebClientSecret {
    /// 1 to 255 printable ASCII characters, spaces among them (RFC 6749, A.2). It is sent to the provider
    /// alone, and no answer has it. It cannot be used any more once the provider's `ca` or
    /// `web_client_id` is changed, until it is given again.
    pub client_secret: String,
    /// If given, the provider must still be as it was read with this etag. Without it the secret is for
    /// the provider as it is by then, also when somebody else changed its `ca` or `web_client_id` just
    /// before.
    #[cfg_attr(feature = "schema", schemars(with = "Etag"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    pub etag: Option<Etag>,
}

impl SetWebClientSecret {
    /// The most characters of a secret.
    pub const MAX_LEN: usize = 255;
    /// What a secret is, for who is told that a text is none.
    pub const WHAT: &str = "1 to 255 printable ASCII characters, spaces among them";

    /// Whether `text` can be a client's secret: [`Self::WHAT`] (RFC 6749, A.2).
    pub fn takes(text: &str) -> bool {
        (1..=Self::MAX_LEN).contains(&text.len()) && text.bytes().all(|b| matches!(b, b' '..=b'~'))
    }
}

impl std::fmt::Debug for SetWebClientSecret {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SetWebClientSecret").finish_non_exhaustive()
    }
}

/// What there is of the secret of an identity provider's client `web_client_id`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum WebClientSecret {
    /// It was given for the provider as it is. One that was damaged since shows so too.
    Set,
    /// It was given for another `ca` or `web_client_id`, or cannot be read: give it again.
    Unusable,
}

/// Server-set.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct IdentityProviderStatus {
    /// Goes up by one each time the keys held are thrown away: a change of `ca`, of `disabled` or
    /// of the spec's `keys_generation`. Keys are used only under the number they were fetched for.
    #[serde(default)]
    pub keys_generation: u64,
    /// When it last went up. It does at most once a minute, but for a change that leaves the
    /// provider disabled.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(default, with = "time::serde::rfc3339::option")]
    pub keys_time: Option<OffsetDateTime>,
}

/// The answer to `GET /v1/orgs/{org}/signIn`: the identity providers that people of the organization sign
/// in with in a browser, those with a `web_client_id` that are not disabled. It is empty where there is
/// none, and the same where there is no such organization. Anybody can read it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SignInProviders {
    pub providers: Vec<SignInProvider>,
}

/// What a page needs to send a person to an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct SignInProvider {
    pub name: Name,
    /// The provider's address, compared with a token's `iss` byte for byte.
    pub issuer: String,
    /// The `web_client_id`.
    pub client_id: String,
    /// What to ask for besides `openid`. A page does not ask for `offline_access`, if it is there: it
    /// keeps nothing to renew a sign-in with.
    pub scopes: Vec<String>,
    /// The page sends the code that the provider gives it to the API, as the grant `provider_code` of
    /// `POST /v1/orgs/{org}/sessions`: this client has a secret. Left out when it does not, and then
    /// the page asks the provider for the token itself.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub server_finishes: bool,
}

/// The groups that a person's token states, by their identifiers at the provider. Not stated is
/// never the same as none: a rule about a group cannot tell whether the person is in it. In JSON
/// `null`, or the list.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum Groups {
    /// The provider's record names no claim to read them from, or the token has no such claim.
    NotStated,
    Stated(Vec<String>),
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    const CA: &str = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";

    fn spec() -> IdentityProviderSpec {
        let least = json!({"issuer": "https://idp.example", "audiences": ["torngat"]});
        serde_json::from_value(least).unwrap()
    }

    /// The record as stored and answered, byte for byte: the names, the defaults, and that every
    /// field is written, as the API refuses a field that the spec does not write back.
    #[test]
    fn the_identity_provider_known_answer() {
        assert_eq!(spec().validate(), Ok(()));
        assert_eq!(
            serde_json::to_string(&spec()).unwrap(),
            concat!(
                r#"{"issuer":"https://idp.example","audiences":["torngat"],"subject_claim":"sub","#,
                r#""algorithms":["ES256"],"groups_claim":"groups","groups_are_names":false,"#,
                r#""ca":null,"max_token_age_seconds":3600,"tokens_not_before":null,"#,
                r#""disabled":false,"keys_generation":0,"scopes":[]}"#
            )
        );
        let full = concat!(
            r#"{"issuer":"https://idp.example/t/","audiences":["a","b"],"subject_claim":"oid","#,
            r#""algorithms":["ES256","RS256","ML-DSA-44","ML-DSA-65","ML-DSA-87"],"#,
            r#""groups_claim":"","groups_are_names":true,"#,
            r#""ca":"-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n","#,
            r#""max_token_age_seconds":300,"tokens_not_before":"2026-12-14T10:00:00Z","#,
            r#""disabled":true,"keys_generation":7,"scopes":["profile"]}"#
        );
        let read: IdentityProviderSpec = serde_json::from_str(full).unwrap();
        assert_eq!(read.validate(), Ok(()));
        assert_eq!(serde_json::to_string(&read).unwrap(), full);
        let status = IdentityProviderStatus {
            keys_generation: 3,
            keys_time: read.tokens_not_before,
        };
        assert_eq!(
            serde_json::to_string(&status).unwrap(),
            r#"{"keys_generation":3,"keys_time":"2026-12-14T10:00:00Z"}"#
        );
        // No other algorithm and no other claim has a name.
        for (field, unknown) in [
            ("algorithms", json!(["HS256"])),
            ("algorithms", json!(["none"])),
            ("algorithms", json!(["es256"])),
            ("subject_claim", json!("email")),
        ] {
            let mut v: Value = serde_json::from_str(full).unwrap();
            v[field] = unknown;
            let read = serde_json::from_value::<IdentityProviderSpec>(v);
            assert!(read.is_err(), "{read:?}");
        }
    }

    /// One of the client ids, and nothing where there is none: a record of before the field reads the
    /// same, and is written the same (`the_identity_provider_known_answer`).
    #[test]
    fn the_web_client_is_one_of_the_client_ids() {
        let of = |web: Value| {
            let all = json!({"issuer": "https://idp.example", "audiences": ["a", "b"],
                "web_client_id": web});
            serde_json::from_value::<IdentityProviderSpec>(all).unwrap()
        };
        for (web, ok) in [
            (json!(null), true),
            (json!("a"), true),
            (json!("b"), true),
            (json!("c"), false),
            (json!("A"), false),
            (json!(""), false),
        ] {
            let spec = of(web.clone());
            let want = ok.then_some(()).ok_or(IdentityProviderError::WebClient);
            assert_eq!(spec.validate(), want, "{web}");
            let written = serde_json::to_value(&spec).unwrap();
            assert_eq!(
                written.get("web_client_id").cloned(),
                Some(web).filter(|w| !w.is_null())
            );
        }
        // Its client id cannot go while it is named.
        let mut without = of(json!("b"));
        without.audiences.pop();
        let refused = Err(IdentityProviderError::WebClient);
        assert_eq!(of(json!("b")).validate_change(&without), refused);
    }

    #[test]
    fn the_providers_to_sign_in_with_known_answer() {
        let told = SignInProviders {
            providers: vec![SignInProvider {
                name: Name::new("corp").unwrap(),
                issuer: "https://idp.example".into(),
                client_id: "torngat-web".into(),
                scopes: vec!["profile".into()],
                server_finishes: false,
            }],
        };
        let known = concat!(
            r#"{"providers":[{"name":"corp","issuer":"https://idp.example","#,
            r#""client_id":"torngat-web","scopes":["profile"]}]}"#
        );
        assert_eq!(serde_json::to_string(&told).unwrap(), known);
        assert_eq!(
            serde_json::from_str::<SignInProviders>(known).unwrap(),
            told
        );
        // One whose client has a secret.
        let mut told = told;
        told.providers[0].server_finishes = true;
        let known = known.replace("]}]}", r#"],"server_finishes":true}]}"#);
        assert_eq!(serde_json::to_string(&told).unwrap(), known);
        assert_eq!(
            serde_json::from_str::<SignInProviders>(&known).unwrap(),
            told
        );
    }

    #[test]
    fn an_issuer_is_an_https_address_on_port_443() {
        let long = |n: usize| format!("https://a.example/{}", "x".repeat(n - 18));
        for good in [
            "https://a.example",
            "https://a.example/",
            "https://a.example:443/t//",
            "https://[2606:4700::1111]/t",
            "https://[2606:4700::1111]:443",
            &long(255),
        ] {
            assert!(valid_issuer(good), "{good}");
        }
        for bad in [
            "",
            "https://",
            "https://:443",
            "http://a.example",
            "a.example",
            "https://a.example:8443",
            "https://a.example:7443/t",
            "https://a.example:0443",
            "https://a.example:65979",
            "https://a.example:",
            "https://a.example:8443:443",
            "https://[2606:4700::1111]:8443",
            "https://[2606:4700::1111]:8443:443",
            "https://u@a.example",
            "https://u:443@a.example",
            "https://a.example?x",
            "https://a.example/?",
            "https://a.example#x",
            "https://a.example/a b",
            "https://é.example",
            "https://[abc",
            "https://[abc]",
            "https://[zzz]",
            "https://[a]:8443]",
            "https://[::1]:8443]",
            "https://[::1]x",
            "https://[]",
            "https://::1",
            "https://a<b",
            "https://a,b.example",
            "https://a.example\\@b.example",
            &long(256),
        ] {
            assert!(!valid_issuer(bad), "{bad}");
        }
    }

    #[test]
    fn a_provider_out_of_its_bounds_is_refused() {
        use IdentityProviderError as E;
        let names = |n: usize| (0..n).map(|i| format!("n{i}")).collect::<Vec<_>>();
        let long = |n: usize| vec!["a".repeat(n)];
        for (field, good, bad, error) in [
            (
                "issuer",
                vec![json!("https://a.example:443")],
                vec![json!("https://a.example:8443")],
                E::Issuer,
            ),
            (
                "audiences",
                vec![json!(names(4)), json!(long(255)), json!(["An app"])],
                vec![
                    json!([]),
                    json!(names(5)),
                    json!(long(256)),
                    json!([""]),
                    json!(["a", "a"]),
                    json!(["a\u{200B}"]),
                ],
                E::Audiences,
            ),
            (
                "algorithms",
                vec![json!(["RS256"])],
                vec![json!([]), json!(["ES256", "ES256"])],
                E::Algorithms,
            ),
            (
                "groups_claim",
                vec![json!(""), json!("g".repeat(255))],
                vec![json!("g".repeat(256)), json!("g\n")],
                E::GroupsClaim,
            ),
            (
                "max_token_age_seconds",
                vec![json!(300), json!(86_400)],
                vec![json!(0), json!(299), json!(86_401)],
                E::TokenAge,
            ),
            (
                "scopes",
                vec![json!([]), json!(names(8)), json!(["https://a/b.read"])],
                vec![
                    json!(names(9)),
                    json!([""]),
                    json!(["a b"]),
                    json!(["a\""]),
                    json!(["a\\"]),
                    json!(["é"]),
                ],
                E::Scopes,
            ),
        ] {
            let good = good.into_iter().map(|v| (v, Ok(())));
            let bad = bad.into_iter().map(|v| (v, Err(error.clone())));
            for (value, want) in good.chain(bad) {
                let mut v = serde_json::to_value(spec()).unwrap();
                v[field] = value.clone();
                let read: IdentityProviderSpec = serde_json::from_value(v).unwrap();
                assert_eq!(read.validate(), want, "{field} {value}");
            }
        }
    }

    /// One certificate and nothing beside it, above all no private key.
    #[test]
    fn a_ca_is_one_certificate_and_no_key() {
        let key = CA.replace("CERTIFICATE", "PRIVATE KEY");
        let crlf = CA.replace('\n', "\r\n");
        for good in [CA, CA.trim_end(), &crlf] {
            assert!(is_one_certificate(good), "{good:?}");
        }
        for bad in [
            "",
            "MAA=",
            &key,
            &format!("{CA}{CA}"),
            &format!("{CA}{key}"),
            &format!("{key}{CA}"),
            &format!("a note\n{CA}"),
            &CA.replace("MAA=", ""),
            &CA.replace("MAA=", "AAA="),
            &CA.replace("MAA=", "M\u{0}A="),
            &CA.replace("MAA=", &format!("MAA{}", "A".repeat(MAX_CA_LEN))),
        ] {
            let mut s = spec();
            s.ca = Some(bad.to_owned());
            assert_eq!(
                s.validate(),
                Err(IdentityProviderError::Certificate),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn what_a_change_of_a_provider_may_do() {
        use IdentityProviderError as E;
        let changed = |change: fn(&mut IdentityProviderSpec)| {
            let mut new = spec();
            change(&mut new);
            spec().validate_change(&new)?;
            Ok(spec().renews_keys(&new))
        };
        assert_eq!(changed(|s| s.issuer.push('/')), Err(E::IssuerChanged));
        let subject = changed(|s| s.subject_claim = SubjectClaim::Oid);
        assert_eq!(subject, Err(E::SubjectClaimChanged));
        assert_eq!(changed(|s| s.audiences.clear()), Err(E::Audiences));

        assert_eq!(changed(|s| s.disabled = true), Ok(true));
        assert_eq!(changed(|s| s.ca = Some(CA.into())), Ok(true));
        assert_eq!(changed(|s| s.keys_generation = 1), Ok(true));
        let others = changed(|s| {
            s.audiences.push("web".into());
            s.algorithms.push(TokenAlgorithm::Rs256);
            s.groups_claim.clear();
            s.groups_are_names = true;
            s.max_token_age_seconds = 600;
            s.tokens_not_before = Some(OffsetDateTime::UNIX_EPOCH);
            s.scopes.push("profile".into());
        });
        assert_eq!(others, Ok(false));
    }
}

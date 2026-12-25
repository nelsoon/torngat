//! Join tokens: single-use credentials that let a new node enroll. Renewal tokens: single-use
//! credentials that give an enrolled node a certificate for its key again.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Name;

/// Default token lifetime.
pub const DEFAULT_TTL_SECONDS: u64 = 24 * 3600;
/// Shortest and longest token lifetime accepted.
pub const MIN_TTL_SECONDS: u64 = 60;
pub const MAX_TTL_SECONDS: u64 = 7 * 24 * 3600;
pub const MAX_DESCRIPTION: usize = 256;

/// Body of `POST /v1/platform/joinTokens`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateJoinTokenRequest {
    /// Only a node with this name may use the token.
    #[serde(default)]
    pub node: Option<Name>,
    /// Lifetime in seconds: 60 to 604800, 86400 if absent.
    ///
    /// Defaults to [`DEFAULT_TTL_SECONDS`].
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
    #[serde(default)]
    pub description: String,
    /// Pre-registered hardware: only a node whose TPM has this endorsement key may use the token
    /// (SHA-256 of the EK certificate's public key, 64 lowercase hex; `torngatd tpm-pin` prints
    /// it). The TPM's certificate then need not chain to a configured vendor root.
    #[serde(default)]
    pub ek_sha256: Option<String>,
}

impl CreateJoinTokenRequest {
    pub fn validate(&self) -> Result<(), String> {
        check_ttl(self.ttl_seconds)?;
        if self.description.len() > MAX_DESCRIPTION
            || self.description.chars().any(crate::is_hidden)
        {
            return Err(format!(
                "description must be at most {MAX_DESCRIPTION} bytes without control characters"
            ));
        }
        if let Some(p) = &self.ek_sha256
            && (p.len() != 64 || !p.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')))
        {
            return Err("ek_sha256 must be 64 lowercase hex digits".into());
        }
        Ok(())
    }

    pub fn ttl(&self) -> time::Duration {
        ttl(self.ttl_seconds)
    }
}

fn check_ttl(ttl_seconds: Option<u64>) -> Result<(), String> {
    let ttl = ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    if !(MIN_TTL_SECONDS..=MAX_TTL_SECONDS).contains(&ttl) {
        return Err(format!(
            "ttl_seconds must be between {MIN_TTL_SECONDS} and {MAX_TTL_SECONDS}"
        ));
    }
    Ok(())
}

fn ttl(ttl_seconds: Option<u64>) -> time::Duration {
    let s = ttl_seconds.unwrap_or(DEFAULT_TTL_SECONDS);
    time::Duration::seconds(i64::try_from(s).unwrap_or(i64::MAX))
}

/// Body of `POST /v1/platform/nodes/{node}:renewalToken`: a one-time token that gives that node
/// a certificate for the key it is enrolled with, also once its certificate has expired. Its
/// lifetime is a join token's (same default and bounds).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateRenewalTokenRequest {
    /// Lifetime in seconds: 60 to 604800, 86400 if absent.
    ///
    /// Defaults to [`DEFAULT_TTL_SECONDS`].
    #[serde(default)]
    pub ttl_seconds: Option<u64>,
}

impl CreateRenewalTokenRequest {
    pub fn validate(&self) -> Result<(), String> {
        check_ttl(self.ttl_seconds)
    }

    pub fn ttl(&self) -> time::Duration {
        ttl(self.ttl_seconds)
    }
}

/// The answer to `POST /v1/platform/nodes/{node}:renewalToken`. Only the token's hash is stored:
/// it is shown this once. A node has at most one: making another replaces it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct RenewalTokenInfo {
    pub node: Name,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
    /// The full token text to pass to `torngatd renew` (in a file).
    pub token: String,
}

/// A join token as the API shows it. The secret is never stored, so `token` is only present in
/// the response to the create call.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct JoinTokenInfo {
    /// Token id (16 hex digits); the resource is `platform/joinTokens/{name}`.
    pub name: String,
    pub node: Option<Name>,
    pub description: String,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub expire_time: OffsetDateTime,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ek_sha256: Option<String>,
    /// The full token text to pass to `join`. Only returned once.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

impl std::fmt::Debug for RenewalTokenInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RenewalTokenInfo")
            .field("node", &self.node)
            .field("create_time", &self.create_time)
            .field("expire_time", &self.expire_time)
            .field("token", &"<redacted>")
            .finish()
    }
}

impl std::fmt::Debug for JoinTokenInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JoinTokenInfo")
            .field("name", &self.name)
            .field("node", &self.node)
            .field("description", &self.description)
            .field("create_time", &self.create_time)
            .field("expire_time", &self.expire_time)
            .field("ek_sha256", &self.ek_sha256)
            .field("token", &self.token.as_ref().map(|_| "<redacted>"))
            .finish()
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn validation() {
        assert!(CreateJoinTokenRequest::default().validate().is_ok());
        let r = |ttl, d: &str| CreateJoinTokenRequest {
            node: None,
            ttl_seconds: Some(ttl),
            description: d.into(),
            ek_sha256: None,
        };
        assert!(r(59, "").validate().is_err());
        assert!(r(MAX_TTL_SECONDS + 1, "").validate().is_err());
        assert!(r(3600, "a\nb").validate().is_err());
        assert!(r(3600, &"x".repeat(257)).validate().is_err());
        assert!(r(3600, "rack 4").validate().is_ok());
        let pin = |p: &str| CreateJoinTokenRequest {
            ek_sha256: Some(p.into()),
            ..Default::default()
        };
        assert!(pin(&"a".repeat(64)).validate().is_ok());
        assert!(pin(&"A".repeat(64)).validate().is_err());
        assert!(pin(&"a".repeat(63)).validate().is_err());
        assert!(
            serde_json::from_str::<CreateJoinTokenRequest>(r#"{"secret":"x"}"#).is_err(),
            "unknown fields are rejected"
        );
    }

    #[test]
    fn token_infos_never_show_the_token_in_debug() {
        let secret = "a5".repeat(32);
        let t = OffsetDateTime::UNIX_EPOCH;
        let renewal = RenewalTokenInfo {
            node: Name::new("n1").unwrap(),
            create_time: t,
            expire_time: t,
            token: format!("torngatr1.n1.{secret}"),
        };
        let join = JoinTokenInfo {
            name: "0123456789abcdef".into(),
            node: Some(Name::new("n2").unwrap()),
            description: "rack 4".into(),
            create_time: t,
            expire_time: t,
            ek_sha256: None,
            token: Some(format!(
                "torngat1.0123456789abcdef.{secret}.{}",
                "00".repeat(32)
            )),
        };
        for d in [format!("{renewal:?}"), format!("{join:?}")] {
            assert!(!d.contains(&secret) && !d.contains("torngat"), "{d}");
            assert!(d.contains("<redacted>"), "{d}");
        }
        // Still useful for debugging.
        assert!(format!("{renewal:?}").contains("n1"));
        let d = format!("{join:?}");
        assert!(
            d.contains("0123456789abcdef") && d.contains("rack 4"),
            "{d}"
        );
        // A listed join token has none: shown as such.
        let listed = JoinTokenInfo {
            token: None,
            ..join
        };
        assert!(format!("{listed:?}").contains("token: None"));
    }

    #[test]
    fn renewal_token_requests_have_a_join_tokens_lifetime() {
        let r = |ttl| CreateRenewalTokenRequest {
            ttl_seconds: Some(ttl),
        };
        assert!(CreateRenewalTokenRequest::default().validate().is_ok());
        assert_eq!(
            CreateRenewalTokenRequest::default().ttl(),
            time::Duration::seconds(24 * 3600)
        );
        assert!(r(MIN_TTL_SECONDS - 1).validate().is_err());
        assert!(r(MAX_TTL_SECONDS + 1).validate().is_err());
        assert!(r(3600).validate().is_ok());
        assert_eq!(r(3600).ttl(), time::Duration::hours(1));
        assert!(
            serde_json::from_str::<CreateRenewalTokenRequest>(r#"{"node":"n1"}"#).is_err(),
            "unknown fields are rejected"
        );
    }
}

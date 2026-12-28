//! The client secret of an organization's identity provider as stored (#558): its record, which
//! `Provider.SealSecret` makes (`crates/controller/src/provider_secrets.rs`), and where it is.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;
use torngat_api::Name;
use torngat_api::identity::IdentityProviderSpec;
pub use torngat_keys::Text;
use torngat_keys::{ProviderBinding, SealedText};
use torngat_store::{Key, KeyError};
use uuid::Uuid;

const VERSION: u32 = 1;

/// Where the secret of the provider of uid `provider` in the organization `org` is.
pub fn key(org: &Name, provider: Uuid) -> Result<Key, KeyError> {
    let uid = provider.hyphenated().to_string();
    Key::new("iam", ["orgs", org.as_str(), "providersecrets", &uid])
}

/// What a secret set now is bound to; `None`: the provider has no client of the web interface, whose
/// secret it is.
pub fn binding(of: &IdentityProviderSpec) -> Option<ProviderBinding> {
    let client = of.web_client_id.as_deref()?;
    let ca = of.trusted_certificate();
    Some(ProviderBinding::of(&of.issuer, client, ca))
}

/// The secret of one provider, by the provider's uid ([`key`]).
///
/// At-rest format, version 1, a JSON object with no other field: `{"v":1,"platform_key":"<id>",
/// "sealed":"<hex>","binding":"<hex>","set_time":"<RFC 3339>","set_by":"<name>"}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProviderSecretRecord {
    v: u32,
    /// Platform key that it is sealed under.
    pub platform_key: String,
    /// Opened only for the organization, the provider and the binding that it was sealed for.
    pub sealed: SealedText,
    /// What it was sealed for, to say so. Nothing is opened because of it.
    binding: String,
    #[serde(with = "time::serde::rfc3339")]
    pub set_time: OffsetDateTime,
    pub set_by: String,
}

impl ProviderSecretRecord {
    pub fn new(
        platform_key: &str,
        sealed: SealedText,
        binding: &ProviderBinding,
        set_time: OffsetDateTime,
        set_by: String,
    ) -> Self {
        Self {
            v: VERSION,
            platform_key: platform_key.to_owned(),
            sealed,
            binding: binding.as_str().to_owned(),
            set_time,
            set_by,
        }
    }

    /// `None`: of another version, or it does not decode.
    pub fn decode(value: &[u8]) -> Option<Self> {
        // serde would read an array too, as the fields in their order.
        let object = value.starts_with(b"{");
        let read = object.then(|| serde_json::from_slice::<Self>(value).ok());
        read.flatten().filter(|r| r.v == VERSION)
    }

    /// Whether it was set for a provider of this spec: its `web_client_id` and its `ca` are as they
    /// were then.
    pub fn is_for(&self, spec: &IdentityProviderSpec) -> bool {
        binding(spec).is_some_and(|b| b.as_str() == self.binding)
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// Version 1, byte for byte. Added, never edited.
    #[test]
    fn a_provider_s_secret_record_known_answer() {
        let sealed: SealedText = serde_json::from_str("\"00ff\"").unwrap();
        let binding = ProviderBinding::of("https://idp.example", "web", None);
        let at = OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
        let record = ProviderSecretRecord::new("k1", sealed, &binding, at, "users/a".into());
        let bytes = concat!(
            r#"{"v":1,"platform_key":"k1","sealed":"00ff","#,
            r#""binding":"b2c1bbc0e86e02aadbbe2b36cea832564526731d54aefc167bd0b97ca0c16378","#,
            r#""set_time":"2026-12-14T10:00:00Z","set_by":"users/a"}"#
        );
        assert_eq!(serde_json::to_string(&record).unwrap(), bytes);
        assert_eq!(ProviderSecretRecord::decode(bytes.as_bytes()), Some(record));
        let with = |from: &str, to: &str| bytes.replacen(from, to, 1);
        for bad in [
            with(r#""v":1"#, r#""v":2"#),
            with(r#""v":1,"#, ""),
            with(r#""v":1"#, r#""v":1,"more":1"#),
            with(r#","set_by":"users/a""#, ""),
            with(r#""platform_key":"k1","#, ""),
            r#"[1,"k1","00ff","00","2026-12-14T10:00:00Z","users/a"]"#.into(),
            String::new(),
        ] {
            assert_eq!(ProviderSecretRecord::decode(bad.as_bytes()), None, "{bad}");
        }
        let place = key(&Name::new("acme").unwrap(), Uuid::from_u128(1)).unwrap();
        assert_eq!(
            place.as_str(),
            "iam/orgs/acme/providersecrets/00000000-0000-0000-0000-000000000001"
        );
    }
}

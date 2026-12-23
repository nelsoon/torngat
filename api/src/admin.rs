//! The administrator's keys (`/v1/platform/adminKeys`): the public keys whose holder the platform
//! takes as its administrator, each known by a name and by the fingerprint of the key.

use serde::{Deserialize, Serialize};

use crate::Name;

/// One administrator key. Body of `POST /v1/platform/adminKeys`, and an entry of
/// [`AdminKeyList`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AdminKeyEntry {
    /// The key's name, unique among the keys.
    pub name: Name,
    /// The fingerprint of the public key: `torngatk1-sha256:` and the SHA-256 of its
    /// SubjectPublicKeyInfo (DER), in 64 lowercase hex digits.
    pub fingerprint: String,
}

/// Answer of `GET`, `POST` and `DELETE` on the administrator keys: every key kept after the
/// request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct AdminKeyList {
    pub keys: Vec<AdminKeyEntry>,
}

/// Query of `DELETE /v1/platform/adminKeys/{name}`. The server refuses what is in the query beside this
/// and the parameters that every request may have.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct RemoveAdminKey {
    /// When given, the key is removed only if the one under that name has this fingerprint
    /// (`409` otherwise): another key put under the same name since it was read stays.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The shapes on the wire; any other field is refused.
    #[test]
    fn admin_keys_on_the_wire() {
        let fp = format!("torngatk1-sha256:{}", "0f".repeat(32));
        let entry = AdminKeyEntry {
            name: Name::new("laptop").unwrap_or_else(|e| unreachable!("{e}")),
            fingerprint: fp.clone(),
        };
        let list = AdminKeyList {
            keys: vec![entry.clone()],
        };
        let text = format!(r#"{{"keys":[{{"name":"laptop","fingerprint":"{fp}"}}]}}"#);
        assert_eq!(serde_json::to_string(&list).ok(), Some(text.clone()));
        assert_eq!(serde_json::from_str::<AdminKeyList>(&text).ok(), Some(list));
        let extra = format!(r#"{{"name":"laptop","fingerprint":"{fp}","x":1}}"#);
        assert!(serde_json::from_str::<AdminKeyEntry>(&extra).is_err());
        assert!(
            serde_json::from_str::<AdminKeyEntry>(r#"{"name":"Laptop","fingerprint":""}"#).is_err()
        );
        assert_eq!(
            serde_json::to_string(&RemoveAdminKey::default()).ok(),
            Some("{}".into())
        );
    }
}

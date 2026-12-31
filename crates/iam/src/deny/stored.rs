//! The spec of a deny rule as it is stored. A record says `outside` of another organization, which the
//! API calls `external`: the two forms differ in that word alone, and the fields are in the same order.

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use torngat_api::condition::NewCondition;
use torngat_api::deny::{DenyPrincipal, ExternalOrganization, NewDenyRuleSpec, PermissionSet};
use torngat_api::iam::{AccountRef, Identity, present};

/// [`NewDenyRuleSpec`], as stored.
#[derive(Serialize, Deserialize)]
#[serde(remote = "NewDenyRuleSpec", deny_unknown_fields)]
pub(super) struct Spec {
    #[serde(with = "principals")]
    principals: Vec<DenyPrincipal>,
    #[serde(default, with = "principals")]
    except: Vec<DenyPrincipal>,
    #[serde(default)]
    permissions: Vec<String>,
    #[serde(default)]
    sets: Vec<PermissionSet>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "present"
    )]
    condition: Option<NewCondition>,
}

/// [`DenyPrincipal`], as stored.
#[derive(Serialize, Deserialize)]
#[serde(
    remote = "DenyPrincipal",
    tag = "kind",
    rename_all = "snake_case",
    deny_unknown_fields
)]
enum Principal {
    All {},
    Users {},
    ServiceAccounts {},
    User(Identity),
    Group(Identity),
    ServiceAccount(AccountRef),
    #[serde(rename = "outside")]
    External(ExternalOrganization),
}

mod principals {
    use super::*;

    #[derive(Serialize)]
    struct Written<'a>(#[serde(with = "Principal")] &'a DenyPrincipal);

    #[derive(Deserialize)]
    struct Read(#[serde(with = "Principal")] DenyPrincipal);

    pub fn serialize<S: Serializer>(of: &[DenyPrincipal], s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(of.iter().map(Written))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<DenyPrincipal>, D::Error> {
        let read = Vec::<Read>::deserialize(d)?;
        Ok(read.into_iter().map(|p| p.0).collect())
    }
}

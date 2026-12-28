//! What an organization holds, as a quota counts it (`/v1/platform/quotas`, #145).

use serde::{Deserialize, Serialize};

use crate::Name;

/// What the platform's operator sees of an organization's quota: what it holds now. No limit is set or
/// kept yet.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OrganizationQuota {
    pub organization: Name,
    /// Left out in a list when it is not known now, as while the organization's records are being read:
    /// ask again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<QuotaUsage>,
}

/// Counted from the records, by those that are there: what is being created or deleted counts too.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct QuotaUsage {
    pub instances: u64,
    /// As `memory_mib`: not of a stopped instance that has given its node's memory back or is on no node,
    /// unless its start is asked.
    pub vcpus: u64,
    pub memory_mib: u64,
    /// The volumes that a customer made, and boot disks kept after their instance. The boot disk of an
    /// instance and the volumes of an image are not among them: their size is in `storage_gib` alone.
    pub volumes: u64,
    /// Of every volume: boot disks, also those that are not made yet, and the volumes of images are in it.
    pub storage_gib: u64,
    pub images: u64,
    pub networks: u64,
    pub projects: u64,
    /// How many of all these the server cannot read. Each counts as one above, but what it holds is not
    /// known and is in no sum: `vcpus`, `memory_mib` and `storage_gib` may be more than they say.
    pub unreadable: u64,
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    #[test]
    fn a_quota_on_the_wire() {
        let usage = QuotaUsage {
            instances: 1,
            vcpus: 2,
            memory_mib: 3,
            volumes: 4,
            storage_gib: 5,
            images: 6,
            networks: 7,
            projects: 8,
            unreadable: 9,
        };
        let mut quota = OrganizationQuota {
            organization: Name::new("acme").unwrap(),
            usage: Some(usage),
        };
        let text = r#"{"organization":"acme","usage":{"instances":1,"vcpus":2,"memory_mib":3,"volumes":4,"storage_gib":5,"images":6,"networks":7,"projects":8,"unreadable":9}}"#;
        assert_eq!(serde_json::to_string(&quota).unwrap(), text);
        assert_eq!(
            serde_json::from_str::<OrganizationQuota>(text).unwrap(),
            quota
        );
        quota.usage = None;
        let text = r#"{"organization":"acme"}"#;
        assert_eq!(serde_json::to_string(&quota).unwrap(), text);
        assert_eq!(
            serde_json::from_str::<OrganizationQuota>(text).unwrap(),
            quota
        );
    }
}

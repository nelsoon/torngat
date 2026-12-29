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

/// What a quota limits, by the names of [`QuotaLimits`] and [`QuotaUsage`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum QuotaName {
    Instances,
    Vcpus,
    MemoryMib,
    Volumes,
    StorageGib,
    Images,
    Networks,
    Projects,
}

impl QuotaName {
    pub const ALL: [Self; 8] = [
        Self::Instances,
        Self::Vcpus,
        Self::MemoryMib,
        Self::Volumes,
        Self::StorageGib,
        Self::Images,
        Self::Networks,
        Self::Projects,
    ];

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Instances => "instances",
            Self::Vcpus => "vcpus",
            Self::MemoryMib => "memory_mib",
            Self::Volumes => "volumes",
            Self::StorageGib => "storage_gib",
            Self::Images => "images",
            Self::Networks => "networks",
            Self::Projects => "projects",
        }
    }
}

/// The most there may be: a number, or the word `unlimited`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(untagged)]
pub enum QuotaLimit {
    At(u64),
    Unlimited(Unlimited),
}

/// The word.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum Unlimited {
    Unlimited,
}

impl QuotaLimit {
    pub const UNLIMITED: Self = Self::Unlimited(Unlimited::Unlimited);

    /// Whether `used` is within it.
    pub fn holds(self, used: u64) -> bool {
        match self {
            Self::At(most) => used <= most,
            Self::Unlimited(_) => true,
        }
    }
}

/// A limit for each name; one that is left out follows the default.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct QuotaLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instances: Option<QuotaLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<QuotaLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<QuotaLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumes: Option<QuotaLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_gib: Option<QuotaLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<QuotaLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub networks: Option<QuotaLimit>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub projects: Option<QuotaLimit>,
}

impl QuotaLimits {
    pub fn get(&self, name: QuotaName) -> Option<QuotaLimit> {
        match name {
            QuotaName::Instances => self.instances,
            QuotaName::Vcpus => self.vcpus,
            QuotaName::MemoryMib => self.memory_mib,
            QuotaName::Volumes => self.volumes,
            QuotaName::StorageGib => self.storage_gib,
            QuotaName::Images => self.images,
            QuotaName::Networks => self.networks,
            QuotaName::Projects => self.projects,
        }
    }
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

    /// A limit is a number or the one word, and a name is written as its field.
    #[test]
    fn limits_on_the_wire() {
        let text = r#"{"instances":0,"vcpus":40,"storage_gib":"unlimited"}"#;
        let limits: QuotaLimits = serde_json::from_str(text).unwrap();
        assert_eq!(limits.instances, Some(QuotaLimit::At(0)));
        assert_eq!(limits.storage_gib, Some(QuotaLimit::UNLIMITED));
        assert_eq!(serde_json::to_string(&limits).unwrap(), text);
        for bad in [
            r#"{"vcpus":-1}"#,
            r#"{"vcpus":1.5}"#,
            r#"{"vcpus":"40"}"#,
            r#"{"vcpus":"Unlimited"}"#,
            r#"{"cpus":1}"#,
        ] {
            assert!(serde_json::from_str::<QuotaLimits>(bad).is_err(), "{bad}");
        }
        for name in QuotaName::ALL {
            let written = serde_json::to_string(&name).unwrap();
            assert_eq!(written, format!("\"{}\"", name.as_str()));
            let one = format!("{{{written}:7}}");
            let limits: QuotaLimits = serde_json::from_str(&one).unwrap();
            assert_eq!(limits.get(name), Some(QuotaLimit::At(7)), "{one}");
            let given = QuotaName::ALL.map(|n| limits.get(n).is_some());
            assert_eq!(given.iter().filter(|g| **g).count(), 1, "{one}");
        }
        assert!(QuotaLimit::At(4).holds(4) && !QuotaLimit::At(4).holds(5));
        assert!(QuotaLimit::UNLIMITED.holds(u64::MAX));
    }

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

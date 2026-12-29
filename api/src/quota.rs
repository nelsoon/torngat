//! How much an organization may have, and what it holds (#145): for the platform's operator
//! (`/v1/platform/quotas`), and for the organization's own people (`/v1/orgs/{org}/quota`, and `/quota` of a
//! project).

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Name;
use crate::meta::Etag;

/// The reason in a `403 RESOURCE_EXHAUSTED`: the request would pass a limit of a quota. The answer has one
/// detail with it for each such limit, whose `metadata` says which (`quota`, by its name here), whose it is
/// (`layer`, `project` or `organization`, and `resource`, its path), the `limit` and what was `asked`. The
/// project's come first.
pub const QUOTA_EXCEEDED: &str = "QUOTA_EXCEEDED";

/// The reason in a `503`: the limits that the request must be checked against cannot be read. It stays so
/// until they are set again: a project's by an administrator of its organization, the others by the
/// platform's operator. The message says which.
pub const QUOTA_UNREADABLE: &str = "QUOTA_UNREADABLE";

/// What the platform's operator sees of an organization's quota.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OrganizationQuota {
    pub organization: Name,
    /// The limits of its own. What is left out follows the defaults.
    pub limits: QuotaLimits,
    /// The limit of each now, its own or the default. One that is left out cannot be read: nothing more of
    /// it can be made until it is set again.
    pub in_force: QuotaLimits,
    /// Left out when it is not known now, as while the organization's records are being read: ask again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<QuotaUsage>,
    /// What it holds more of than it may, as after a limit was lowered. Nothing of it is deleted or
    /// stopped, and nothing more of it can be made.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub over: Vec<QuotaName>,
    /// To send back with a change.
    pub etag: Etag,
    /// When its own limits were set; left out when it has none.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub update_time: Option<OffsetDateTime>,
    /// Its own limits cannot be read: set them again, or delete them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// What an organization's own people see of its quota.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct OrganizationQuotaView {
    pub organization: Name,
    /// The limits that were set for this organization alone. What is left out follows the platform's
    /// defaults, or cannot be read, when `in_force` lacks it too.
    pub limits: QuotaLimits,
    /// The limit of each now, its own or the default. One that is left out cannot be read: nothing more of
    /// it can be made until it is set again.
    pub in_force: QuotaLimits,
    /// Of all its projects together.
    pub usage: QuotaUsage,
    /// What it holds more of than it may, as after a limit was lowered. Nothing of it is deleted or
    /// stopped, and nothing more of it can be made.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub over: Vec<QuotaName>,
}

/// What the people of a project see of the quota.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectQuotaView {
    pub organization: Name,
    pub project: Name,
    /// The limits of this project alone, which an administrator of the organization sets. What is left out
    /// has none here. They hold beside those of the organization and never lift them: of two limits the
    /// lower one decides.
    pub limits: ProjectQuotaLimits,
    /// What the project holds more of than its own limits allow, as after one was lowered. Nothing of it is
    /// deleted or stopped, and nothing more of it can be made. Left out when there is nothing, and when
    /// `usage` is: only with `usage` does that mean that the project is within its limits.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub over: Vec<QuotaName>,
    /// Of this project alone. Left out only in the answer to a change: the change is made, but who made it
    /// has no `tenancy.projectQuotas.get` on the project, or what is held is not known at that moment.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub usage: Option<ProjectQuotaUsage>,
    /// The limits of the whole organization, which all its projects share. This is not room that the
    /// project has: the other projects may hold a part of it, which is not said here. One that is left out
    /// of them cannot be read. All of them are left out when `usage` is, for the same reason.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub organization_limits: Option<QuotaLimits>,
    /// To send back with a change of `limits`.
    pub etag: Etag,
    /// The limits of this project cannot be read: nothing that adds to what it holds can be made until an
    /// administrator of the organization sets them again, or deletes them.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// The limits of one project, each a number. One that is left out is none: the project is then held to the
/// organization's alone.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ProjectQuotaLimits {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub instances: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vcpus: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub memory_mib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub volumes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub storage_gib: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub images: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub networks: Option<u64>,
}

impl From<ProjectQuotaLimits> for QuotaLimits {
    fn from(limits: ProjectQuotaLimits) -> Self {
        let ProjectQuotaLimits {
            instances,
            vcpus,
            memory_mib,
            volumes,
            storage_gib,
            images,
            networks,
        } = limits;
        Self {
            instances: instances.map(QuotaLimit::At),
            vcpus: vcpus.map(QuotaLimit::At),
            memory_mib: memory_mib.map(QuotaLimit::At),
            volumes: volumes.map(QuotaLimit::At),
            storage_gib: storage_gib.map(QuotaLimit::At),
            images: images.map(QuotaLimit::At),
            networks: networks.map(QuotaLimit::At),
            projects: None,
        }
    }
}

/// Body of the `PUT` of a project's limits: it replaces all of them. The etag is the one of the last read,
/// so that a change made since is not lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PutProjectQuotaRequest {
    pub limits: ProjectQuotaLimits,
    pub etag: Etag,
}

/// What a project holds, by the names and the rules of [`QuotaUsage`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ProjectQuotaUsage {
    pub instances: u64,
    /// As `memory_mib`: not of a stopped instance that has given its memory back, unless its start is
    /// asked.
    pub vcpus: u64,
    pub memory_mib: u64,
    /// The volumes that a customer made, and the boot disks with `keep`.
    pub volumes: u64,
    /// Of every volume: boot disks and the volumes of images are in it.
    pub storage_gib: u64,
    pub images: u64,
    pub networks: u64,
    /// How many of all these the server cannot read. Each counts as one above, and its size is in no sum.
    pub unreadable: u64,
}

/// The limits of an organization that has none of its own (`/v1/platform/settings/quotas`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct DefaultQuota {
    /// What the operator set. What is left out is as the platform comes.
    pub limits: QuotaLimits,
    /// The default of each now. Empty when what is set cannot be read.
    pub in_force: QuotaLimits,
    /// To send back with a change.
    pub etag: Etag,
    /// When they were set; left out when they never were.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub update_time: Option<OffsetDateTime>,
    /// They cannot be read: until they are set again, no organization can make more of what it has no
    /// limit of its own for.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// Body of the `PUT` of an organization's limits, and of the defaults: it replaces all of them. The etag is
/// the one of the last read, so that a change made since is not lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PutQuotaRequest {
    pub limits: QuotaLimits,
    pub etag: Etag,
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
    /// The limit that `of` gives for each name.
    pub fn new(of: impl Fn(QuotaName) -> Option<QuotaLimit>) -> Self {
        Self {
            instances: of(QuotaName::Instances),
            vcpus: of(QuotaName::Vcpus),
            memory_mib: of(QuotaName::MemoryMib),
            volumes: of(QuotaName::Volumes),
            storage_gib: of(QuotaName::StorageGib),
            images: of(QuotaName::Images),
            networks: of(QuotaName::Networks),
            projects: of(QuotaName::Projects),
        }
    }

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

    /// The same as the limits of one project; `None` when they say what no project's can: a limit on
    /// projects, or that there is none.
    pub fn of_a_project(&self) -> Option<ProjectQuotaLimits> {
        let most = |limit| match limit {
            None => Some(None),
            Some(QuotaLimit::At(most)) => Some(Some(most)),
            Some(QuotaLimit::Unlimited(_)) => None,
        };
        let limits = ProjectQuotaLimits {
            instances: most(self.instances)?,
            vcpus: most(self.vcpus)?,
            memory_mib: most(self.memory_mib)?,
            volumes: most(self.volumes)?,
            storage_gib: most(self.storage_gib)?,
            images: most(self.images)?,
            networks: most(self.networks)?,
        };
        self.projects.is_none().then_some(limits)
    }
}

/// Counted from the records, by those that are there: what is being created or deleted counts too.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct QuotaUsage {
    pub instances: u64,
    /// As `memory_mib`: not of a stopped instance that has given its memory back, unless its start is
    /// asked.
    pub vcpus: u64,
    pub memory_mib: u64,
    /// The volumes that a customer made, and the boot disks with `keep`, from the moment that the instance
    /// has it. Another boot disk and the volumes of an image are not among them: their size is in
    /// `storage_gib` alone.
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

impl QuotaUsage {
    /// What there is more of than `limits` allow.
    pub fn over(&self, limits: &QuotaLimits) -> Vec<QuotaName> {
        let is_over = |name: &QuotaName| {
            let limit = limits.get(*name);
            limit.is_some_and(|limit| !limit.holds(self.get(*name)))
        };
        QuotaName::ALL.into_iter().filter(is_over).collect()
    }

    pub fn get(&self, name: QuotaName) -> u64 {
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
            assert_eq!(QuotaLimits::new(|n| limits.get(n)), limits, "{one}");
        }
        assert!(QuotaLimit::At(4).holds(4) && !QuotaLimit::At(4).holds(5));
        assert!(QuotaLimit::UNLIMITED.holds(u64::MAX));
    }

    /// A project's limits are numbers only, and there is none on projects: what an organization may have
    /// beside them is no limit of a project.
    #[test]
    fn the_limits_of_a_project_on_the_wire() {
        let text = r#"{"limits":{"instances":0,"networks":3},"etag":"7"}"#;
        let asked: PutProjectQuotaRequest = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&asked).unwrap(), text);
        for bad in [
            r#"{"limits":{"vcpus":"unlimited"},"etag":"7"}"#,
            r#"{"limits":{"vcpus":-1},"etag":"7"}"#,
            r#"{"limits":{"projects":1},"etag":"7"}"#,
            r#"{"limits":{}}"#,
            r#"{"limits":{},"etag":"7","over":[]}"#,
        ] {
            let read = serde_json::from_str::<PutProjectQuotaRequest>(bad);
            assert!(read.is_err(), "{bad}");
        }
        let one = |of, limit| QuotaLimits::new(|n| (n == of).then_some(limit));
        for name in QuotaName::ALL {
            let limits = one(name, QuotaLimit::At(7));
            let of_a_project = limits.of_a_project();
            assert_eq!(of_a_project.is_some(), name != QuotaName::Projects);
            if let Some(own) = of_a_project {
                assert_eq!(QuotaLimits::from(own), limits, "{name:?}");
            }
            let unlimited = one(name, QuotaLimit::UNLIMITED);
            assert_eq!(unlimited.of_a_project(), None, "{name:?}");
        }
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
        let held = QuotaName::ALL.map(|name| usage.get(name));
        assert_eq!(held, [1, 2, 3, 4, 5, 6, 7, 8]);
        let etag: Etag = serde_json::from_str(r#""7""#).unwrap();
        let limits = |vcpus| QuotaLimits {
            vcpus: Some(vcpus),
            ..QuotaLimits::default()
        };
        let mut quota = OrganizationQuota {
            organization: Name::new("acme").unwrap(),
            limits: limits(QuotaLimit::At(1)),
            in_force: limits(QuotaLimit::At(1)),
            usage: Some(usage),
            over: vec![QuotaName::Vcpus],
            etag: etag.clone(),
            update_time: Some(OffsetDateTime::UNIX_EPOCH),
            unreadable: false,
        };
        let text = concat!(
            r#"{"organization":"acme","limits":{"vcpus":1},"in_force":{"vcpus":1},"#,
            r#""usage":{"instances":1,"vcpus":2,"memory_mib":3,"volumes":4,"storage_gib":5,"#,
            r#""images":6,"networks":7,"projects":8,"unreadable":9},"over":["vcpus"],"#,
            r#""etag":"7","update_time":"1970-01-01T00:00:00Z"}"#
        );
        let read = |text| serde_json::from_str::<OrganizationQuota>(text).unwrap();
        assert_eq!(serde_json::to_string(&quota).unwrap(), text);
        assert_eq!(read(text), quota);
        quota = OrganizationQuota {
            limits: QuotaLimits::default(),
            in_force: limits(QuotaLimit::UNLIMITED),
            usage: None,
            over: Vec::new(),
            update_time: None,
            unreadable: true,
            ..quota
        };
        let text = concat!(
            r#"{"organization":"acme","limits":{},"in_force":{"vcpus":"unlimited"},"#,
            r#""etag":"7","unreadable":true}"#
        );
        assert_eq!(serde_json::to_string(&quota).unwrap(), text);
        assert_eq!(read(text), quota);

        let defaults = DefaultQuota {
            limits: limits(QuotaLimit::At(0)),
            in_force: limits(QuotaLimit::At(0)),
            etag,
            update_time: None,
            unreadable: false,
        };
        let text = r#"{"limits":{"vcpus":0},"in_force":{"vcpus":0},"etag":"7"}"#;
        assert_eq!(serde_json::to_string(&defaults).unwrap(), text);
        assert_eq!(
            serde_json::from_str::<DefaultQuota>(text).unwrap(),
            defaults
        );

        let text = r#"{"limits":{},"etag":"7"}"#;
        assert!(serde_json::from_str::<PutQuotaRequest>(text).is_ok());
        for bad in [
            r#"{"limits":{}}"#,
            r#"{"etag":"7"}"#,
            r#"{"limits":{},"etag":"7","v":1}"#,
        ] {
            assert!(
                serde_json::from_str::<PutQuotaRequest>(bad).is_err(),
                "{bad}"
            );
        }
    }
}

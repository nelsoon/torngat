//! The constraints of an organization (#561): what may be made in it, whoever asks.
//!
//! They hold for all its projects, and for what is made or grown from then on: what exists when one
//! is set stays, runs and can be made smaller. They are no quota: none is a sum.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::compute::{MAX_MEMORY_MIB, MAX_VCPUS, MIN_MEMORY_MIB};
use crate::storage::MAX_VOLUME_GIB;
use crate::{Etag, Name};

/// The names of the limits, as a refusal gives them ([`Violation::constraint`]).
pub const PROJECT_IMAGES: &str = "compute.project_images";
pub const MAX_INSTANCE: &str = "compute.max_instance";
pub const MAX_VOLUME: &str = "storage.max_volume_gib";
pub const EXTERNAL_NETWORKS: &str = "network.external_networks";

/// Longest record as stored, in bytes.
pub const MAX_RECORD_LEN: usize = 4096;

/// The limits, each with what it is when nobody set it. A field that is not known is refused, at
/// any depth: a limit that was mistyped must not read as none.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConstraintsSpec {
    #[serde(default)]
    pub compute: ComputeConstraints,
    #[serde(default)]
    pub storage: StorageConstraints,
    #[serde(default)]
    pub network: NetworkConstraints,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ComputeConstraints {
    /// Where the images of its projects may come from. The platform's images are not concerned.
    #[serde(default)]
    pub project_images: ProjectImages,
    /// The largest instance.
    #[serde(default)]
    pub max_instance: MaxInstance,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum ProjectImages {
    #[default]
    Any,
    /// Uploaded through the API, not fetched from an address.
    UploadsOnly,
    None,
}

/// `null`: no limit.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct MaxInstance {
    #[serde(default)]
    pub vcpus: Option<u32>,
    #[serde(default)]
    pub memory_mib: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct StorageConstraints {
    /// The largest volume, the boot disk of an instance too. `null`: no limit.
    #[serde(default)]
    pub max_volume_gib: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NetworkConstraints {
    /// Whether a project may have a network on a provider network whose addresses are external.
    #[serde(default = "yes")]
    pub external_networks: bool,
}

fn yes() -> bool {
    true
}

impl Default for NetworkConstraints {
    fn default() -> Self {
        Self {
            external_networks: yes(),
        }
    }
}

/// A limit that no object could be under, or that is no limit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ConstraintsError {
    #[error("compute.max_instance.vcpus must be between 1 and {MAX_VCPUS}, or null for no limit")]
    Vcpus,
    #[error(
        "compute.max_instance.memory_mib must be between {MIN_MEMORY_MIB} and {MAX_MEMORY_MIB}, \
         or null for no limit"
    )]
    Memory,
    #[error("storage.max_volume_gib must be between 1 and {MAX_VOLUME_GIB}, or null for no limit")]
    Volume,
}

impl ConstraintsSpec {
    pub fn validate(&self) -> Result<(), ConstraintsError> {
        let MaxInstance { vcpus, memory_mib } = self.compute.max_instance;
        if vcpus.is_some_and(|v| !(1..=MAX_VCPUS).contains(&v)) {
            return Err(ConstraintsError::Vcpus);
        }
        if memory_mib.is_some_and(|m| !(MIN_MEMORY_MIB..=MAX_MEMORY_MIB).contains(&m)) {
            return Err(ConstraintsError::Memory);
        }
        let gib = self.storage.max_volume_gib;
        if gib.is_some_and(|g| !(1..=MAX_VOLUME_GIB).contains(&g)) {
            return Err(ConstraintsError::Volume);
        }
        Ok(())
    }
}

/// The constraints of an organization, as they are answered.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Constraints {
    /// Every limit. Absent when what is stored cannot be read: what a limit would be asked for is
    /// then refused with `503`, until the limits are set again.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub spec: Option<ConstraintsSpec>,
    /// To send back with a change.
    pub etag: Etag,
    /// The last change; absent when none was ever set. Who made it is in the record alone: every
    /// member reads this answer.
    #[cfg_attr(feature = "schema", schemars(with = "Option<crate::schema::Time>"))]
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        with = "time::serde::rfc3339::option"
    )]
    pub update_time: Option<OffsetDateTime>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub unreadable: bool,
}

/// Body of the `PUT`: it replaces every limit, one that is left out by its default. The etag is the
/// one of the last read, so that a change made since is not lost.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct PutConstraintsRequest {
    pub spec: ConstraintsSpec,
    pub etag: Etag,
}

/// The `details` of a `400 CONSTRAINT_VIOLATED`: every limit that the request goes over.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct ConstraintViolated {
    pub violations: Vec<Violation>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct Violation {
    /// The limit's name.
    pub constraint: String,
    /// What of the request goes over it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    /// What the limit allows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub limit: Option<String>,
    /// The organization's own words, for a limit that has some.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
    /// Where it is set: `orgs/<org>`.
    pub set_on: String,
}

impl Violation {
    /// Of the limit `constraint` of `org`, by `field`.
    pub fn new(constraint: &str, field: &str, limit: impl ToString, org: &Name) -> Self {
        Self {
            constraint: constraint.to_owned(),
            field: Some(field.to_owned()),
            limit: Some(limit.to_string()),
            message: None,
            set_on: format!("orgs/{org}"),
        }
    }
}

/// The limits as stored.
///
/// At-rest format, version 1, JSON with every field and no other:
/// `{"v":1,"spec":{..},"update_time":"<RFC 3339>","updated_by":".."}`. A value of another version or
/// shape is refused ([`Unreadable`]): it is never read as no limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConstraintsRecord {
    v: u32,
    pub spec: ConstraintsSpec,
    #[serde(with = "time::serde::rfc3339")]
    pub update_time: OffsetDateTime,
    pub updated_by: String,
}

/// A record of another version, or that does not decode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("limits of another version, or that do not decode")]
pub struct Unreadable;

impl ConstraintsRecord {
    /// The format's version.
    pub const VERSION: u32 = 1;

    pub fn new(spec: ConstraintsSpec, update_time: OffsetDateTime, updated_by: String) -> Self {
        Self {
            v: Self::VERSION,
            spec,
            update_time,
            updated_by,
        }
    }

    /// The stored value, if it is of this version and written as this version writes it.
    pub fn decode(value: &[u8]) -> Result<Self, Unreadable> {
        if value.len() > MAX_RECORD_LEN {
            return Err(Unreadable);
        }
        let read: Self = serde_json::from_slice(value).map_err(|_| Unreadable)?;
        // Written again it is the same: no field left out, no part as an array of its fields.
        let as_is: serde_json::Value = serde_json::from_slice(value).map_err(|_| Unreadable)?;
        let again = serde_json::to_value(&read).map_err(|_| Unreadable)?;
        if read.v != Self::VERSION || as_is != again || read.spec.validate().is_err() {
            return Err(Unreadable);
        }
        Ok(read)
    }

    /// As stored.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn every_limit() -> ConstraintsSpec {
        ConstraintsSpec {
            compute: ComputeConstraints {
                project_images: ProjectImages::UploadsOnly,
                max_instance: MaxInstance {
                    vcpus: Some(8),
                    memory_mib: Some(16384),
                },
            },
            storage: StorageConstraints {
                max_volume_gib: Some(100),
            },
            network: NetworkConstraints {
                external_networks: false,
            },
        }
    }

    /// Version 1, byte for byte: with every limit, and with none. Added, never edited: a record
    /// stored by this release reads the same in every later one, or is refused.
    #[test]
    fn the_constraints_record_known_answer() {
        let at = OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
        for (spec, bytes) in [
            (
                every_limit(),
                concat!(
                    r#"{"v":1,"spec":{"compute":{"project_images":"uploads_only","#,
                    r#""max_instance":{"vcpus":8,"memory_mib":16384}},"#,
                    r#""storage":{"max_volume_gib":100},"network":{"external_networks":false}},"#,
                    r#""update_time":"2026-12-14T10:00:00Z","updated_by":"admin:test"}"#
                ),
            ),
            (
                ConstraintsSpec::default(),
                concat!(
                    r#"{"v":1,"spec":{"compute":{"project_images":"any","#,
                    r#""max_instance":{"vcpus":null,"memory_mib":null}},"#,
                    r#""storage":{"max_volume_gib":null},"network":{"external_networks":true}},"#,
                    r#""update_time":"2026-12-14T10:00:00Z","updated_by":"admin:test"}"#
                ),
            ),
        ] {
            let record = ConstraintsRecord::new(spec, at, "admin:test".into());
            let written = String::from_utf8(record.encode().unwrap()).unwrap();
            assert_eq!(written, bytes);
            assert_eq!(ConstraintsRecord::decode(bytes.as_bytes()), Ok(record));
        }
        let none = ProjectImages::None;
        assert_eq!(serde_json::to_value(none).unwrap(), json!("none"));
    }

    /// A record that says anything this version does not is refused whole: a limit it may hold is
    /// never read as none.
    #[test]
    fn a_constraints_record_of_another_version_or_shape_is_refused() {
        let at = OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
        let record = ConstraintsRecord::new(every_limit(), at, "ann".into());
        let good = serde_json::to_value(&record).unwrap();
        let read = |v: &Value| ConstraintsRecord::decode(v.to_string().as_bytes());
        assert_eq!(read(&good), Ok(record));
        for (at, bad) in [
            ("/v", json!(2)),
            ("/v", json!("1")),
            ("/spec", json!({})),
            ("/spec", json!(null)),
            ("/spec/compute", json!(["any", [8, 16384]])),
            ("/spec/compute/project_images", json!("signed_only")),
            ("/spec/compute/max_instance", json!({"vcpus": 8})),
            ("/spec/compute/max_instance/vcpus", json!(0)),
            ("/spec/compute/max_instance/vcpus", json!(-1)),
            ("/spec/storage", json!({"max_volume_gib": 1, "more": 1})),
            ("/spec/network/external_networks", json!(null)),
            ("/updated_by", json!("a".repeat(MAX_RECORD_LEN))),
        ] {
            let mut v = good.clone();
            *v.pointer_mut(at).unwrap() = bad;
            assert_eq!(read(&v), Err(Unreadable), "{at}: {v}");
        }
        let mut more = good.clone();
        more["spec"]["regions"] = json!({});
        assert_eq!(read(&more), Err(Unreadable));
        assert_eq!(ConstraintsRecord::decode(b""), Err(Unreadable));
    }

    /// What is left out of a request is no limit; what is not known in it is refused, at any depth.
    #[test]
    fn a_mistyped_limit_is_refused() {
        let read = |v: Value| serde_json::from_value::<ConstraintsSpec>(v);
        assert_eq!(read(json!({})).unwrap(), ConstraintsSpec::default());
        let some = read(json!({"storage": {"max_volume_gib": 5}})).unwrap();
        assert_eq!(some.storage.max_volume_gib, Some(5));
        assert!(some.network.external_networks);
        for bad in [
            json!({"computes": {}}),
            json!({"compute": {"max_instances": {}}}),
            json!({"compute": {"max_instance": {"vcpu": 8}}}),
            json!({"storage": {"max_volume": 5}}),
            json!({"network": {"external": false}}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
        let etag = json!({"spec": {}});
        assert!(serde_json::from_value::<PutConstraintsRequest>(etag).is_err());
    }

    #[test]
    fn a_limit_that_nothing_could_keep_is_refused() {
        type Set = fn(&mut ConstraintsSpec, u32);
        let cases: [(Set, u32, u32, ConstraintsError); 3] = [
            (
                |s, n| s.compute.max_instance.vcpus = Some(n),
                1,
                MAX_VCPUS,
                ConstraintsError::Vcpus,
            ),
            (
                |s, n| s.compute.max_instance.memory_mib = Some(n.into()),
                MIN_MEMORY_MIB.try_into().unwrap(),
                MAX_MEMORY_MIB.try_into().unwrap(),
                ConstraintsError::Memory,
            ),
            (
                |s, n| s.storage.max_volume_gib = Some(n.into()),
                1,
                MAX_VOLUME_GIB.try_into().unwrap(),
                ConstraintsError::Volume,
            ),
        ];
        for (set, least, most, refused) in cases {
            for (n, answer) in [
                (least - 1, Err(refused.clone())),
                (least, Ok(())),
                (most, Ok(())),
                (most + 1, Err(refused)),
            ] {
                let mut spec = ConstraintsSpec::default();
                set(&mut spec, n);
                assert_eq!(spec.validate(), answer, "{n}");
            }
        }
    }

    /// The details of a refusal, as clients parse them: of a limit there is now, and with every
    /// field.
    #[test]
    fn a_violation_known_answer() {
        let acme = Name::new("acme").unwrap();
        let mut violation = Violation::new(MAX_INSTANCE, "spec.vcpus", 8, &acme);
        let mut known = json!({
            "constraint": "compute.max_instance",
            "field": "spec.vcpus",
            "limit": "8",
            "set_on": "orgs/acme",
        });
        assert_eq!(serde_json::to_value(&violation).unwrap(), known);
        violation.message = Some("Ask the platform team.".into());
        known["message"] = json!("Ask the platform team.");
        assert_eq!(serde_json::to_value(&violation).unwrap(), known);
    }
}

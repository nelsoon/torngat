//! The custom constraints of an organization as they are stored: all in one record, so that a request is
//! checked against all of them as they were at one moment.

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use super::views::VIEW;
use super::{CustomConstraint, MAX_DEPTH, MAX_NODES, validate_all};
use crate::constraints::Unreadable;

/// Longest record as stored, in bytes: 32 limits at their longest, with room. The store takes four
/// times as much.
pub const MAX_RECORD_LEN: usize = 256 * 1024;

/// The language of every formula of this release.
pub const LANGUAGE: &str = "cel";

/// A custom constraint with what its check found. The text is what counts, never a parsed form of it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredCustomConstraint {
    #[serde(flatten)]
    pub limit: CustomConstraint,
    /// [`LANGUAGE`].
    pub language: String,
    /// The number of the view that the formula was written for ([`VIEW`]).
    pub view: u32,
    /// The fields of the view that it reads.
    pub names: Vec<String>,
    /// Of the parsed formula.
    pub depth: u32,
    pub nodes: u32,
    /// The program that checked it, as it names itself. For the operator, never for a customer.
    pub checked_with: String,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    pub created_by: String,
    #[serde(with = "time::serde::rfc3339")]
    pub update_time: OffsetDateTime,
    pub updated_by: String,
}

/// All the custom constraints of an organization, by name.
///
/// At-rest format, version 1, JSON with every field and no other: `{"v":1,"limits":[{"name":..,
/// "kind":..,"on":[..],"expression":..,"message":..,"language":"cel","view":1,"names":[..],
/// "depth":..,"nodes":..,"checked_with":..,"create_time":"<RFC 3339>","created_by":..,
/// "update_time":"<RFC 3339>","updated_by":..},..]}`. A value of another version or shape is refused
/// whole ([`Unreadable`]): it is never read as no limit.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CustomConstraintsRecord {
    v: u32,
    limits: Vec<StoredCustomConstraint>,
}

impl Default for CustomConstraintsRecord {
    fn default() -> Self {
        Self {
            v: Self::VERSION,
            limits: Vec::new(),
        }
    }
}

/// A record that this version would not read back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("custom constraints that could not be read again")]
pub struct Unwritable;

impl CustomConstraintsRecord {
    /// The format's version.
    pub const VERSION: u32 = 1;

    /// Every limit, by name.
    pub fn limits(&self) -> &[StoredCustomConstraint] {
        &self.limits
    }

    pub fn get(&self, name: &str) -> Option<&StoredCustomConstraint> {
        self.limits.iter().find(|l| l.limit.name.as_str() == name)
    }

    /// With `limit`, in the place of the one of its name if there is one.
    pub fn insert(&mut self, limit: StoredCustomConstraint) {
        let name = &limit.limit.name;
        match self.limits.binary_search_by(|l| l.limit.name.cmp(name)) {
            Ok(at) => self.limits[at] = limit,
            Err(at) => self.limits.insert(at, limit),
        }
    }

    /// Without the limit `name`; whether there was one.
    pub fn remove(&mut self, name: &str) -> bool {
        let before = self.limits.len();
        self.limits.retain(|l| l.limit.name.as_str() != name);
        self.limits.len() < before
    }

    /// A record that an earlier release wrote must stay right here, or an organization's creates are
    /// refused after an update. So a release with another view takes the older numbers too, and one
    /// whose scan or bounds refuse more reads what is stored by those it was stored with.
    fn is_right(&self) -> bool {
        let by_name = |two: &[StoredCustomConstraint]| two[0].limit.name < two[1].limit.name;
        self.v == Self::VERSION
            && self.limits.windows(2).all(by_name)
            && validate_all(self.limits.iter().map(|l| &l.limit)).is_ok()
            && self.limits.iter().all(|l| {
                l.language == LANGUAGE
                    && l.view == VIEW
                    && l.depth <= MAX_DEPTH
                    && l.nodes <= MAX_NODES
            })
    }

    /// The stored value, if it is of this version and written as this version writes it.
    pub fn decode(value: &[u8]) -> Result<Self, Unreadable> {
        if value.len() > MAX_RECORD_LEN {
            return Err(Unreadable);
        }
        let read: Self = serde_json::from_slice(value).map_err(|_| Unreadable)?;
        // Written again it is the same: no field left out, none that is not known.
        let as_is: serde_json::Value = serde_json::from_slice(value).map_err(|_| Unreadable)?;
        let again = serde_json::to_value(&read).map_err(|_| Unreadable)?;
        if as_is != again || !read.is_right() {
            return Err(Unreadable);
        }
        Ok(read)
    }

    /// As stored. Refused when [`CustomConstraintsRecord::decode`] would refuse it.
    pub fn encode(&self) -> Result<Vec<u8>, Unwritable> {
        let value = serde_json::to_vec(self).map_err(|_| Unwritable)?;
        if value.len() > MAX_RECORD_LEN || !self.is_right() {
            return Err(Unwritable);
        }
        Ok(value)
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use std::collections::BTreeSet;

    use serde_json::{Value, json};

    use super::super::{
        ConstrainedKind, ConstrainedMethod, MAX_EXPRESSION_LEN, MAX_MESSAGE_CHARS, MAX_PER_KIND,
        MAX_PER_ORGANIZATION,
    };
    use super::*;
    use crate::Name;

    fn stored(name: &str, kind: ConstrainedKind) -> StoredCustomConstraint {
        let at = OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap();
        StoredCustomConstraint {
            limit: CustomConstraint {
                name: Name::new(name).unwrap(),
                kind,
                on: BTreeSet::from([ConstrainedMethod::Create, ConstrainedMethod::Update]),
                expression: "resource.spec.vcpus <= 8".into(),
                message: "At most 8 vCPUs.".into(),
            },
            language: LANGUAGE.into(),
            view: VIEW,
            names: vec!["resource.spec.vcpus".into()],
            depth: 4,
            nodes: 5,
            checked_with: "cel-go 0.33.5".into(),
            create_time: at,
            created_by: "admin:test".into(),
            update_time: at,
            updated_by: "ann".into(),
        }
    }

    fn of(limits: impl IntoIterator<Item = StoredCustomConstraint>) -> CustomConstraintsRecord {
        let mut record = CustomConstraintsRecord::default();
        limits.into_iter().for_each(|l| record.insert(l));
        record
    }

    /// Version 1, byte for byte. Added, never edited: a record stored by this release reads the same
    /// in every later one, or is refused.
    #[test]
    fn the_custom_constraints_record_known_answer() {
        for (record, bytes) in [
            (CustomConstraintsRecord::default(), r#"{"v":1,"limits":[]}"#),
            (
                of([
                    stored("size", ConstrainedKind::Instance),
                    StoredCustomConstraint {
                        names: Vec::new(),
                        ..stored("none", ConstrainedKind::Volume)
                    },
                ]),
                concat!(
                    r#"{"v":1,"limits":[{"name":"none","kind":"volume","on":["create","update"],"#,
                    r#""expression":"resource.spec.vcpus <= 8","message":"At most 8 vCPUs.","#,
                    r#""language":"cel","view":1,"names":[],"depth":4,"nodes":5,"#,
                    r#""checked_with":"cel-go 0.33.5","create_time":"2026-12-14T10:00:00Z","#,
                    r#""created_by":"admin:test","update_time":"2026-12-14T10:00:00Z","#,
                    r#""updated_by":"ann"},"#,
                    r#"{"name":"size","kind":"instance","on":["create","update"],"#,
                    r#""expression":"resource.spec.vcpus <= 8","message":"At most 8 vCPUs.","#,
                    r#""language":"cel","view":1,"names":["resource.spec.vcpus"],"depth":4,"#,
                    r#""nodes":5,"checked_with":"cel-go 0.33.5","#,
                    r#""create_time":"2026-12-14T10:00:00Z","created_by":"admin:test","#,
                    r#""update_time":"2026-12-14T10:00:00Z","updated_by":"ann"}]}"#
                ),
            ),
        ] {
            let written = String::from_utf8(record.encode().unwrap()).unwrap();
            assert_eq!(written, bytes);
            assert_eq!(
                CustomConstraintsRecord::decode(bytes.as_bytes()),
                Ok(record)
            );
        }
    }

    /// A record that says anything this version does not is refused whole: a limit it may hold is
    /// never read as none.
    #[test]
    fn a_custom_constraints_record_of_another_version_or_shape_is_refused() {
        let record = of([
            stored("a", ConstrainedKind::Instance),
            stored("b", ConstrainedKind::Volume),
        ]);
        let good = serde_json::to_value(&record).unwrap();
        let read = |v: &Value| CustomConstraintsRecord::decode(v.to_string().as_bytes());
        assert_eq!(read(&good), Ok(record));
        for (at, bad) in [
            ("/v", json!(2)),
            ("/v", json!("1")),
            ("/limits", json!(null)),
            ("/limits", json!({})),
            ("/limits/0", json!({"name": "a"})),
            // Out of order, or twice.
            ("/limits/0/name", json!("c")),
            ("/limits/0/name", json!("b")),
            ("/limits/0/kind", json!("node")),
            ("/limits/0/on", json!([])),
            ("/limits/0/on", json!(["update", "create"])),
            ("/limits/0/expression", json!("(")),
            ("/limits/0/message", json!("")),
            ("/limits/0/language", json!("rego")),
            ("/limits/0/view", json!(2)),
            ("/limits/0/names", json!("resource")),
            ("/limits/0/depth", json!(MAX_DEPTH + 1)),
            ("/limits/0/nodes", json!(MAX_NODES + 1)),
            ("/limits/0/create_time", json!("today")),
            ("/limits/0/updated_by", json!("a".repeat(MAX_RECORD_LEN))),
        ] {
            let mut v = good.clone();
            *v.pointer_mut(at).unwrap() = bad;
            assert_eq!(read(&v), Err(Unreadable), "{at}: {v}");
        }
        for at in ["", "/limits/0"] {
            let mut more = good.clone();
            more.pointer_mut(at).unwrap()["until"] = json!("2027-01-01T00:00:00Z");
            assert_eq!(read(&more), Err(Unreadable), "{at}");
        }
        let fields: Vec<_> = good["limits"][0].as_object().unwrap().keys().collect();
        assert_eq!(fields.len(), 15);
        for field in fields {
            let mut less = good.clone();
            less["limits"][0].as_object_mut().unwrap().remove(field);
            assert_eq!(read(&less), Err(Unreadable), "{field}");
        }
        assert_eq!(CustomConstraintsRecord::decode(b""), Err(Unreadable));
    }

    /// The most limits there can be, each with its texts at their longest once written, are stored;
    /// what would not be read again is not.
    #[test]
    fn the_largest_custom_constraints_are_stored() {
        let mut record = CustomConstraintsRecord::default();
        for kind in ConstrainedKind::ALL {
            for i in 0..MAX_PER_KIND {
                let name = format!("{kind:?}{i}{}", "a".repeat(50)).to_lowercase();
                let mut limit = stored(&name, kind);
                // Each `"` is written in two bytes.
                limit.limit.expression = format!("'{}'", "\"".repeat(MAX_EXPRESSION_LEN - 2));
                limit.limit.message = "\u{1F600}".repeat(MAX_MESSAGE_CHARS);
                // More than every field of the largest view, and an author's longest name.
                limit.names = vec!["resource.spec.boot_disk.image.platform".into(); 40];
                limit.created_by = "\"".repeat(700);
                limit.updated_by.clone_from(&limit.created_by);
                record.insert(limit);
            }
        }
        assert_eq!(record.limits().len(), MAX_PER_ORGANIZATION);
        let written = record.encode().unwrap();
        assert!(written.len() > MAX_RECORD_LEN / 2, "{}", written.len());
        assert_eq!(
            CustomConstraintsRecord::decode(&written),
            Ok(record.clone())
        );

        let mut one_more = record.clone();
        one_more.insert(stored("z", ConstrainedKind::Image));
        assert_eq!(one_more.encode(), Err(Unwritable));
        let mut longer = stored("a", ConstrainedKind::Image);
        longer.created_by = "a".repeat(MAX_RECORD_LEN);
        assert_eq!(of([longer]).encode(), Err(Unwritable));
    }

    #[test]
    fn a_custom_constraint_is_put_in_the_place_of_the_one_of_its_name() {
        let mut record = of(["b", "a", "c"].map(|n| stored(n, ConstrainedKind::Image)));
        let mut other = stored("b", ConstrainedKind::Image);
        other.limit.message = "Other.".into();
        record.insert(other.clone());
        let names = |r: &CustomConstraintsRecord| {
            let names = r.limits().iter().map(|l| l.limit.name.to_string());
            names.collect::<Vec<_>>()
        };
        assert_eq!(names(&record), ["a", "b", "c"]);
        assert_eq!(record.get("b"), Some(&other));
        assert!(record.remove("b") && !record.remove("b"));
        assert_eq!(names(&record), ["a", "c"]);
        assert_eq!(record.get("b"), None);
    }

    #[test]
    fn a_stored_view_s_number_is_the_one_that_is_asked_for() {
        for kind in ConstrainedKind::ALL {
            assert!(kind.view().ends_with(&format!("/{VIEW}")), "{kind:?}");
        }
    }
}

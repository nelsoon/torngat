//! Nodes registered in advance (#74, #167; owner's decisions Q250 a, Q253 b): an administrator
//! names a node before it joins, with the roles and labels its record receives at its join
//! (`/v1/platform/nodeRegistrations`).

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use time::OffsetDateTime;

use crate::Name;
use crate::node::Role;

/// A node registered in advance, as stored at `platform/noderegistrations/<name>`:
/// `{"version":1,"roles":["compute"],"labels":{"rack":"r12"},"ek_sha256":null,"serial":null,
/// "bmc_address":null,"create_time":"..."}`. Written by the API server only, for an administrator;
/// used up (deleted) by the write of the join of its name, which gives the node record its roles
/// and labels, the automatic setup then not deciding the roles. Roles as the automatic setup takes
/// them ([`crate::settings::new_node_roles`]: never a role that makes a member of the store), none
/// included ("no role, whatever the setup says"). Labels as every object's
/// ([`crate::meta::validate_labels`]). It carries no placement. The three identity fields
/// (`ek_sha256`, `serial`, `bmc_address`) are in the format for a later release (#415) and are
/// refused when set in this one, so that no record carries a value this release would ignore. A
/// stored value of another version or shape is refused ([`NodeRegistration::decode`]), never read
/// as something else. Its fields are private: a value is made only by [`NodeRegistration::new`] or
/// [`NodeRegistration::decode`], which both check it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NodeRegistration {
    /// [`NodeRegistration::VERSION`].
    version: u32,
    roles: BTreeSet<Role>,
    labels: BTreeMap<String, String>,
    /// Always `None` in this release (written as `null`).
    ek_sha256: Option<String>,
    /// Always `None` in this release (written as `null`).
    serial: Option<String>,
    /// Always `None` in this release (written as `null`).
    bmc_address: Option<String>,
    #[serde(with = "time::serde::rfc3339")]
    create_time: OffsetDateTime,
}

/// The answer for an identity field set, in a request or a stored value.
const NOT_IN_THIS_RELEASE: &str = "is not in this release";

impl NodeRegistration {
    /// The only format version.
    pub const VERSION: u32 = 1;

    /// A registration with `roles` and `labels`, made at `create_time`; its roles and labels are
    /// checked.
    pub fn new(
        roles: BTreeSet<Role>,
        labels: BTreeMap<String, String>,
        create_time: OffsetDateTime,
    ) -> Result<Self, String> {
        crate::settings::new_node_roles(&roles)?;
        crate::meta::validate_labels(&labels).map_err(|e| e.to_string())?;
        Ok(Self {
            version: Self::VERSION,
            roles,
            labels,
            ek_sha256: None,
            serial: None,
            bmc_address: None,
            create_time,
        })
    }

    /// The roles the node's record receives at its join.
    pub fn roles(&self) -> &BTreeSet<Role> {
        &self.roles
    }

    /// The labels the node's record receives at its join.
    pub fn labels(&self) -> &BTreeMap<String, String> {
        &self.labels
    }

    pub fn create_time(&self) -> OffsetDateTime {
        self.create_time
    }

    /// A stored value: only of this version and shape (every field present, none other), each
    /// role once and none that makes a member of the store, its labels valid, no identity field
    /// set.
    pub fn decode(value: &[u8]) -> Result<Self, String> {
        /// As stored, before it is checked: a role twice is refused, not merged; a field left out
        /// is refused, not read as empty.
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Stored {
            version: u32,
            roles: Vec<Role>,
            labels: BTreeMap<String, String>,
            #[serde(deserialize_with = "Option::deserialize")]
            ek_sha256: Option<serde_json::Value>,
            #[serde(deserialize_with = "Option::deserialize")]
            serial: Option<serde_json::Value>,
            #[serde(deserialize_with = "Option::deserialize")]
            bmc_address: Option<serde_json::Value>,
            #[serde(with = "time::serde::rfc3339")]
            create_time: OffsetDateTime,
        }
        let s: Stored = serde_json::from_slice(value).map_err(|e| format!("{:?}", e.classify()))?;
        if s.version != Self::VERSION {
            return Err(format!("version {} is not {}", s.version, Self::VERSION));
        }
        for (field, v) in [
            ("ek_sha256", &s.ek_sha256),
            ("serial", &s.serial),
            ("bmc_address", &s.bmc_address),
        ] {
            if v.is_some() {
                return Err(format!("{field} {NOT_IN_THIS_RELEASE}"));
            }
        }
        let listed = s.roles.len();
        let roles: BTreeSet<Role> = s.roles.into_iter().collect();
        if roles.len() != listed {
            return Err("a role is listed twice".into());
        }
        Self::new(roles, s.labels, s.create_time)
    }
}

/// Body of `POST /v1/platform/nodeRegistrations?node_registration_id=<name>`. `roles` is required
/// (empty: the node gets no role, whatever the automatic setup says). `ek_sha256`, `serial` and
/// `bmc_address` are refused when set.
///
/// They are not in this release (#415).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct CreateNodeRegistrationRequest {
    pub roles: BTreeSet<Role>,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ek_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub serial: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bmc_address: Option<String>,
}

impl CreateNodeRegistrationRequest {
    /// The registration this request makes at `now`: the identity fields refused, the roles and
    /// labels checked.
    pub fn registration(self, now: OffsetDateTime) -> Result<NodeRegistration, String> {
        for (field, v) in [
            ("ek_sha256", &self.ek_sha256),
            ("serial", &self.serial),
            ("bmc_address", &self.bmc_address),
        ] {
            if v.is_some() {
                return Err(format!("{field} {NOT_IN_THIS_RELEASE}"));
            }
        }
        NodeRegistration::new(self.roles, self.labels, now)
    }
}

/// A registration as `GET /v1/platform/nodeRegistrations[/{name}]` shows it. A reader of an
/// answer takes a field it does not know (a later release's, #415), as for every other answer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct NodeRegistrationInfo {
    /// The node's future name; the resource is `platform/nodeRegistrations/{name}`.
    pub name: Name,
    pub roles: BTreeSet<Role>,
    pub labels: BTreeMap<String, String>,
    #[cfg_attr(feature = "schema", schemars(with = "crate::schema::Time"))]
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
}

impl NodeRegistrationInfo {
    pub fn new(name: Name, r: &NodeRegistration) -> Self {
        Self {
            name,
            roles: r.roles.clone(),
            labels: r.labels.clone(),
            create_time: r.create_time,
        }
    }
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use super::*;

    fn at() -> OffsetDateTime {
        // 2026-12-14T10:00:00Z
        OffsetDateTime::from_unix_timestamp(1_797_242_400).unwrap()
    }

    /// #74, #167: the stored form of `platform/noderegistrations/<name>` pinned (known answer, only
    /// ever added to): roles, labels, the three identity fields as `null`, the time; no role at all
    /// is a value of its own.
    #[test]
    fn the_registration_known_answer() {
        for (bytes, roles, labels) in [
            (
                r#"{"version":1,"roles":["compute"],"labels":{"rack":"r12"},"ek_sha256":null,"serial":null,"bmc_address":null,"create_time":"2026-12-14T10:00:00Z"}"#,
                vec![Role::Compute],
                vec![("rack", "r12")],
            ),
            (
                r#"{"version":1,"roles":[],"labels":{},"ek_sha256":null,"serial":null,"bmc_address":null,"create_time":"2026-12-14T10:00:00Z"}"#,
                vec![],
                vec![],
            ),
            (
                r#"{"version":1,"roles":["compute","storage","gateway"],"labels":{"rack":"r12","zone":"a"},"ek_sha256":null,"serial":null,"bmc_address":null,"create_time":"2026-12-14T10:00:00Z"}"#,
                vec![Role::Compute, Role::Storage, Role::Gateway],
                vec![("rack", "r12"), ("zone", "a")],
            ),
        ] {
            let roles: BTreeSet<Role> = roles.into_iter().collect();
            let labels: BTreeMap<String, String> = labels
                .into_iter()
                .map(|(k, v)| (k.to_owned(), v.to_owned()))
                .collect();
            let made = NodeRegistration::new(roles.clone(), labels.clone(), at()).unwrap();
            assert_eq!(made.roles(), &roles);
            assert_eq!(made.labels(), &labels);
            assert_eq!(made.create_time(), at());
            assert_eq!(serde_json::to_string(&made).unwrap(), bytes);
            assert_eq!(NodeRegistration::decode(bytes.as_bytes()), Ok(made));
        }
    }

    /// Another version, a role that makes a member of the store, an unknown role, a role twice,
    /// bad labels, a field missing or unknown, another shape: refused, never read as something
    /// else.
    #[test]
    fn a_registration_of_another_version_is_refused() {
        let rest = r#""ek_sha256":null,"serial":null,"bmc_address":null,"create_time":"2026-12-14T10:00:00Z""#;
        for bad in [
            format!(r#"{{"version":2,"roles":["compute"],"labels":{{}},{rest}}}"#),
            format!(r#"{{"version":0,"roles":[],"labels":{{}},{rest}}}"#),
            format!(r#"{{"roles":[],"labels":{{}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":["controller"],"labels":{{}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":["compute","standby-controller"],"labels":{{}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":["worker"],"labels":{{}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":["compute","compute"],"labels":{{}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":"compute","labels":{{}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":[],"labels":{{"Bad Key":"v"}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":[],"labels":{{"k":"a\nb"}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":[],{rest}}}"#),
            format!(r#"{{"version":1,"labels":{{}},{rest}}}"#),
            format!(r#"{{"version":1,"roles":[],"labels":{{}},{rest},"placement":"ineligible"}}"#),
            r#"{"version":1,"roles":[],"labels":{},"serial":null,"bmc_address":null,"create_time":"2026-12-14T10:00:00Z"}"#.into(),
            r#"{"version":1,"roles":[],"labels":{},"ek_sha256":null,"serial":null,"bmc_address":null}"#.into(),
            r#"{"version":1,"roles":[],"labels":{},"ek_sha256":null,"serial":null,"bmc_address":null,"create_time":"yesterday"}"#.into(),
            r#"["compute"]"#.into(),
            String::new(),
        ] {
            assert!(NodeRegistration::decode(bad.as_bytes()).is_err(), "{bad}");
        }
        let many: BTreeMap<String, String> = (0..=crate::meta::MAX_LABELS)
            .map(|i| (format!("k{i}"), String::new()))
            .collect();
        assert!(NodeRegistration::new(BTreeSet::new(), many, at()).is_err());
        for member in [Role::Controller, Role::StandbyController] {
            let roles = [Role::Compute, member].into();
            assert!(
                NodeRegistration::new(roles, BTreeMap::new(), at()).is_err(),
                "{member:?}"
            );
        }
    }

    /// #415's fields are in the format and refused when set in this release, in a request and in
    /// a stored value, whatever their value; `null` or left out of a request is not set.
    #[test]
    fn identity_fields_of_a_registration_are_refused_in_this_release() {
        for field in ["ek_sha256", "serial", "bmc_address"] {
            let mut stored = serde_json::json!({"version": 1, "roles": [], "labels": {},
                "ek_sha256": null, "serial": null, "bmc_address": null,
                "create_time": "2026-12-14T10:00:00Z"});
            for v in [
                serde_json::json!("a".repeat(64)),
                serde_json::json!(""),
                7.into(),
            ] {
                stored[field] = v.clone();
                let e = NodeRegistration::decode(stored.to_string().as_bytes()).unwrap_err();
                assert_eq!(e, format!("{field} is not in this release"), "{v}");
            }
            let req: CreateNodeRegistrationRequest =
                serde_json::from_value(serde_json::json!({"roles": [], field: "x"})).unwrap();
            let e = req.registration(at()).unwrap_err();
            assert_eq!(e, format!("{field} is not in this release"));
            let req: CreateNodeRegistrationRequest =
                serde_json::from_value(serde_json::json!({"roles": [], field: null})).unwrap();
            assert!(req.registration(at()).is_ok(), "{field}");
        }
        let req: CreateNodeRegistrationRequest =
            serde_json::from_value(serde_json::json!({"roles": ["compute"]})).unwrap();
        let r = req.registration(at()).unwrap();
        assert_eq!(r.roles(), &[Role::Compute].into());
        assert!(r.labels().is_empty());
    }

    /// The API's bodies, apart from what is stored: `roles` is required, unknown fields and role
    /// names refused; the answer has no format version and no identity field.
    #[test]
    fn node_registrations_on_the_wire() {
        for bad in [
            r#"{}"#,
            r#"{"labels":{}}"#,
            r#"{"roles":["worker"]}"#,
            r#"{"roles":"compute"}"#,
            r#"{"roles":[],"version":1}"#,
            r#"{"roles":[],"placement":"ineligible"}"#,
            r#"{"roles":[],"create_time":"2026-12-14T10:00:00Z"}"#,
        ] {
            assert!(
                serde_json::from_str::<CreateNodeRegistrationRequest>(bad).is_err(),
                "{bad}"
            );
        }
        let r = NodeRegistration::new(
            [Role::Compute].into(),
            [("rack".to_owned(), "r12".to_owned())].into(),
            at(),
        )
        .unwrap();
        let info = NodeRegistrationInfo::new(Name::new("n5").unwrap(), &r);
        let json = r#"{"name":"n5","roles":["compute"],"labels":{"rack":"r12"},"create_time":"2026-12-14T10:00:00Z"}"#;
        assert_eq!(serde_json::to_string(&info).unwrap(), json);
        assert_eq!(
            serde_json::from_str::<NodeRegistrationInfo>(json).unwrap(),
            info
        );
        let later = r#"{"name":"n5","roles":["compute"],"labels":{"rack":"r12"},"create_time":"2026-12-14T10:00:00Z","serial":"S1"}"#;
        assert_eq!(
            serde_json::from_str::<NodeRegistrationInfo>(later).unwrap(),
            info
        );
    }
}

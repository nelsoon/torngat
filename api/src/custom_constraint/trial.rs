//! A formula tried on one object: `POST /v1/orgs/{org}/constraints/custom:test`. Nothing is stored,
//! made or changed by it.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use super::ConstrainedKind;
use super::views::{ProjectView, Seen, Viewed};
use crate::Name;
use crate::compute::InstanceSpec;
use crate::image::ImageSpec;
use crate::network::NetworkSpec;
use crate::storage::VolumeSpec;
use crate::tag::MAX_TAGS_PER_NODE;

/// Most tags that count for a project: its own and those of its organization.
const MAX_TAGS: usize = 2 * MAX_TAGS_PER_NODE;

/// The body that tries a formula: on `object` in `project`, as if it were made; on `existing`, as if
/// it were made as it is now; or on both, as if `existing` were changed to `object`. Whether such an
/// object could be made or changed otherwise is not looked at, nor is any limit.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct TestCustomConstraintRequest {
    /// The formula, in CEL.
    pub expression: String,
    /// The whole object, as it would be.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub object: Option<SampleObject>,
    /// The project that `object` would be in. Not with `existing`, whose own counts.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project: Option<SampleProject>,
    /// An object that exists. It takes the permission to read it, and its project's tags.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub existing: Option<ExistingObject>,
}

/// An object, by its kind.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum SampleObject {
    Instance(Sample<InstanceSpec>),
    Volume(Sample<VolumeSpec>),
    Image(Sample<ImageSpec>),
    Network(Sample<NetworkSpec>),
}

impl SampleObject {
    pub fn kind(&self) -> ConstrainedKind {
        match self {
            Self::Instance(_) => ConstrainedKind::Instance,
            Self::Volume(_) => ConstrainedKind::Volume,
            Self::Image(_) => ConstrainedKind::Image,
            Self::Network(_) => ConstrainedKind::Network,
        }
    }
}

/// What is sent to make an object, and its name.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[cfg_attr(feature = "schema", schemars(rename = "{S}Sample"))]
#[serde(deny_unknown_fields)]
pub struct Sample<S> {
    pub name: Name,
    #[serde(default)]
    pub labels: BTreeMap<String, String>,
    pub spec: S,
}

impl<S: Viewed> From<&Sample<S>> for Seen<S::View> {
    fn from(Sample { name, labels, spec }: &Sample<S>) -> Self {
        Self {
            name: name.to_string(),
            labels: labels.clone(),
            spec: spec.view(),
        }
    }
}

/// A project that need not exist.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct SampleProject {
    pub name: Name,
    /// Its tags and those it would have from the organization: the value's name by the key's. Of a
    /// project with this name that exists, its tags are not looked up: give each one.
    #[serde(default)]
    pub tags: BTreeMap<Name, Name>,
}

impl From<SampleProject> for ProjectView {
    fn from(SampleProject { name, tags }: SampleProject) -> Self {
        Self {
            name: name.to_string(),
            tags,
        }
    }
}

/// Which object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ExistingObject {
    pub kind: ConstrainedKind,
    /// A project of the organization.
    pub project: Name,
    pub name: Name,
}

/// What is wrong with a request to try a formula. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum TrialError {
    #[error("give object with project, or existing, or existing and object")]
    What,
    #[error("object must have the kind and the name of existing: neither can be changed")]
    Another,
    #[error("project has more than {MAX_TAGS} tags")]
    Tags,
}

impl TestCustomConstraintRequest {
    /// What the formula would be a limit on; refused when the parts do not go together. The formula
    /// and the object are checked as they are for a limit and for a create.
    pub fn validate(&self) -> Result<ConstrainedKind, TrialError> {
        let tags = self.project.as_ref().map_or(0, |p| p.tags.len());
        if tags > MAX_TAGS {
            return Err(TrialError::Tags);
        }
        match (&self.object, &self.project, &self.existing) {
            (Some(object), Some(_), None) => Ok(object.kind()),
            (None, None, Some(existing)) => Ok(existing.kind),
            (Some(object), None, Some(existing)) => {
                let name = match object {
                    SampleObject::Instance(o) => &o.name,
                    SampleObject::Volume(o) => &o.name,
                    SampleObject::Image(o) => &o.name,
                    SampleObject::Network(o) => &o.name,
                };
                if (object.kind(), name) != (existing.kind, &existing.name) {
                    return Err(TrialError::Another);
                }
                Ok(existing.kind)
            }
            _ => Err(TrialError::What),
        }
    }
}

/// What the formula says of the object.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
pub struct TestCustomConstraintResult {
    pub result: FormulaResult,
    /// Why there is no answer, and where in the formula. Only with `no_answer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
}

/// A request passes a limit only when its formula is `true`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(rename_all = "snake_case")]
pub enum FormulaResult {
    True,
    False,
    /// It would refuse every such request.
    NoAnswer,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn read(body: Value) -> TestCustomConstraintRequest {
        serde_json::from_value(body).unwrap()
    }

    #[test]
    fn the_parts_of_a_trial_go_together_or_are_refused() {
        let volume = |name: &str| {
            let spec = json!({"volume_type": "fast", "size_gib": 10});
            json!({"volume": {"name": name, "spec": spec}})
        };
        let network =
            json!({"network": {"name": "a", "spec": {"private": {"cidr": "10.0.0.0/24"}}}});
        let project = json!({"name": "web"});
        let existing = json!({"kind": "volume", "project": "web", "name": "a"});
        let none = Value::Null;
        let volumes = Ok(ConstrainedKind::Volume);
        for (object, project, existing, want) in [
            (&volume("a"), &project, &none, volumes),
            (&network, &project, &none, Ok(ConstrainedKind::Network)),
            (&none, &none, &existing, volumes),
            (&volume("a"), &none, &existing, volumes),
            (&volume("b"), &none, &existing, Err(TrialError::Another)),
            (&network, &none, &existing, Err(TrialError::Another)),
            (&none, &none, &none, Err(TrialError::What)),
            (&volume("a"), &none, &none, Err(TrialError::What)),
            (&none, &project, &none, Err(TrialError::What)),
            (&none, &project, &existing, Err(TrialError::What)),
            (&volume("a"), &project, &existing, Err(TrialError::What)),
        ] {
            let asked = json!({
                "expression": "true", "object": object, "project": project, "existing": existing,
            });
            assert_eq!(read(asked.clone()).validate(), want, "{asked}");
        }
        let tags = |n: usize| (0..n).map(|i| (format!("k{i}"), json!("v")));
        // 16 of the project and 16 of its organization, none by the same key.
        for (n, want) in [(32, volumes), (33, Err(TrialError::Tags))] {
            let tags: Value = tags(n).collect::<serde_json::Map<_, _>>().into();
            let asked = json!({
                "expression": "true", "object": volume("a"), "project": {"name": "web", "tags": tags},
            });
            assert_eq!(read(asked).validate(), want, "{n}");
        }
    }

    /// The words of the answer, which clients compare with.
    #[test]
    fn the_answer_known_answer() {
        let said = |result, reason: Option<&str>| {
            let reason = reason.map(str::to_owned);
            serde_json::to_value(TestCustomConstraintResult { result, reason }).unwrap()
        };
        assert_eq!(said(FormulaResult::True, None), json!({"result": "true"}));
        assert_eq!(said(FormulaResult::False, None), json!({"result": "false"}));
        assert_eq!(
            said(FormulaResult::NoAnswer, Some("why")),
            json!({"result": "no_answer", "reason": "why"})
        );
    }
}

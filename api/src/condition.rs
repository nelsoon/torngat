//! The condition of a role binding or of a deny rule, as it is answered: a formula that decides, at
//! each request, whether the binding gives its role or the rule refuses.
//!
//! A request asks for one as [`NewCondition`]; an answer has a [`Condition`].

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Name;
use crate::custom_constraint::{CustomConstraintError, scan};
use crate::iam::{MAX_ROLE_TITLE_LEN, validate_role_texts};

/// What is wrong with a condition that a request asks for. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum ConditionError {
    #[error(
        "condition.title must have at most {MAX_ROLE_TITLE_LEN} bytes, without control or hidden \
         characters"
    )]
    Title,
    #[error("condition.formula is one line, without a tab or another control or hidden character")]
    Line,
    #[error("condition.formula: {0}")]
    Formula(CustomConstraintError),
}

/// When a role binding is to give its role, or a deny rule to refuse.
///
/// The server sets the tags of an answer, and refuses them in a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct NewCondition {
    /// A name for people, which decides nothing: at most 64 bytes. It can be left out.
    #[serde(default)]
    pub title: String,
    /// A formula in CEL that is true or false, of at most 1,024 bytes, kept as it is sent. It reads
    /// `resource.tags`, the tags of the organization or the project asked about, and `request.time`.
    /// Each tag key and value that it names must be one of the organization's.
    pub formula: String,
}

impl NewCondition {
    /// All that can be said of it without reading its formula as CEL.
    pub fn validate(&self) -> Result<(), ConditionError> {
        validate_role_texts(&self.title, "").map_err(|_| ConditionError::Title)?;
        if self.formula.contains(crate::is_hidden) {
            return Err(ConditionError::Line);
        }
        scan(&self.formula).map_err(ConditionError::Formula)
    }
}

/// When a role binding gives its role, or a deny rule refuses. Whoever reads one reads all of it: a
/// field that is not known is refused, as it could change what the formula means.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct Condition {
    /// A name for people, which decides nothing. It can be empty.
    ///
    /// So is one that is stored and that no request could have.
    pub title: String,
    /// A role binding gives its role only while this is true; a deny rule refuses unless this is
    /// false.
    pub formula: String,
    /// The organization's tags that the formula names. Set by the server.
    pub tags: Vec<ConditionTag>,
}

/// A tag key that a formula names, and those of its values that it names.
///
/// The uids are those that the names had when the condition was saved.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConditionTag {
    pub key: Name,
    /// A tag key deleted and made again under its name is another one, with another uid.
    pub key_uid: Uuid,
    pub values: Vec<ConditionTagValue>,
}

/// A value of a tag key that a formula names.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[serde(deny_unknown_fields)]
pub struct ConditionTagValue {
    pub name: Name,
    pub uid: Uuid,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde::de::DeserializeOwned;
    use serde_json::{Value, from_str, json, to_string};

    use super::*;
    use crate::deny::{CreateDenyRuleRequest, DenyRuleError, DenyRuleSpec};
    use crate::iam::{CreateRoleBindingRequest, Node, RoleBindingError, RoleBindingSpec};

    const BINDING: &str = r#"{"role":"viewer","principal":{"kind":"user","provider":"corp","id":"ann"},"condition":{"title":"In production","formula":"resource.tags['env'] == 'prod'","tags":[{"key":"env","key_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","values":[{"name":"prod","uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"}]}]}}"#;
    const RULE: &str = r#"{"principals":[{"kind":"all"}],"except":[],"permissions":[],"sets":["changes"],"condition":{"title":"","formula":"true","tags":[]}}"#;

    fn from_value<T: DeserializeOwned>(v: Value) -> T {
        serde_json::from_value(v).unwrap()
    }

    fn reads<T: DeserializeOwned>(v: &Value) -> bool {
        serde_json::from_value::<T>(v.clone()).is_ok()
    }

    #[test]
    fn a_shown_condition_known_answer() {
        let binding: RoleBindingSpec = from_str(BINDING).unwrap();
        assert_eq!(to_string(&binding).unwrap(), BINDING);
        let rule: DenyRuleSpec = from_str(RULE).unwrap();
        assert_eq!(to_string(&rule).unwrap(), RULE);
    }

    /// A condition that a client does not know whole is an error to it, never one that is not there.
    #[test]
    fn a_condition_is_read_whole_or_not_at_all() {
        fn check<T: DeserializeOwned>(known: &str) {
            let known: Value = from_str(known).unwrap();
            assert!(reads::<T>(&known));
            for bad in [json!(null), json!({}), json!("true")] {
                let mut other = known.clone();
                other["condition"] = bad;
                assert!(!reads::<T>(&other), "{other}");
            }
            for field in ["title", "formula", "tags"] {
                let mut other = known.clone();
                let condition = other["condition"].as_object_mut().unwrap();
                condition.remove(field).unwrap();
                assert!(!reads::<T>(&other), "{other}");
            }
            let mut later = known;
            later["condition"]["of_a_later_release"] = json!(true);
            assert!(!reads::<T>(&later), "{later}");
        }
        check::<RoleBindingSpec>(BINDING);
        check::<DenyRuleSpec>(RULE);
    }

    /// A request has the title and the formula alone, or the formula: it is kept as it was sent.
    #[test]
    fn a_new_condition_known_answer() {
        let text = r#"{"title":"In production","formula":"resource.tags['env']  ==  \"prod\""}"#;
        let new: NewCondition = from_str(text).unwrap();
        assert_eq!(to_string(&new).unwrap(), text);
        assert_eq!(new.validate(), Ok(()));
        let new: NewCondition = from_str(r#"{"formula":"true"}"#).unwrap();
        assert_eq!((new.title.as_str(), new.validate()), ("", Ok(())));
    }

    /// What is wrong with one is said before any parser has it, in a role binding as in a rule.
    #[test]
    fn a_new_condition_is_bounded() {
        let mut binding: CreateRoleBindingRequest = from_value(json!({"spec": {
            "role": "viewer", "principal": {"kind": "user", "provider": "corp", "id": "ann"},
        }}));
        let mut rule: CreateDenyRuleRequest = from_value(json!({
            "node": {"kind": "organization", "org": "acme"},
            "spec": {"principals": [{"kind": "all"}], "sets": ["changes"]},
        }));
        let long = CustomConstraintError::ExpressionLength;
        let texts = [
            ("", "true", None),
            (&"t".repeat(64), &"a".repeat(1024), None),
            (&"t".repeat(65), "true", Some(ConditionError::Title)),
            ("a\nb", "true", Some(ConditionError::Title)),
            ("", "a\n|| b", Some(ConditionError::Line)),
            ("", "a\t|| b", Some(ConditionError::Line)),
            ("", "'\u{202E}' == 'a'", Some(ConditionError::Line)),
            ("", " ", Some(ConditionError::Formula(long))),
            ("", &"a".repeat(1025), Some(ConditionError::Formula(long))),
            (
                "",
                "a = b",
                Some(ConditionError::Formula(
                    CustomConstraintError::ExpressionCharacter,
                )),
            ),
        ];
        for (title, formula, wrong) in texts {
            let new = NewCondition {
                title: title.to_owned(),
                formula: formula.to_owned(),
            };
            binding.spec.condition = Some(new.clone());
            rule.spec.condition = Some(new);
            let org = Node::Organization {
                org: Name::new("acme").unwrap(),
            };
            let got = binding.validate_on(&org).err();
            assert_eq!(got, wrong.map(RoleBindingError::Condition), "{formula:?}");
            let got = rule.validate().err();
            assert_eq!(got, wrong.map(DenyRuleError::Condition), "{formula:?}");
        }
    }

    /// One as it is shown, with the uids of its tags, is refused in a request, whose field is the
    /// server's to set: nothing is made without it.
    #[test]
    fn no_request_takes_a_condition() {
        let binding = json!({"spec": from_str::<Value>(BINDING).unwrap()});
        let node = json!({"kind": "organization", "org": "acme"});
        let rule = json!({"node": node, "spec": from_str::<Value>(RULE).unwrap()});
        let refused = |v: Value, reads: fn(&Value) -> bool| {
            assert!(!reads(&v), "{v}");
            let mut without = v;
            without["spec"].as_object_mut().unwrap().remove("condition");
            assert!(reads(&without), "{without}");
        };
        refused(binding, reads::<CreateRoleBindingRequest>);
        refused(rule, reads::<CreateDenyRuleRequest>);
    }
}

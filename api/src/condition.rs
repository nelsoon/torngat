//! The condition of a role binding or of a deny rule, as it is answered: a formula that decides, at
//! each request, whether the binding gives its role or the rule refuses.
//!
//! No request takes one yet: a field `condition` in a request is refused, as any that is not known.

use serde::{Deserialize, Serialize};
use uuid::Uuid;

use crate::Name;

/// When a role binding gives its role, or a deny rule refuses.
///
/// Whoever reads one reads all of it: a field that is not known is refused, as it could change what
/// the formula means.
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

    use crate::deny::{CreateDenyRuleRequest, DenyRuleSpec};
    use crate::iam::{CreateRoleBindingRequest, RoleBindingSpec};

    const BINDING: &str = r#"{"role":"viewer","principal":{"kind":"user","provider":"corp","id":"ann"},"condition":{"title":"In production","formula":"resource.tags['env'] == 'prod'","tags":[{"key":"env","key_uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","values":[{"name":"prod","uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c"}]}]}}"#;
    const RULE: &str = r#"{"principals":[{"kind":"all"}],"except":[],"permissions":[],"sets":["changes"],"condition":{"title":"","formula":"true","tags":[]}}"#;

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

    /// Until one can be saved, a request that has one is refused: it is not made without it.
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

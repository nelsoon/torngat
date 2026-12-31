//! The condition of a role binding or a deny rule that a request asks for, made one that can be stored
//! (#559, #560).
//!
//! The formula program checks the formula first ([`Checked::of`]), once and not within the retries of
//! the write: without its answer nothing is stored. It names every tag that the formula reads. Those
//! names are then looked up, for each try of the write ([`Checked::with_uids`]): a condition is stored
//! with the uids that they have, and its formula never means a tag made again under one of them.
//!
//! What takes a condition away asks the program nothing.

use torngat_api::Name;
use torngat_api::condition::NewCondition;
use torngat_api::custom_constraint::{MAX_DEPTH, MAX_NODES};
use torngat_api::iam::Node;
use torngat_formula_client::message::NamedTag as InFormula;
use torngat_formula_client::{CheckedCondition, Reason};
use torngat_iam::{Condition, Formula, FormulaEnv, NamedTag, NamedValue};

use crate::crud::invalid;
use crate::custom_constraints::at_character;
use crate::tags::Named;
use crate::tenancy::path;
use crate::{ApiError, AppState};

/// A condition whose formula can be kept, and the tags that it names.
pub(crate) struct Checked {
    asked: NewCondition,
    tags: Vec<InFormula>,
}

impl Checked {
    /// The condition `asked` for in `org`, if one is, which [`NewCondition::validate`] took; refused
    /// when its formula cannot be kept. To be called in a task of its own, as
    /// [`crate::formulas::Formulas::check_condition`] is.
    pub(crate) async fn of(
        st: &AppState,
        org: &Name,
        asked: Option<NewCondition>,
    ) -> Result<Option<Self>, ApiError> {
        let Some(asked) = asked else {
            return Ok(None);
        };
        let (reason, at) = match st.formulas.check_condition(org, &asked.formula).await? {
            // The program has the same bounds. They are the API's to keep.
            CheckedCondition::Measured(m) if m.depth > MAX_DEPTH || m.nodes > MAX_NODES => {
                (Reason::TooComplex, None)
            }
            CheckedCondition::Measured(m) => {
                let tags = m.tags;
                return Ok(Some(Self { asked, tags }));
            }
            // Not that the formula is a bad one: the time was over before its turn.
            CheckedCondition::Failed(f) if f.reason == Reason::TooSlow => {
                return Err(ApiError::FormulasUnanswered);
            }
            CheckedCondition::Failed(f) => (f.reason, f.at),
        };
        let why = at_character(in_words(reason), at);
        Err(invalid(format!("condition.formula {why}")))
    }

    /// The condition with the uids that the tags of `org` have now; refused when the formula names one
    /// that is not there. The write that stores it is to be made on the organization's state key as it
    /// was read before this, and to put it again: the delete of a tag looks for what names it by that key.
    pub(crate) async fn with_uids(&self, st: &AppState, org: &Name) -> Result<Condition, ApiError> {
        let root = Node::Organization { org: org.clone() };
        let mut tags = Vec::with_capacity(self.tags.len());
        for InFormula { key, values } in &self.tags {
            let not_there = || no_such("tag key", key, &path(&root));
            let named = Named::of(&root, Name::new(key).map_err(|_| not_there())?)?;
            let found = st.seam.get(&named.stored_at()?).await?;
            let stored = named.read(&found.ok_or_else(not_there)?)?;
            let value = |name: &String| {
                let found = stored.values.iter().find(|v| v.name.as_str() == name);
                let found = found.ok_or_else(|| no_such("value", name, &named.path()))?;
                Ok(NamedValue {
                    name: found.name.clone(),
                    uid: found.uid,
                })
            };
            let values = values.iter().map(value).collect::<Result<_, ApiError>>()?;
            tags.push(NamedTag {
                values,
                key: stored.name.clone(),
                key_uid: stored.uid,
            });
        }
        let NewCondition { title, formula } = self.asked.clone();
        Ok(Condition {
            title,
            formula: Formula {
                env: FormulaEnv::Condition1,
                text: formula,
                tags,
            },
        })
    }
}

/// The refusal of a formula that names `name`, which `of` does not have.
fn no_such(what: &str, name: &str, of: &str) -> ApiError {
    invalid(format!(
        "condition.formula names the {what} {name:?}, which {of} does not have"
    ))
}

/// Why the formula of a condition is refused, after "condition.formula".
fn in_words(reason: Reason) -> &'static str {
    match reason {
        Reason::Syntax => "is not a formula in CEL",
        Reason::UnknownName => {
            "names what a condition cannot read: it reads resource.tags and request.time"
        }
        Reason::Type => "is not true or false, or uses a value where another type is needed",
        Reason::NotAllowed => {
            "uses a part of CEL that is not allowed in a condition: a tag is compared with texts \
             that the formula writes (== != in) or asked for with has(), and a time is written \
             timestamp('2027-01-31T00:00:00Z')"
        }
        Reason::TooComplex => "is too long or too deep",
        Reason::MissingKey | Reason::Arithmetic | Reason::TooSlow | Reason::Other => {
            "cannot be used"
        }
    }
}

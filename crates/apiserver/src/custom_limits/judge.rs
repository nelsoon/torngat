//! What the custom limits of an organization say of a create or a change of one of their kinds.
//!
//! **Only a clear `true` passes.** A formula that is false is a limit that the request goes over, and
//! one that gives no answer refuses it too; without the program's own answer, or the time for a
//! formula, nothing is made or changed, and the request is told to come again. A kind that no limit
//! is on asks nothing of the program, nor does a delete or a stop.
//!
//! The write is on the condition that the record of the limits is as it was read, or still absent:
//! a limit made in between fails it, and the request is judged again. A formula that reads the
//! project's tags puts the organization's state key among the conditions, which every write of a tag
//! puts again; the proof of the request ([`crate::auth::proof`]) has it already, so it takes no room.
//!
//! At a change, a limit counts when the change is of something that it reads: what exists stays when
//! a limit is made, and can be changed otherwise. What a formula reads is what its check found **or**
//! what its text can mean ([`reads`]): the first alone would let a mistake of the program lift a
//! limit without a word.

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::Value;
use torngat_api::constraints::Violation;
use torngat_api::custom_limit::views::{Input, ProjectView, Seen};
use torngat_api::custom_limit::{
    Failure, LimitedKind, LimitedMethod, MAX_DEPTH, MAX_NODES, StoredCustomLimit,
};
use torngat_api::{Name, Object, Scope};
use torngat_formula_client::message::Failed;
use torngat_formula_client::{CallError, Checked, Evaluated, Reason};
use torngat_store::Condition;

use super::{limits_key, stored};
use crate::constraints::Asks;
use crate::formulas::{log_due, unanswered};
use crate::handlers::in_own_task;
use crate::tag_bindings::{as_read, tags_by_name};
use crate::{ApiError, AppState};

/// What the custom limits say of a request.
#[derive(Debug, Default)]
pub(crate) struct Judged {
    /// Those that are false, each with what is said of it.
    pub(crate) over: Vec<(String, Violation)>,
    /// Those without an answer.
    pub(crate) failed: Vec<Failure>,
    /// What this rests on, for the write.
    pub(crate) as_read: Vec<Condition>,
}

/// Judges the object `new` in `scope`, as it would be stored: a create, or a change of `old`.
pub(crate) async fn judged<S: Asks, So>(
    st: &AppState,
    scope: &Scope,
    old: Option<&Object<S, So>>,
    new: &Object<S, So>,
) -> Result<Judged, ApiError> {
    let mut judged = Judged::default();
    let (org, project) = match scope {
        Scope::Project { org, project } => (org, project),
        // What custom limits are on is in projects alone.
        Scope::Platform | Scope::Organization { .. } => return Ok(judged),
    };
    let Some((kind, seen)) = S::seen(new) else {
        return Ok(judged);
    };
    let old = match old {
        Some(old) if only_stops(old, new) => return Ok(judged),
        Some(old) => S::seen(old).map(|(_, seen)| seen),
        None => None,
    };
    let changed = old.as_ref().map(|old| changed(old, &seen)).transpose()?;
    let (record, read) = stored(st, org).await?;
    let at = (read.revision > 0).then_some(read.revision);
    judged.as_read.push(as_read(limits_key(org)?, at));
    let limits = record.limits().iter();
    let limits = limits.filter(|l| l.limit.kind == kind && counts(l, changed.as_deref()));
    let limits: Vec<_> = limits.cloned().collect();
    if limits.is_empty() {
        return Ok(judged);
    }

    let mut tags = BTreeMap::new();
    if limits.iter().any(|l| reads(l, &["project"], &["tags"])) {
        let (read, as_read) = tags_by_name(st, org, scope).await?;
        tags = read;
        judged.as_read.push(as_read);
    }
    let name = project.to_string();
    let project = ProjectView { name, tags };
    let input = match old {
        None => Input::create(seen, project),
        Some(old) => Input::update(old, seen, project),
    };
    let results = answers(st, org, kind, limits.clone(), input).await?;
    let mut late = false;
    for (StoredCustomLimit { limit, .. }, result) in limits.iter().zip(results) {
        match result {
            Evaluated::Failed(Failed { reason, .. }) => {
                let limit = &limit.name;
                if log_due(org) {
                    tracing::warn!(%org, %limit, ?reason, "a custom limit gave no answer");
                }
                match reason {
                    Reason::TooSlow => late = true,
                    _ => judged.failed.push(Failure::new(limit, org)),
                }
            }
            result if result.passes() => {}
            Evaluated::Truth(_) => {
                let violation = limit.violation(org);
                let text = format!("{} ({})", limit.message, violation.constraint);
                judged.over.push((text, violation));
            }
        }
    }
    // Another time there may be an answer, which helps only where nothing else refuses.
    if late && judged.over.is_empty() && judged.failed.is_empty() {
        return Err(ApiError::FormulasUnanswered);
    }
    Ok(judged)
}

/// Whether the change of `old` to `new` only stops it, which no limit is asked about.
fn only_stops<S: Asks, So>(old: &Object<S, So>, new: &Object<S, So>) -> bool {
    old.metadata.labels == new.metadata.labels && new.spec.only_stops(&old.spec)
}

/// The formulas' results on `input`, in the order of `limits`. In a task of its own: the turn with
/// the program is held until it has answered, also when the request's client is gone.
///
/// A limit that another program checked than the one that answers is checked again: what that one
/// would not keep is no answer. It looked at the formula in the same way before it ran it.
async fn answers(
    st: &AppState,
    org: &Name,
    kind: LimitedKind,
    limits: Vec<StoredCustomLimit>,
    input: Input<impl Serialize + Send + Sync + 'static>,
) -> Result<Vec<Evaluated>, ApiError> {
    let (st, org) = (st.clone(), org.clone());
    in_own_task(async move {
        let no_answer = |why| unanswered(&org, why);
        // A side without the program has organizations without custom limits: one that is there all
        // the same is not passed by.
        let turn = st.formulas.turn(&org).await;
        let turn = turn.map_err(|_| ApiError::FormulasUnanswered)?;
        let formulas: Vec<&str> = limits.iter().map(|l| &*l.limit.expression).collect();
        let answer = turn.evaluate(kind, &formulas, &input).await;
        let mut answer = answer.map_err(no_answer)?;

        let ran = &answer.implementation;
        let unchecked = |&i: &usize| limits[i].checked_with != *ran;
        let unchecked: Vec<_> = (0..limits.len()).filter(unchecked).collect();
        if unchecked.is_empty() {
            return Ok(answer.results);
        }
        let formulas: Vec<_> = unchecked.iter().map(|&i| formulas[i]).collect();
        let again = turn.check(kind, &formulas).await.map_err(no_answer)?;
        if again.implementation != *ran {
            return Err(no_answer(CallError::Lost));
        }
        for (i, checked) in unchecked.into_iter().zip(again.results) {
            let failed = match checked {
                Checked::Measured(m) if m.depth <= MAX_DEPTH && m.nodes <= MAX_NODES => continue,
                Checked::Measured(_) => Failed {
                    reason: Reason::TooComplex,
                    at: None,
                },
                // The time was over before its turn.
                Checked::Failed(f) if f.reason == Reason::TooSlow => {
                    return Err(no_answer(CallError::Busy));
                }
                Checked::Failed(f) => f,
            };
            answer.results[i] = Evaluated::Failed(failed);
        }
        Ok(answer.results)
    })
    .await
}

// ---------- which limits count ----------

/// The object, as a formula names it.
const OBJECT: [&str; 2] = ["resource", "old"];

/// Whether `limit` is on this request: a create, or a change of the fields `changed`. One that reads
/// nothing of the object is on every change: nothing says which it could let pass. Its check alone
/// says so: by the words, a comment that names the object would put a limit on no change.
fn counts(limit: &StoredCustomLimit, changed: Option<&[Vec<String>]>) -> bool {
    let on = &limit.limit.on;
    let Some(changed) = changed else {
        return on.contains(&LimitedMethod::Create);
    };
    on.contains(&LimitedMethod::Update)
        && (!names(limit, &OBJECT, &[]) || changed.iter().any(|field| reads(limit, &OBJECT, field)))
}

/// The fields of the view that differ between `old` and `new`: `["spec", "vcpus"]`. The labels are
/// one.
fn changed<S: Serialize>(old: &Seen<S>, new: &Seen<S>) -> Result<Vec<Vec<String>>, ApiError> {
    fn differing(old: &Value, new: &Value, at: &[String], found: &mut Vec<Vec<String>>) {
        match (old, new) {
            _ if old == new => {}
            (Value::Object(old), Value::Object(new)) if at != ["labels"] => {
                for (name, new) in new {
                    let at = [at, std::slice::from_ref(name)].concat();
                    differing(old.get(name).unwrap_or(&Value::Null), new, &at, found);
                }
            }
            _ => found.push(at.to_vec()),
        }
    }
    let mut found = Vec::new();
    let (old, new) = (serde_json::to_value(old)?, serde_json::to_value(new)?);
    differing(&old, &new, &[], &mut found);
    Ok(found)
}

/// Whether the check of `limit` found that it reads the field `path` of one of `roots`, something of
/// it or what holds it; with no path, anything of them.
fn names(limit: &StoredCustomLimit, roots: &[&str], path: &[&str]) -> bool {
    limit.names.iter().any(|name| {
        let mut name = name.split('.');
        name.next().is_some_and(|root| roots.contains(&root))
            && name.zip(path).all(|(a, b)| a == *b)
    })
}

/// Whether the formula of `limit` may read the field `path` of one of `roots`: by what its check
/// found ([`names`]), or by its text, where the field's own name is written, or something that holds
/// it is used whole. The text says it too often (in a comment, in a text), and then the limit is
/// asked where it need not be.
fn reads<P: AsRef<str>>(limit: &StoredCustomLimit, roots: &[&str], path: &[P]) -> bool {
    let path: Vec<&str> = path.iter().map(AsRef::as_ref).collect();
    let written = |(word, goes_on): (&str, bool)| {
        path.last() == Some(&word) || !goes_on && (roots.contains(&word) || path.contains(&word))
    };
    names(limit, roots, &path) || words(&limit.limit.expression).any(written)
}

/// The words of a formula, each with whether a `.` comes next, so that a field of it is read.
fn words(formula: &str) -> impl Iterator<Item = (&str, bool)> {
    let in_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    let mut rest = formula;
    std::iter::from_fn(move || {
        rest = rest.trim_start_matches(|c| !in_word(c));
        let (word, after) = rest.split_at(rest.find(|c| !in_word(c)).unwrap_or(rest.len()));
        rest = after;
        (!word.is_empty()).then(|| (word, after.trim_start().starts_with('.')))
    })
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    fn limit(expression: &str, names: &[&str]) -> StoredCustomLimit {
        let time = "2026-12-26T10:00:00Z";
        let limit = json!({
            "name": "x", "kind": "instance", "on": ["update"], "expression": expression,
            "message": "No.", "language": "cel/1", "view": 1, "names": names, "depth": 1,
            "nodes": 1, "checked_with": "x", "create_time": time, "created_by": "x",
            "update_time": time, "updated_by": "x",
        });
        serde_json::from_value(limit).unwrap()
    }

    /// Whether a change of the field `path` alone is held to a limit, also when the program left the
    /// field out of what it said that the formula reads; and always when it said nothing of the object.
    #[test]
    fn a_formula_s_words_say_what_it_can_read() {
        let changes = |path: &str| vec![path.split('.').map(str::to_owned).collect()];
        let counts = |formula: &str, names: &[&str], path: &str| {
            super::counts(&limit(formula, names), Some(&changes(path)))
        };
        for (formula, path, held) in [
            ("resource.spec.vcpus < 9", "spec.vcpus", true),
            ("resource.spec.vcpus < 9", "spec.memory_mib", false),
            ("resource.spec.vcpus < 9", "labels", false),
            ("old.spec.vcpus < 9", "spec.vcpus", true),
            ("resource . spec\n.\tvcpus < 9", "spec.vcpus", true),
            ("resource // .\n.spec.vcpus < 9", "spec.memory_mib", true),
            ("resource.spec['vcpus'] < 9", "spec.vcpus", true),
            ("resource.spec['vc' + 'pus'] < 9", "spec.vcpus", true),
            ("[resource].all(r, r.spec.size() < 9)", "spec.vcpus", true),
            ("[resource.spec].all(s, s.size() < 9)", "spec.vcpus", true),
            (
                "resource.spec.boot_disk == old.spec.boot_disk",
                "spec.boot_disk.image.name",
                true,
            ),
            (
                "resource.spec.boot_disk.size_gib < 9",
                "spec.boot_disk.image.name",
                false,
            ),
            ("resource.labels.env == 'a'", "labels", true),
            ("'env' in resource.labels", "labels", true),
            // Too often, and never too seldom.
            ("resource.name != 'vcpus'", "spec.vcpus", true),
        ] {
            let names = ["resource.name"];
            assert_eq!(counts(formula, &names, path), held, "{formula}: {path}");
        }
        // Of the project alone, or of nothing: no change is told apart, whatever words stand in a
        // comment or a text.
        for (formula, names) in [
            ("project.name != 'a'", &["project.name"][..]),
            ("false", &[]),
            ("false // no change of any resource.", &[]),
            ("false // as old.spec.vcpus", &[]),
            ("project.name != 'resource.'", &["project.name"]),
            ("project.tags['old.a'] == 'b'", &["project.tags"]),
            // The program left out all that it reads: asked too often.
            ("resource.spec.vcpus < 9", &[]),
        ] {
            for path in ["spec.vcpus", "spec.memory_mib", "labels"] {
                assert!(counts(formula, names, path), "{formula}: {path}");
            }
        }
        // What the program said counts too, on its own.
        for (names, path, held) in [
            (&["resource.spec.vcpus"][..], "spec.vcpus", true),
            (&["resource.spec"], "spec.vcpus", true),
            (&["old"], "spec.vcpus", true),
            (&["resource.spec.vcpus"], "spec.memory_mib", false),
            (&["project.name", "resource.labels"], "spec.vcpus", false),
        ] {
            assert_eq!(
                counts("resource.name != 'a'", names, path),
                held,
                "{names:?}: {path}"
            );
        }
    }
}

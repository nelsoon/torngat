//! Every decision about a caller, with the conditions that it needs judged (#559, #560).
//!
//! [`judge`] is the one place that asks the evaluator for a decision: whoever asked it past this would
//! decide without the answers to the formulas. A decision that no condition could change asks nothing,
//! takes no turn and waits for nobody. One that asks gives back its place among the reads first
//! ([`crate::formulas`] has the bounds it passes).
//!
//! **A formula gives what it says of the node's tags and of the time of this one decision.** No answer is
//! kept for another decision, not when the program is away either. One that is late, lost or not as it
//! should be is no answer: the evaluator decides nothing then where it could have made the difference
//! ([`Undecided::NoAnswer`]).
//!
//! A formula names tags, and its record says which: by the uids that their names had when it was saved.
//! What is sent has the names, so it is made of those uids ([`Sent`]): a key made again under its name is
//! not there for it, and a value made again is another text.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::Arc;
use std::time::Duration;

use tokio::sync::OwnedSemaphorePermit;
use tokio::time::{Instant, sleep_until, timeout_at};
use torngat_api::Name;
use torngat_api::iam::{Node, RoleName, RoleOwner};
use torngat_formula_client::message::{Failed, Truth};
use torngat_formula_client::{CallError, Evaluated, MAX_CONDITIONS, Reason};
use torngat_iam::{
    Answer, Evaluator, Facts, Formula, FormulaOf, Give, Gives, Outcome, Permission, Scope, Tags,
    Undecided, Who,
};
use uuid::Uuid;

use crate::AppState;
use crate::formulas::{AskedOf, Formulas};

pub(crate) mod save;

/// How often what gave no answer is asked in one decision, within its time
/// ([`crate::formulas::DECIDED_WITHIN`]). What the program has made of a formula it keeps, so one that
/// had no time left is often answered the next time.
const TRIES: usize = 3;
/// When the program was busy or not there, it is asked once more, after this long.
const AGAIN_AFTER: Duration = Duration::from_millis(50);

/// What a decision is about.
pub(crate) struct Question<'a> {
    pub(crate) who: &'a Who,
    pub(crate) permission: Permission,
    pub(crate) scope: Scope<'a>,
    /// What the caller gives there of what they hold themselves.
    pub(crate) gives: Option<&'a Gives>,
}

/// A decision, and what else is asked of the same facts.
pub(crate) struct Judged<'a> {
    evaluator: &'a dyn Evaluator,
    pub(crate) facts: &'a Facts,
    question: &'a Question<'a>,
    pub(crate) outcome: Result<Outcome, Undecided>,
    /// Whether they hold all of what they give; `None` for who gives nothing or is not allowed.
    pub(crate) gives: Option<Result<Give, Undecided>>,
    /// When it was decided, if on what a formula says: at another time that can be something else.
    pub(crate) asked_at: Option<Instant>,
}

/// Decides `question` from what was read for it, `facts`, into which the time and the answers go.
/// `places` are held for as long as these are; those to wait in replace them when formulas are asked.
pub(crate) async fn judge<'a>(
    state: &AppState,
    evaluator: &'a dyn Evaluator,
    facts: &'a mut Facts,
    places: &mut Vec<OwnedSemaphorePermit>,
    question: &'a Question<'a>,
) -> Judged<'a> {
    let start = Instant::now();
    facts.now = Some(crate::handlers::now());
    let mut decision = Decision::of(evaluator, facts, question);
    let mut asked_at = None;
    if decision.is_open() {
        asked_at = Some(start);
        let asked = answer(state, evaluator, facts, places, question).await;
        decision = Decision::of(evaluator, facts, question);
        if let Err(e) = asked {
            decision.outcome = Err(e);
        }
    }
    Judged {
        evaluator,
        facts,
        question,
        outcome: decision.outcome,
        gives: decision.gives,
        asked_at,
    }
}

/// What the evaluator says with the answers at hand: [`Judged::outcome`] and [`Judged::gives`].
struct Decision {
    outcome: Result<Outcome, Undecided>,
    gives: Option<Result<Give, Undecided>>,
}

impl Decision {
    fn of(evaluator: &dyn Evaluator, facts: &Facts, question: &Question<'_>) -> Self {
        let &Question {
            who,
            permission,
            scope,
            gives,
        } = question;
        let outcome = evaluator.decide(facts, who, permission, scope);
        let allowed = matches!(outcome, Ok(Outcome::Allow { .. }));
        // The administrator's key holds everything, and gives any role there is; no custom role is read
        // for it: whether this one is there is what the write is made on.
        let gives = gives.filter(|_| allowed && *who != Who::Key);
        let gives = gives.map(|gives| match gives {
            Gives::Role(role, owner) => evaluator.may_give(facts, who, role, *owner, scope),
            Gives::Permissions(given) => {
                let lacks = evaluator.first_lacking(facts, who, given, scope)?;
                Ok(lacks.map_or(Give::Yes, |lacks| Give::NotHeld(Some(lacks))))
            }
        });
        Self { outcome, gives }
    }

    /// Whether a condition without an answer keeps this from being decided.
    fn is_open(&self) -> bool {
        matches!(self.outcome, Err(Undecided::NoAnswer))
            || matches!(self.gives, Some(Err(Undecided::NoAnswer)))
    }
}

impl Judged<'_> {
    /// Why the caller cannot give `permission`, which they lack for that.
    pub(crate) fn why_lacking(&self, permission: Permission) -> Result<Outcome, Undecided> {
        let Question { who, scope, .. } = self.question;
        (self.evaluator).decide_for_giving(self.facts, who, permission, *scope)
    }

    /// Whether the organization has a custom role of this name.
    pub(crate) fn has_own_role(&self, role: &RoleName) -> bool {
        let Question { who, scope, .. } = self.question;
        let owner = Some(RoleOwner::Organization);
        let gives = self
            .evaluator
            .may_give(self.facts, who, role, owner, *scope);
        !matches!(gives, Ok(Give::NoSuchRole))
    }

    /// Whether the caller may read the tags that there are and those of the node, from the answers at
    /// hand: nothing more is asked for the text of a refusal.
    pub(crate) fn may_read_tags(&self) -> bool {
        let Question { who, scope, .. } = self.question;
        let reads = Permission::IamTagKeysList;
        let reads = self.evaluator.decide(self.facts, who, reads, *scope);
        matches!(reads, Ok(Outcome::Allow { .. }))
    }
}

/// Why a formula has no answer. For the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Unanswered {
    #[error("the time for a decision was over")]
    Late,
    /// None of the places to wait in was free ([`Formulas::waits`]).
    #[error("too many decisions of the organization, or of all, wait for the program")]
    TooMany,
    #[error(transparent)]
    Call(#[from] CallError),
    #[error("it failed: {0:?}")]
    Failed(Reason),
    #[error("it needs a tag that the node lacks and that its record does not name")]
    UnnamedTag,
    #[error("another condition names another tag of the same name")]
    AnotherTag,
}

/// Asks the formulas that `question` needs, and puts what they say into `facts`.
async fn answer(
    state: &AppState,
    evaluator: &dyn Evaluator,
    facts: &mut Facts,
    places: &mut Vec<OwnedSemaphorePermit>,
    question: &Question<'_>,
) -> Result<(), Undecided> {
    let by = Instant::now() + state.formulas.decided_within();
    let &Question {
        who,
        permission,
        scope,
        gives,
    } = question;
    let asked = evaluator.formulas_asked(facts, who, permission, gives, scope)?;
    let (Some(time), Some(Node::Organization { org })) =
        (facts.now, facts.chain.first().map(|root| &root.node))
    else {
        // The platform has no conditions (owner's decision Q808).
        return Ok(());
    };
    let org = org.clone();
    // In their order ([`FormulaOf`]): of two that contradict each other, the first one counts.
    let mut asked: Vec<_> = asked.into_iter().map(|(f, of)| (of, f.clone())).collect();
    asked.sort();
    let on_project = asked.iter().any(|(of, _)| *of > FormulaOf::Rules);
    match state.formulas.waits(&org, on_project) {
        // The place among the reads is given back here.
        Ok(to_wait) => *places = to_wait,
        Err(why) => {
            for (_, formula) in &asked {
                state.loads.log_unanswered(facts, formula, &why);
            }
            return Ok(());
        }
    }
    let has = facts.tags()?;
    let sent = Sent::new(&has, asked.iter().map(|(_, f)| f));
    let (asked, contradict): (Vec<_>, Vec<_>) =
        asked.into_iter().partition(|(_, f)| sent.means(f, &has));
    let mut none: Vec<_> = contradict
        .into_iter()
        .map(|(_, f)| (f, Unanswered::AnotherTag))
        .collect();
    let of = Arc::new(AskedOf {
        tags: sent.texts(),
        time,
    });

    // Each text once, in the first place that has it.
    let mut texts: BTreeMap<FormulaOf, Vec<String>> = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (of, formula) in &asked {
        if seen.insert(&formula.text) {
            texts.entry(*of).or_default().push(formula.text.clone());
        }
    }
    let [root, rules] =
        [FormulaOf::Root, FormulaOf::Rules].map(|of| texts.remove(&of).unwrap_or_default());
    let ask = |on_project, texts| results(&state.formulas, &org, on_project, texts, &of, by);
    let (mut said, of_rules) = tokio::join!(ask(false, root), ask(false, rules));
    said.extend(of_rules);
    let mut put = |said: &HashMap<String, Result<Evaluated, Unanswered>>, facts: &mut Facts| {
        for (_, formula) in &asked {
            let Some(result) = said.get(&formula.text) else {
                continue;
            };
            match says(formula, result, &has) {
                Ok(answer) => {
                    facts.answers.insert(formula.clone(), answer);
                }
                Err(why) => none.push((formula.clone(), why)),
            }
        }
    };
    put(&said, facts);
    // Those of each folder, from the top, and of the project: a request has those of one place alone.
    for some in texts.values().flat_map(|of| of.chunks(MAX_CONDITIONS)) {
        if !Decision::of(evaluator, facts, question).is_open() {
            break;
        }
        put(&ask(true, some.to_vec()).await, facts);
    }
    for (formula, why) in none {
        state.loads.log_unanswered(facts, &formula, &why);
    }
    Ok(())
}

/// What the program says of each of `texts`, by the text. In one request, but for what is asked again;
/// all of it by `by`.
async fn results(
    program: &Formulas,
    org: &Name,
    on_project: bool,
    mut texts: Vec<String>,
    of: &Arc<AskedOf>,
    by: Instant,
) -> HashMap<String, Result<Evaluated, Unanswered>> {
    let mut said = HashMap::new();
    let mut was_away = false;
    for _ in 0..TRIES {
        if texts.is_empty() {
            break;
        }
        let ask = program.conditions(org, on_project, texts.clone(), of, by);
        let answered = match timeout_at(by, ask).await {
            Ok(answered) => answered.map_err(Unanswered::Call),
            Err(_) => Err(Unanswered::Late),
        };
        match answered {
            Ok(answered) => {
                let results = texts.into_iter().zip(answered.results);
                texts = Vec::new();
                for (text, result) in results {
                    if matches!(&result, Evaluated::Failed(f) if f.reason == Reason::TooSlow) {
                        texts.push(text.clone());
                    }
                    said.insert(text, Ok(result));
                }
            }
            Err(why) => {
                said.extend(texts.iter().map(|text| (text.clone(), Err(why))));
                let nothing_sent = Unanswered::Call(CallError::Busy) == why
                    || matches!(why, Unanswered::Call(CallError::Down(_)));
                // Not one that was lost: one of the formulas may be why.
                if !nothing_sent || was_away {
                    break;
                }
                was_away = true;
                sleep_until(by.min(Instant::now() + AGAIN_AFTER)).await;
            }
        }
    }
    said
}

/// What `formula` says, if the program's result for its text is one.
fn says(
    formula: &Formula,
    result: &Result<Evaluated, Unanswered>,
    has: &Tags,
) -> Result<Answer, Unanswered> {
    match result {
        Ok(Evaluated::Truth(Truth { value })) => Ok((*value).into()),
        Ok(Evaluated::Failed(Failed { reason, .. })) if *reason == Reason::MissingKey => {
            // The program does not say which key. One that the record does not name was not looked for,
            // so the node may have it.
            let missing = formula
                .tags
                .iter()
                .filter(|t| !has.contains_key(&t.key_uid));
            let missing: BTreeSet<_> = missing.map(|t| t.key.clone()).collect();
            match missing.is_empty() {
                true => Err(Unanswered::UnnamedTag),
                false => Ok(Answer::NoTag(missing)),
            }
        }
        Ok(Evaluated::Failed(Failed { reason, .. })) => Err(Unanswered::Failed(*reason)),
        Err(why) => Err(*why),
    }
}

/// The value that a tag has when no formula names it: no name has such a character, so it is equal to
/// none that a formula can compare it with.
const ANOTHER_VALUE: &str = "(another value)";

/// The tags of a node as they are sent to the program: those whose keys a formula names, by the names
/// that the formulas have for them.
struct Sent(BTreeMap<Name, SentTag>);

struct SentTag {
    key: Uuid,
    /// The name of the value that the node has, if a formula names it.
    value: Option<Name>,
}

impl Sent {
    fn new<'a>(has: &Tags, formulas: impl Iterator<Item = &'a Formula>) -> Self {
        let mut sent = BTreeMap::new();
        for named in formulas.flat_map(|f| &f.tags) {
            let Some(value) = has.get(&named.key_uid) else {
                continue;
            };
            let tag = sent.entry(named.key.clone()).or_insert(SentTag {
                key: named.key_uid,
                value: None,
            });
            if tag.key == named.key_uid && tag.value.is_none() {
                let value = named.values.iter().find(|v| v.uid == *value);
                tag.value = value.map(|v| v.name.clone());
            }
        }
        Self(sent)
    }

    /// Whether what is sent is for `formula` what it means: under each name that it has, the very tag. It
    /// is not only when two formulas have one name for two tags: one of these was deleted though a
    /// condition names it.
    fn means(&self, formula: &Formula, has: &Tags) -> bool {
        formula.tags.iter().all(|named| {
            let Some(sent) = self.0.get(&named.key) else {
                return true;
            };
            let value = has.get(&named.key_uid);
            let is_same = |(name, uid)| (sent.value.as_ref() == Some(name)) == (value == Some(uid));
            sent.key == named.key_uid && named.values.iter().map(|v| (&v.name, &v.uid)).all(is_same)
        })
    }

    fn texts(self) -> BTreeMap<Name, String> {
        let text = |value: Option<Name>| {
            value.map_or_else(|| ANOTHER_VALUE.to_owned(), |name| name.to_string())
        };
        let tags = self.0.into_iter();
        tags.map(|(key, tag)| (key, text(tag.value))).collect()
    }
}

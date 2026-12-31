//! An organization's custom constraints (#561): their routes and their writes.
//!
//! In the keyspace `iam`, `orgs/<org>/customlimits`: all of them in one record
//! ([`CustomConstraintsRecord`]), so that a request is judged by all as they were at one moment
//! ([`judge`]). As for the fixed limits ([`crate::constraints`]), a change of them moves nothing that
//! says who may do what: what goes by them is written on the condition that they are as read.
//!
//! A formula is stored only once the formula program has checked it ([`checked`]): without its
//! answer nothing is stored. It is asked before the write, never within its retries. Its words are
//! never shown: a refusal is in this API's own, and which program checked a limit, and who made or
//! changed it, is in the record alone. **A delete asks nothing of the program**, nor does a change
//! that leaves the formula as it is.
//!
//! A record that cannot be read is not taken for no limit, and no new limit takes its place, which
//! would hide that there were others: its administrator deletes it whole first
//! ([`delete_custom_constraints`]).

use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::custom_constraint::views::VIEW;
use torngat_api::custom_constraint::{
    ConstrainedKind, CreateCustomConstraintRequest, CustomConstraint, CustomConstraintError,
    CustomConstraintView, CustomConstraintsRecord, LANGUAGE, MAX_DEPTH, MAX_NODES,
    StoredCustomConstraint, UpdateCustomConstraintRequest, validate_all,
};
use torngat_api::view::Empty;
use torngat_api::{Etag, Name};
use torngat_formula_client::message::Measured;
use torngat_formula_client::{Checked, Reason};
use torngat_iam::Principal;
use torngat_store::{Key, Operation, StoreError, Versioned};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{CAS_RETRIES, Params, invalid, retry_wait};
use crate::formulas::{Turn, unanswered};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, in_own_task, name, now, query, store_key,
};
use crate::merge::{Flat, Only};
use crate::pages;
use crate::revision::{check_etag, etag};
use crate::tag_bindings::as_read;
use crate::tenancy::{Body, Resolved, log_change, transact_within};
use crate::{ApiError, AppState};

mod judge;
mod trial;

pub(crate) use judge::judged;
pub use trial::test_custom_constraint;

impl From<CustomConstraintError> for ApiError {
    fn from(e: CustomConstraintError) -> Self {
        invalid(e)
    }
}

const KIND: &str = "custom constraint";

fn limits_key(org: &Name) -> Result<Key, ApiError> {
    store_key("iam", &["orgs", org.as_str(), "customlimits"])
}

fn limit_path(org: &Name, limit: &Name) -> String {
    format!("orgs/{org}/constraints/custom/{limit}")
}

/// The custom constraints of `org`, and what they were read from: at revision 0 while there are none.
async fn stored(
    st: &AppState,
    org: &Name,
) -> Result<(CustomConstraintsRecord, Versioned), ApiError> {
    let Some(found) = st.seam.get(&limits_key(org)?).await? else {
        let none = Versioned {
            value: Vec::new(),
            revision: 0,
        };
        return Ok((CustomConstraintsRecord::default(), none));
    };
    let record = CustomConstraintsRecord::decode(&found.value).map_err(|error| {
        tracing::error!(%org, %error, "the stored custom constraints of an organization cannot be used");
        ApiError::CustomConstraintsUnreadable(org.clone())
    })?;
    Ok((record, found))
}

fn found<'a>(
    record: &'a CustomConstraintsRecord,
    org: &Name,
    limit: &Name,
) -> Result<&'a StoredCustomConstraint, ApiError> {
    let found = record.get(limit.as_str());
    found.ok_or_else(|| ApiError::NotFound(limit_path(org, limit)))
}

/// `limit` as everyone of the organization reads it.
fn shown(st: &AppState, limit: &StoredCustomConstraint, revision: u64) -> CustomConstraintView {
    let of = limit.limit.clone();
    CustomConstraintView {
        name: of.name,
        kind: of.kind,
        on: of.on,
        expression: of.expression,
        message: of.message,
        etag: etag(st.cluster, revision),
        create_time: limit.create_time,
        update_time: limit.update_time,
    }
}

// ---------- the check of a formula ----------

/// What the formula `expression` of a limit on `kind` is like, and the program that says so; refused
/// when it cannot be kept.
async fn checked(
    turn: &Turn<'_>,
    org: &Name,
    (kind, expression): (ConstrainedKind, &str),
) -> Result<(Measured, String), ApiError> {
    let answer = turn.check(kind, &[expression]).await;
    let mut answer = answer.map_err(|why| unanswered(org, why))?;
    let (reason, at) = match answer.results.pop() {
        // The program has the same bounds. They are the API's to keep.
        Some(Checked::Measured(m)) if m.depth > MAX_DEPTH || m.nodes > MAX_NODES => {
            (Reason::TooComplex, None)
        }
        Some(Checked::Measured(m)) => return Ok((m, answer.implementation)),
        Some(Checked::Failed(f)) if f.reason != Reason::TooSlow => (f.reason, f.at),
        // Not that the formula is a bad one: the time was over before its turn.
        _ => return Err(ApiError::FormulasUnanswered),
    };
    let why = at_character(in_words(reason, kind), at);
    Err(invalid(format!("expression {why}")))
}

/// `why`, and where in the formula.
pub(crate) fn at_character(why: &str, at: Option<u32>) -> String {
    match at {
        Some(at) => format!("{why}, at character {}", at + 1),
        None => why.to_owned(),
    }
}

/// Why a formula of a limit on `kind` is refused, after "expression".
fn in_words(reason: Reason, kind: ConstrainedKind) -> &'static str {
    match reason {
        Reason::Syntax => "is not a formula in CEL",
        Reason::UnknownName => match kind {
            ConstrainedKind::Instance => "names what a limit on instances cannot read",
            ConstrainedKind::Volume => "names what a limit on volumes cannot read",
            ConstrainedKind::Image => "names what a limit on images cannot read",
            ConstrainedKind::Network => "names what a limit on networks cannot read",
        },
        Reason::Type => "is not true or false, or uses a value where another type is needed",
        Reason::NotAllowed => "uses a part of CEL that is not allowed in a limit",
        Reason::TooComplex => "is too long or too deep: make two limits of it",
        Reason::MissingKey | Reason::Arithmetic | Reason::TooSlow | Reason::Other => {
            "cannot be used"
        }
    }
}

// ---------- the write ----------

fn moved() -> ApiError {
    ApiError::Aborted("the custom constraints changed: read them again and retry".into())
}

/// Changes the custom constraints of `org` by `edit`, which gets them again when they changed before they
/// were written, and says whether it changed them. They as they are then, and their revision.
async fn change(
    st: &AppState,
    within: &Resolved,
    org: &Name,
    log: impl Fn(&Result<u64, StoreError>),
    edit: impl Fn(&mut CustomConstraintsRecord, &Versioned) -> Result<bool, ApiError>,
) -> Result<(CustomConstraintsRecord, u64), ApiError> {
    let key = limits_key(org)?;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let (mut record, read) = stored(st, org).await?;
        if !edit(&mut record, &read)? {
            return Ok((record, read.revision));
        }
        let value = record.encode();
        let put = Operation::Put {
            key: key.clone(),
            value: value.map_err(|e| ApiError::Internal(e.to_string()))?,
        };
        let at = (read.revision > 0).then_some(read.revision);
        let read = as_read(key.clone(), at);
        let done = transact_within(within, vec![read], vec![put]).await?;
        log(&done);
        match done {
            Ok(revision) => return Ok((record, revision)),
            Err(StoreError::ConditionFailed { .. }) => {}
            Err(e) => return Err(e.into()),
        }
    }
    Err(moved())
}

// ---------- the routes ----------

pub async fn list_custom_constraints(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<CustomConstraintView>>, ApiError> {
    let q = query(q)?;
    let org = name("organization", &org)?;
    authorized.there()?;
    let after = q.page_token.map(|t| name("page_token", &t)).transpose()?;
    let (record, read) = stored(&st, &org).await?;
    let limits = record.limits().iter();
    let left = limits.skip_while(|l| after.as_ref().is_some_and(|a| l.limit.name <= *a));
    let items = left.map(|l| (l.limit.name.to_string(), shown(&st, l, read.revision)));
    Ok(Show(pages::of(q.page_size, items, None)))
}

pub async fn get_custom_constraint(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path((org, limit)): Path<(String, String)>,
) -> Result<Show<CustomConstraintView>, ApiError> {
    let org = name("organization", &org)?;
    let limit = name(KIND, &limit)?;
    authorized.there()?;
    let (record, read) = stored(&st, &org).await?;
    Ok(Show(shown(
        &st,
        found(&record, &org, &limit)?,
        read.revision,
    )))
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateCustomConstraintQuery {
    custom_constraint_id: String,
}

pub async fn create_custom_constraint(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<CreateCustomConstraintQuery>,
    b: Body<Only<CreateCustomConstraintRequest>>,
) -> Result<Show<CustomConstraintView>, ApiError> {
    let id = name(KIND, &query(q)?.custom_constraint_id)?;
    let org = name("organization", &org)?;
    let Only(asked) = body(b)?;
    let limit = asked.named(id);
    limit.validate()?;
    let within = authorized.within()?;
    in_own_task(async move { create_in(&st, &by, &within, &org, limit).await }).await
}

/// The rest of [`create_custom_constraint`]. What the limits that are stored refuse is refused before the
/// program is asked, and looked at again for the write.
async fn create_in(
    st: &AppState,
    by: &Principal,
    within: &Resolved,
    org: &Name,
    limit: CustomConstraint,
) -> Result<Show<CustomConstraintView>, ApiError> {
    let what = limit_path(org, &limit.name);
    let has_room = |record: &CustomConstraintsRecord| {
        if record.get(limit.name.as_str()).is_some() {
            return Err(ApiError::AlreadyExists(what.clone()));
        }
        let all = record.limits().iter().map(|l| &l.limit).chain([&limit]);
        validate_all(all).map_err(|e| ApiError::FailedPrecondition(e.to_string()))
    };
    has_room(&stored(st, org).await?.0)?;
    let (measured, checked_with) = checked(
        &st.formulas.turn(org).await?,
        org,
        (limit.kind, &limit.expression),
    )
    .await?;
    let (time, author) = (now(), by.author());
    let new = StoredCustomConstraint {
        limit: limit.clone(),
        language: LANGUAGE.to_owned(),
        view: VIEW,
        names: measured.names,
        depth: measured.depth,
        nodes: measured.nodes,
        checked_with,
        create_time: time,
        created_by: author.clone(),
        update_time: time,
        updated_by: author,
    };
    let log = |done: &_| log_change(by, KIND, &what, within.uid, "made", done);
    let made = change(st, within, org, log, |record, _| {
        has_room(record)?;
        record.insert(new.clone());
        Ok(true)
    });
    let (_, revision) = made.await?;
    Ok(Show(shown(st, &new, revision)))
}

pub async fn update_custom_constraint(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, limit)): Path<(String, String)>,
    b: Body<Flat<UpdateCustomConstraintRequest, CustomConstraintView>>,
) -> Result<Show<CustomConstraintView>, ApiError> {
    let org = name("organization", &org)?;
    let limit = name(KIND, &limit)?;
    let asked = body(b)?;
    asked.change.validate()?;
    let compares = asked.compares(&authorized).await?;
    let within = authorized.within()?;
    in_own_task(async move {
        let asked = (&asked, compares);
        update_in(&st, &by, &within, (&org, &limit), asked).await
    })
    .await
}

/// The rest of [`update_custom_constraint`]: the limit is replaced in one write (Q801 b), so there is no
/// moment without it, and it stays as it was until its new formula is checked. When nothing would
/// change, nothing is written.
async fn update_in(
    st: &AppState,
    by: &Principal,
    within: &Resolved,
    (org, limit): (&Name, &Name),
    (asked, compares): (
        &Flat<UpdateCustomConstraintRequest, CustomConstraintView>,
        bool,
    ),
) -> Result<Show<CustomConstraintView>, ApiError> {
    // The limit as it is stored, and as it is to be.
    let both = |record: &CustomConstraintsRecord, read: &Versioned| {
        let old = found(record, org, limit)?;
        check_etag(st.cluster, asked.change.etag.as_ref(), read)?;
        if compares {
            asked.compare(&shown(st, old, read.revision))?;
        }
        Ok::<_, ApiError>((old.clone(), asked.change.applied_to(&old.limit)))
    };
    let (record, read) = stored(st, org).await?;
    let (old, new) = both(&record, &read)?;
    let check = if new.expression == old.limit.expression {
        None
    } else {
        let of = (new.kind, &*new.expression);
        Some((
            new.kind,
            checked(&st.formulas.turn(org).await?, org, of).await?,
        ))
    };
    let what = limit_path(org, limit);
    let log = |done: &_| log_change(by, KIND, &what, within.uid, "changed", done);
    let changed = change(st, within, org, log, |record, read| {
        let (mut stored, new) = both(record, read)?;
        if new == stored.limit {
            return Ok(false);
        }
        if new.expression != stored.limit.expression {
            // Made again on another kind, or changed, since the formula was checked.
            let check = check.as_ref().filter(|(kind, _)| *kind == new.kind);
            let (_, (measured, checked_with)) = check.ok_or_else(moved)?;
            stored.names.clone_from(&measured.names);
            (stored.depth, stored.nodes) = (measured.depth, measured.nodes);
            stored.checked_with.clone_from(checked_with);
        }
        stored.limit = new;
        (stored.update_time, stored.updated_by) = (now(), by.author());
        record.insert(stored);
        Ok(true)
    });
    let (record, revision) = changed.await?;
    Ok(Show(shown(st, found(&record, org, limit)?, revision)))
}

pub async fn delete_custom_constraint(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path((org, limit)): Path<(String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let org = name("organization", &org)?;
    let limit = name(KIND, &limit)?;
    let asked = query(q)?.etag.map(Etag);
    let within = authorized.within()?;
    in_own_task(async move {
        let what = limit_path(&org, &limit);
        let log = |done: &_| log_change(&by, KIND, &what, within.uid, "deleted", done);
        let deleted = change(&st, &within, &org, log, |record, read| {
            found(record, &org, &limit)?;
            check_etag(st.cluster, asked.as_ref(), read)?;
            Ok(record.remove(limit.as_str()))
        });
        deleted.await?;
        Ok(Show(Empty {}))
    })
    .await
}

/// Deletes the record of all the custom constraints, only while it cannot be read: then none can be
/// deleted by its name.
pub async fn delete_custom_constraints(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
) -> Result<Show<Empty>, ApiError> {
    let org = name("organization", &org)?;
    let key = limits_key(&org)?;
    let within = authorized.within()?;
    in_own_task(async move {
        let read = st.seam.get(&key).await?;
        let refused = |why| ApiError::FailedPrecondition(format!("orgs/{org} {why}"));
        let unreadable =
            read.ok_or_else(|| refused("has no custom constraints that cannot be read"))?;
        if CustomConstraintsRecord::decode(&unreadable.value).is_ok() {
            return Err(refused(
                "has custom constraints that can be read: delete each by its name",
            ));
        }
        let read = as_read(key.clone(), Some(unreadable.revision));
        let done = transact_within(&within, vec![read], vec![Operation::Delete { key }]).await?;
        let object = format!("orgs/{org}");
        log_change(
            &by,
            "custom constraints of",
            &object,
            within.uid,
            "deleted",
            &done,
        );
        match done {
            Ok(_) => Ok(Show(Empty {})),
            Err(StoreError::ConditionFailed { .. }) => Err(moved()),
            Err(e) => Err(e.into()),
        }
    })
    .await
}

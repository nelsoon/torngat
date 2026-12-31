//! A formula tried on one object, given or existing ([`TestCustomConstraintRequest`]): nothing is stored,
//! made or changed, and no limit that is stored is looked at.
//!
//! It is for whoever may make a limit, and refused under a suspension as that is. The formula is checked
//! as at a save, then run, in one turn with the program.
//!
//! **An answer says something of the object that it is about**: of one that exists, and of its
//! project's tags, the caller must be allowed to read them. Of one that is given it says no more than
//! was sent. Nothing of either is logged.

use axum::Json;
use serde::Serialize;
use serde::de::{DeserializeOwned, IgnoredAny};
use torngat_api::compute::InstanceSpec;
use torngat_api::custom_constraint::views::{Input, ProjectView, Seen, Viewed};
use torngat_api::custom_constraint::{
    ExistingObject, FormulaResult, Sample, SampleObject, SampleProject,
    TestCustomConstraintRequest, TestCustomConstraintResult, TrialError, scan,
};
use torngat_api::image::ImageSpec;
use torngat_api::meta::validate_labels;
use torngat_api::network::NetworkSpec;
use torngat_api::storage::VolumeSpec;
use torngat_api::{Object, Scope};
use torngat_formula_client::Evaluated;
use torngat_formula_client::message::Failed;
use torngat_iam::Permission;

use super::*;
use crate::crud::Kind;
use crate::handlers::INSTANCES;
use crate::images::IMAGES;
use crate::networks::NETWORKS;
use crate::storage::VOLUMES;
use crate::tag_bindings::tags_by_name;

impl From<TrialError> for ApiError {
    fn from(e: TrialError) -> Self {
        invalid(e)
    }
}

pub async fn test_custom_constraint(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    Path(org): Path<String>,
    b: Body<Only<TestCustomConstraintRequest>>,
) -> Result<Show<TestCustomConstraintResult>, ApiError> {
    let org = name("organization", &org)?;
    let Only(asked) = body(b)?;
    let kind = asked.validate()?;
    scan(&asked.expression)?;
    asked.object.as_ref().map_or(Ok(()), check_object)?;
    authorized.within()?;
    // Asked before it is looked for: whoever may not read it is not told whether it is there.
    if let Some(ExistingObject { project, .. }) = &asked.existing {
        let project = in_project(&org, project);
        for read in [of_kind(kind).1, Permission::IamTagKeysList] {
            authorized.also_now(read, &project).await?;
        }
    }
    let tried = async move {
        let formula = (kind, &*asked.expression);
        let on = (&org, asked.project, asked.existing);
        match asked.object {
            Some(SampleObject::Instance(o)) => tried(&st, on, Some(o), formula).await,
            Some(SampleObject::Volume(o)) => tried(&st, on, Some(o), formula).await,
            Some(SampleObject::Image(o)) => tried(&st, on, Some(o), formula).await,
            Some(SampleObject::Network(o)) => tried(&st, on, Some(o), formula).await,
            None => match kind {
                ConstrainedKind::Instance => tried::<InstanceSpec>(&st, on, None, formula).await,
                ConstrainedKind::Volume => tried::<VolumeSpec>(&st, on, None, formula).await,
                ConstrainedKind::Image => tried::<ImageSpec>(&st, on, None, formula).await,
                ConstrainedKind::Network => tried::<NetworkSpec>(&st, on, None, formula).await,
            },
        }
    };
    in_own_task(tried).await.map(Show)
}

fn in_project(org: &Name, project: &Name) -> Scope {
    Scope::Project {
        org: org.clone(),
        project: project.clone(),
    }
}

/// Where the objects of `kind` are, and the permission to read one.
fn of_kind(kind: ConstrainedKind) -> (Kind, Permission) {
    match kind {
        ConstrainedKind::Instance => (INSTANCES, Permission::ComputeInstancesGet),
        ConstrainedKind::Volume => (VOLUMES, Permission::StorageVolumesGet),
        ConstrainedKind::Image => (IMAGES, Permission::ComputeImagesGet),
        ConstrainedKind::Network => (NETWORKS, Permission::NetworkNetworksGet),
    }
}

/// Refuses what a create would for the object alone.
fn check_object(object: &SampleObject) -> Result<(), ApiError> {
    let labels = match object {
        SampleObject::Instance(o) => {
            o.spec.validate()?;
            o.spec.boot_volume(&o.name)?;
            &o.labels
        }
        SampleObject::Volume(o) => {
            o.spec.validate()?;
            &o.labels
        }
        SampleObject::Image(o) => {
            o.spec.validate()?;
            &o.labels
        }
        SampleObject::Network(o) => {
            o.spec.validate()?;
            &o.labels
        }
    };
    validate_labels(labels).map_err(invalid)
}

/// What `expression` says of `given`, made in the project that is given with it; or of the object
/// `existing`, in its own project, made as it is or changed to `given`.
async fn tried<S>(
    st: &AppState,
    (org, project, existing): (&Name, Option<SampleProject>, Option<ExistingObject>),
    given: Option<Sample<S>>,
    (kind, expression): (ConstrainedKind, &str),
) -> Result<TestCustomConstraintResult, ApiError>
where
    S: Viewed<View: Default + Serialize> + DeserializeOwned,
{
    let given = given.as_ref().map(Seen::from);
    let input = if let Some(ExistingObject { project, name, .. }) = existing {
        let scope = in_project(org, &project);
        let found: Json<Object<S, IgnoredAny>> = of_kind(kind).0.get(st, &scope, &name).await?;
        let (tags, _) = tags_by_name(st, org, &scope).await?;
        let project = ProjectView {
            name: project.to_string(),
            tags,
        };
        match given {
            Some(given) => Input::update(&found.0, given, project),
            None => Input::create(&found.0, project),
        }
    } else {
        let (given, project) = given.zip(project).ok_or(TrialError::What)?;
        Input::create(given, project.into())
    };

    let turn = st.formulas.turn(org).await?;
    checked(&turn, org, (kind, expression)).await?;
    let answer = turn.try_out(kind, expression, &input).await;
    let mut answer = answer.map_err(|why| unanswered(org, why))?;
    let (result, reason) = match answer.results.pop() {
        Some(Evaluated::Failed(Failed { reason, at })) if reason != Reason::TooSlow => {
            (FormulaResult::NoAnswer, Some(at_character(why(reason), at)))
        }
        Some(said) if said.passes() => (FormulaResult::True, None),
        Some(Evaluated::Truth(_)) => (FormulaResult::False, None),
        // The time was over: another time there may be an answer.
        _ => return Err(ApiError::FormulasUnanswered),
    };
    Ok(TestCustomConstraintResult { result, reason })
}

/// Why a formula that can be kept has no answer.
fn why(reason: Reason) -> &'static str {
    match reason {
        Reason::MissingKey => "it reads a key that is not there: ask 'key' in the map first",
        Reason::Arithmetic => "it divides by zero, or a number is too large",
        Reason::TooComplex => "it has too much to go through",
        _ => "it cannot be run on this object",
    }
}

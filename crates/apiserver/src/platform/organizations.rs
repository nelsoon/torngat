//! Organizations as the operator makes, reads, lists and deletes them
//! (`/v1/platform/organizations`). What an organization is, and its own routes: [`crate::tenancy`].

use std::collections::BTreeMap;

use axum::extract::{Path, State};
use axum::{Extension, Json};
use serde::{Deserialize, Serialize};
use torngat_api::iam::Node;
use torngat_api::tenancy::{
    Organization, OrganizationSpec, OrganizationStatus, validate_organization_name,
};
use torngat_api::view::Deleted;
use torngat_api::{Name, Scope};
use torngat_store::{Condition, Key, Operation, StoreError, Transaction};
use uuid::Uuid;

use crate::auth::Authorized;
use crate::auth::proof::answered;
use crate::crud::{Input, Params, invalid, new_object, strict};
use crate::handlers::{ListQuery, ListResponse, body, in_own_task, name, query, store_key};
use crate::tenancy::delete::{DeleteTenancyQuery, delete};
use crate::tenancy::{
    Body, ORGANIZATIONS, created, find, list_shown, log_write, organization, path, taken,
    unreadable, write_of_new,
};
use crate::{ApiError, AppState};

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateOrganizationQuery {
    pub(crate) organization_id: String,
    pub(crate) request_id: Option<Uuid>,
}

/// What the request id of an organization's create was used for: what was asked, and the uid it
/// got. Written with the organization, and never after: the organization may change since.
///
/// At-rest format, version 1, JSON with no other field: `{"v":1,"org":"<name>","uid":"<uuid>",
/// "spec":{"display_name":"..","description":".."},"labels":{..}}`. A value of another version or
/// shape is refused.
#[derive(Debug, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CreateRequest {
    v: u32,
    org: Name,
    pub(crate) uid: Uuid,
    #[serde(deserialize_with = "strict")]
    spec: OrganizationSpec,
    labels: BTreeMap<String, String>,
}

impl CreateRequest {
    const VERSION: u32 = 1;

    /// Whether both ask for the same.
    fn asks_as(&self, other: &Self) -> bool {
        (&self.org, &self.spec, &self.labels) == (&other.org, &other.spec, &other.labels)
    }

    pub(crate) fn decode(value: &[u8]) -> Result<Self, &'static str> {
        // serde would read an array too, as the fields in their order.
        value
            .starts_with(b"{")
            .then(|| serde_json::from_slice::<Self>(value).ok())
            .flatten()
            .filter(|r| r.v == Self::VERSION && !r.uid.is_nil())
            .ok_or("a request record of another version, or that does not decode")
    }
}

/// The answer to `asked`, a create of the organization `of` whose request id is recorded at `key`:
/// the organization the first one made, as it is now. `None`: the id was not used.
async fn repeated(
    st: &AppState,
    key: &Key,
    of: &Node,
    asked: &CreateRequest,
) -> Result<Option<Json<Organization>>, ApiError> {
    let Some(v) = st.seam.get(key).await? else {
        return Ok(None);
    };
    let made = CreateRequest::decode(&v.value).map_err(|e| unreadable(key.as_str(), e))?;
    if !made.asks_as(asked) {
        return Err(invalid(
            "request_id was already used for a different request",
        ));
    }
    let found: Organization = find(st, of).await?;
    if found.metadata.uid != made.uid {
        return Err(ApiError::NotFound(path(of)));
    }
    Ok(Some(Json(found)))
}

pub async fn create_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    q: Params<CreateOrganizationQuery>,
    b: Body<Input<OrganizationSpec>>,
) -> Result<Json<Organization>, ApiError> {
    let q = query(q)?;
    let n = name("organization", &q.organization_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    in_own_task(async move { create_organization_as(&st, &by, n, input, q.request_id).await }).await
}

/// The rest of [`create_organization`], in a task of its own: a write is logged also when its
/// client goes away meanwhile. As the three other writes here.
pub(crate) async fn create_organization_as(
    st: &AppState,
    by: &Authorized,
    n: Name,
    input: Input<OrganizationSpec>,
    request_id: Option<Uuid>,
) -> Result<Json<Organization>, ApiError> {
    // Here and not in the route: whatever makes an organization comes through here (#553), but for
    // the platform's own, whose name is reserved (`ensure_platform_organization`).
    validate_organization_name(&n)?;
    let of = Node::Organization { org: n.clone() };
    let uid = Uuid::now_v7();
    let status = OrganizationStatus::default();
    let obj: Organization = new_object((Scope::Platform, n.clone(), uid), input, status)?;

    let (mut conditions, mut writes) = write_of_new(&of, &obj)?;
    // The record of the request id in the same write: there is no organization without it, nor it
    // without its organization. Organizations are the platform's, and so are these ids.
    let request = request_id
        .map(|id| {
            let id = id.hyphenated().to_string();
            let asked = CreateRequest {
                v: CreateRequest::VERSION,
                org: n,
                uid,
                spec: obj.spec.clone(),
                labels: obj.metadata.labels.clone(),
            };
            store_key("tenancy", &["requests", "organizations", &id]).map(|key| (key, asked))
        })
        .transpose()?;
    if let Some((key, asked)) = &request {
        conditions.push(Condition::Absent { key: key.clone() });
        writes.push(Operation::Put {
            key: key.clone(),
            value: serde_json::to_vec(asked)?,
        });
    }
    let done = answered(by.transact(Transaction::new(conditions, writes)).await)?;
    log_write(by.principal(), &of, uid, "created", &done);
    match done {
        Ok(revision) => Ok(created(st, obj, revision)),
        Err(StoreError::ConditionFailed { .. }) => {
            if let Some((key, asked)) = &request
                && let Some(made) = repeated(st, key, &of, asked).await?
            {
                return Ok(made);
            }
            Err(taken::<OrganizationSpec, OrganizationStatus>(st, &of).await?)
        }
        Err(e) => Err(e.into()),
    }
}

/// For the operator: the stored object.
pub async fn get_platform_organization(
    State(st): State<AppState>,
    Path(org): Path<String>,
) -> Result<Json<Organization>, ApiError> {
    find(&st, &organization(&org)?).await.map(Json)
}

pub async fn list_organizations(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<Organization>>, ApiError> {
    let of = |n: &Name| Node::Organization { org: n.clone() };
    list_shown(&st, &ORGANIZATIONS, &Scope::Platform, query(q)?, of).await
}

/// `DELETE` of an organization. Its name is never another's, so the uid is not required.
pub async fn delete_organization(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(org): Path<String>,
    q: Params<DeleteTenancyQuery>,
) -> Result<Json<Deleted>, ApiError> {
    let of = Node::from(&organization(&org)?);
    let q = query(q)?;
    let done = in_own_task(async move { delete(&st, &by, &of, q).await }).await;
    done.map(Json)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    const UID: &str = "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b";

    /// Version 1 of the request record, byte for byte. Added, never edited: a record stored by
    /// this release reads the same in every later one, or is refused.
    #[test]
    fn the_organization_request_record_known_answer() {
        let bytes = concat!(
            r#"{"v":1,"org":"acme","uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","#,
            r#""spec":{"display_name":"Acme Inc.","description":"since 1949"},"#,
            r#""labels":{"tier":"gold"}}"#
        );
        let record = CreateRequest {
            v: 1,
            org: Name::new("acme").unwrap(),
            uid: UID.parse().unwrap(),
            spec: OrganizationSpec {
                display_name: "Acme Inc.".into(),
                description: "since 1949".into(),
                web_session_seconds: None,
                cli_session_seconds: None,
            },
            labels: BTreeMap::from([("tier".into(), "gold".into())]),
        };
        assert_eq!(serde_json::to_string(&record).unwrap(), bytes);
        assert_eq!(CreateRequest::decode(bytes.as_bytes()), Ok(record));
    }

    #[test]
    fn a_request_record_of_another_version_is_refused() {
        let good = format!(r#"{{"v":1,"org":"acme","uid":"{UID}","spec":{{}},"labels":{{}}}}"#);
        assert!(CreateRequest::decode(good.as_bytes()).is_ok());
        let nil = Uuid::nil().to_string();
        let mut accepted = Vec::new();
        for (part, bad) in [
            (r#""v":1"#, r#""v":2"#),
            (r#""v":1,"#, ""),
            (r#""org":"acme","#, ""),
            ("acme", "../x"),
            (UID, nil.as_str()),
            (r#""uid":"0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b","#, ""),
            (r#","spec":{}"#, ""),
            (r#""spec":{}"#, r#""spec":null"#),
            (r#""spec":{}"#, r#""spec":{"more":1}"#),
            (r#","labels":{}"#, ""),
            (r#""labels":{}"#, r#""labels":null"#),
            (r#""labels":{}"#, r#""labels":{},"more":1"#),
            (good.as_str(), ""),
        ] {
            let bad = good.replace(part, bad);
            assert_ne!(bad, good, "{part}");
            if CreateRequest::decode(bad.as_bytes()).is_ok() {
                accepted.push(bad);
            }
        }
        let list = format!(r#"[1,"acme","{UID}",{{}},{{}}]"#);
        if CreateRequest::decode(list.as_bytes()).is_ok() {
            accepted.push(list);
        }
        assert_eq!(accepted, Vec::<String>::new());
    }
}

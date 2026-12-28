//! Networks of projects (tenant API). Host networks and provider networks: [`crate::platform`].

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::network::{Network, NetworkError, NetworkSpec, ProviderNetwork};
use torngat_api::view::{Empty, NetworkView};
use torngat_api::{Name, Scope};

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{Input, Kind, Params, any, invalid};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, decode, name, project_scope, query,
};
use crate::merge::Update;
use crate::{ApiError, AppState};

type Body<T> = Result<Json<T>, JsonRejection>;

pub(crate) const PROVIDER_NETWORKS: Kind = Kind {
    keyspace: "platform",
    segment: "providernetworks",
    path: "providerNetworks",
};
pub(crate) const NETWORKS: Kind = Kind {
    keyspace: "network",
    segment: "networks",
    path: "networks",
};

impl From<NetworkError> for ApiError {
    fn from(e: NetworkError) -> Self {
        invalid(e)
    }
}

pub(crate) async fn exists<
    S: serde::de::DeserializeOwned,
    St: serde::de::DeserializeOwned + Default,
>(
    st: &AppState,
    kind: &Kind,
    scope: &Scope,
    n: &Name,
) -> Result<Option<torngat_api::Object<S, St>>, ApiError> {
    match st.seam.get(&kind.key(scope, n)?).await? {
        Some(v) => {
            let o: torngat_api::Object<S, St> = decode(st, v)?;
            Ok(o.metadata.delete_time.is_none().then_some(o))
        }
        None => Ok(None),
    }
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateNetworkQuery {
    network_id: String,
}

pub async fn create_network(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<CreateNetworkQuery>,
    b: Body<Input<NetworkSpec>>,
) -> Result<Show<NetworkView>, ApiError> {
    let n = name("network", &query(q)?.network_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    match &input.spec {
        NetworkSpec::Provider { network } => {
            let pn: Option<ProviderNetwork> =
                exists(&st, &PROVIDER_NETWORKS, &Scope::Platform, network).await?;
            if !pn.is_some_and(|p| p.spec.tenants) {
                return Err(invalid(format!(
                    "there is no provider network {network} open to projects"
                )));
            }
        }
        // It goes out by an egress network: its own range would hide those addresses (the name
        // servers among them). Checked when it is made, as a router checks its subnets; an egress
        // network added later is not refused for networks that already exist.
        NetworkSpec::Private { cidr } => {
            let hides = |p: &ProviderNetwork| {
                p.spec.egress && p.metadata.delete_time.is_none() && p.spec.pool.cidr.overlaps(cidr)
            };
            if any(&st, &PROVIDER_NETWORKS.prefix(&Scope::Platform)?, hides).await? {
                return Err(invalid(
                    "the addresses overlap those of a provider network private networks go out by",
                ));
            }
        }
    }
    let made: Json<Network> = NETWORKS.create(&st, &authorized, n, input).await?;
    Ok(made.into())
}

pub async fn get_network(
    State(st): State<AppState>,
    Path((org, project, net)): Path<(String, String, String)>,
) -> Result<Show<NetworkView>, ApiError> {
    let of = project_scope(&org, &project)?;
    let found: Json<Network> = NETWORKS.get(&st, &of, &name("network", &net)?).await?;
    Ok(found.into())
}

pub async fn list_networks(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<NetworkView>>, ApiError> {
    let page: Json<ListResponse<Network>> =
        NETWORKS.list(&st, &authorized.scope_there()?, q).await?;
    Ok(page.into())
}

pub async fn update_network(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, net)): Path<(String, String, String)>,
    b: Body<Update<NetworkSpec>>,
) -> Result<Show<NetworkView>, ApiError> {
    let n = name("network", &net)?;
    let scope = project_scope(&org, &project)?;
    let check = async |old: Network, new: NetworkSpec| Ok(old.spec.validate_update(&new)?);
    NETWORKS
        .update::<NetworkView, _, _, _>(&st, &by, (&scope, &n), body(b)?, check)
        .await
        .map(Into::into)
}

pub async fn delete_network(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, net)): Path<(String, String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Empty>, ApiError> {
    let scope = project_scope(&org, &project)?;
    let n = name("network", &net)?;
    let cur = NETWORKS.find_for_delete(&st, &scope, &n, query(q)?).await?;
    let rev = cur.revision;
    let net: Network = decode(&st, cur)?;
    // An instance made after this read that lists it waits for it (its interface is not given
    // an address).
    let lists =
        |i: &torngat_api::compute::Instance| i.spec.interfaces.iter().any(|f| f.network == n);
    let used = !net.status.allocations.is_empty()
        || any(&st, &crate::handlers::instances_prefix(&scope)?, lists).await?;
    if used {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} is used by instances"
        )));
    }
    NETWORKS.delete(&by, &scope, &n, rev).await?;
    Ok(Show(Empty {}))
}

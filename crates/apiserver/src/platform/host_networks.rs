//! Host networks (operator API).

use axum::Json;
use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::Scope;
use torngat_api::network::{HostNetwork, HostNetworkSpec, HostNetworkStatus};
use torngat_api::view::Empty;
use uuid::Uuid;

use crate::auth::Authorized;
use crate::crud::{Input, Kind, Params, any, invalid};
use crate::handlers::{DeleteQuery, ListQuery, ListResponse, body, name, query};
use crate::merge::Update;
use crate::tenancy::Body;
use crate::{ApiError, AppState};

pub(crate) const HOST_NETWORKS: Kind = Kind {
    keyspace: "platform",
    segment: "hostnetworks",
    path: "hostNetworks",
};

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateHostNetworkQuery {
    host_network_id: String,
}

pub async fn create_host_network(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    q: Params<CreateHostNetworkQuery>,
    b: Body<Input<HostNetworkSpec>>,
) -> Result<Json<HostNetwork>, ApiError> {
    let n = name("host network", &query(q)?.host_network_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    let node = input.spec.node.clone();
    let spec = input.spec.clone();
    let same = |h: &HostNetwork| {
        h.spec.node == spec.node && h.spec.uplink == spec.uplink && h.spec.vlan == spec.vlan
    };
    if any(&st, &HOST_NETWORKS.prefix(&Scope::Platform)?, same).await? {
        return Err(ApiError::AlreadyExists(
            "a host network on this uplink and VLAN".into(),
        ));
    }
    // A node reaches a physnet by one uplink.
    let physnet = |h: &HostNetwork| {
        h.spec.node == spec.node && spec.physnet.is_some() && h.spec.physnet == spec.physnet
    };
    if any(&st, &HOST_NETWORKS.prefix(&Scope::Platform)?, physnet).await? {
        return Err(ApiError::AlreadyExists(
            "a host network of this node on this physnet".into(),
        ));
    }
    // On the node by its id, copied from its record, in a write conditioned on that record (#181).
    let status = |id| HostNetworkStatus {
        node_uid: Some(id),
        ..HostNetworkStatus::default()
    };
    let object = (Scope::Platform, n, Uuid::now_v7());
    HOST_NETWORKS
        .create_on_node(&st, &by, object, input, &node, status)
        .await
}

pub async fn get_host_network(
    State(st): State<AppState>,
    Path(h): Path<String>,
) -> Result<Json<HostNetwork>, ApiError> {
    HOST_NETWORKS
        .get(&st, &Scope::Platform, &name("host network", &h)?)
        .await
}

pub async fn list_host_networks(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<HostNetwork>>, ApiError> {
    HOST_NETWORKS.list(&st, &Scope::Platform, q).await
}

pub async fn update_host_network(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(h): Path<String>,
    b: Body<Update<HostNetworkSpec>>,
) -> Result<Json<HostNetwork>, ApiError> {
    let n = name("host network", &h)?;
    let check = async |old: HostNetwork, new: HostNetworkSpec| {
        new.validate()?;
        // Physnet too: a node reaches a physnet by one uplink, checked when it is made.
        if (
            &old.spec.node,
            &old.spec.uplink,
            old.spec.vlan,
            &old.spec.physnet,
        ) != (&new.node, &new.uplink, new.vlan, &new.physnet)
        {
            return Err(invalid("node, uplink, vlan and physnet cannot change"));
        }
        Ok(())
    };
    HOST_NETWORKS
        .update::<HostNetwork, _, _, _>(&st, &by, (&Scope::Platform, &n), body(b)?, check)
        .await
}

pub async fn delete_host_network(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path(h): Path<String>,
    q: Params<DeleteQuery>,
) -> Result<Json<Empty>, ApiError> {
    let n = name("host network", &h)?;
    let cur = HOST_NETWORKS
        .find_for_delete(&st, &Scope::Platform, &n, query(q)?)
        .await?;
    HOST_NETWORKS
        .delete(&by, &Scope::Platform, &n, cur.revision)
        .await?;
    Ok(Json(Empty {}))
}

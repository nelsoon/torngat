//! Host networks and provider networks (operator API), and networks of projects (tenant API).

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use serde::Deserialize;
use torngat_api::network::{
    HostNetwork, HostNetworkSpec, HostNetworkStatus, Network, NetworkError, NetworkSpec,
    ProviderNetwork, ProviderNetworkSpec,
};
use torngat_api::view::{Empty, NetworkView};
use torngat_api::{Name, Scope};
use torngat_seam::allocations::{self, Allocations};
use torngat_store::{Condition, Key, Operation, Prefix, StoreError, Transaction, Versioned};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::Authorized;
use crate::crud::{Input, Kind, Params, Update, any, invalid};
use crate::handlers::{
    DeleteQuery, ListQuery, ListResponse, body, decode, name, project_scope, query,
};
use crate::{ApiError, AppState};

type Body<T> = Result<Json<T>, JsonRejection>;

pub(crate) const HOST_NETWORKS: Kind = Kind {
    keyspace: "platform",
    segment: "hostnetworks",
    path: "hostNetworks",
};
const PROVIDER_NETWORKS: Kind = Kind {
    keyspace: "platform",
    segment: "providernetworks",
    path: "providerNetworks",
};
pub(crate) const NETWORKS: Kind = Kind {
    keyspace: "network",
    segment: "networks",
    path: "networks",
};

/// Every network of every project (`network/orgs`): not the whole keyspace, which holds the
/// provider networks' allocation records too.
fn all_networks() -> Result<Prefix, ApiError> {
    Prefix::new("network", ["orgs"]).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The allocation record of the provider network `n` ([`torngat_seam::allocations`]).
fn allocations_key(n: &Name) -> Result<Key, ApiError> {
    allocations::key(n).map_err(|e| ApiError::Internal(e.to_string()))
}

/// What a provider network shows in `status.allocations`: its record's, read beside it (#144
/// S2-4n), never what its stored object holds (addresses were kept there before). A record of
/// another uid is of a network deleted since: none. A record that cannot be read: none, and a
/// message that says so.
fn with_allocations(pn: &mut ProviderNetwork, record: Option<&Versioned>) {
    pn.status.allocations.clear();
    match record.map(|v| Allocations::decode(&v.value)) {
        Some(Ok(r)) => {
            if let Some(r) = r.of_network(pn.metadata.uid) {
                pn.status.allocations.clone_from(&r.allocations);
            }
        }
        None => {}
        Some(Err(_)) => {
            pn.status.message = Some("the addresses given on this network cannot be read".into());
        }
    }
}

impl From<NetworkError> for ApiError {
    fn from(e: NetworkError) -> Self {
        invalid(e)
    }
}

async fn exists<S: serde::de::DeserializeOwned, St: serde::de::DeserializeOwned + Default>(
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

// ---------- host networks ----------

#[derive(Debug, Deserialize)]
pub struct CreateHostNetworkQuery {
    host_network_id: String,
}

pub async fn create_host_network(
    State(st): State<AppState>,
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
        .create_on_node(&st, object, input, &node, status)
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
        .update(&st, &Scope::Platform, &n, body(b)?, check)
        .await
}

pub async fn delete_host_network(
    State(st): State<AppState>,
    Path(h): Path<String>,
    q: Params<DeleteQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let n = name("host network", &h)?;
    let cur = HOST_NETWORKS
        .find_for_delete(&st, &Scope::Platform, &n, query(q)?)
        .await?;
    HOST_NETWORKS
        .delete(&st, &Scope::Platform, &n, cur.revision)
        .await?;
    Ok(Json(serde_json::json!({})))
}

// ---------- provider networks ----------

#[derive(Debug, Deserialize)]
pub struct CreateProviderNetworkQuery {
    provider_network_id: String,
}

pub async fn create_provider_network(
    State(st): State<AppState>,
    q: Params<CreateProviderNetworkQuery>,
    b: Body<Input<ProviderNetworkSpec>>,
) -> Result<Json<ProviderNetwork>, ApiError> {
    let n = name("provider network", &query(q)?.provider_network_id)?;
    let input = body(b)?;
    input.spec.validate()?;
    // One segment, one table of addresses: two would give the same address twice.
    let spec = input.spec.clone();
    let overlaps = |p: &ProviderNetwork| {
        p.spec.physnet == spec.physnet
            && p.spec.vlan == spec.vlan
            && p.spec.pool.cidr.overlaps(&spec.pool.cidr)
    };
    if any(&st, &PROVIDER_NETWORKS.prefix(&Scope::Platform)?, overlaps).await? {
        return Err(ApiError::AlreadyExists(
            "a provider network on this physnet and VLAN with overlapping addresses".into(),
        ));
    }
    PROVIDER_NETWORKS
        .create(&st, None, n, Uuid::now_v7(), input)
        .await
}

pub async fn get_provider_network(
    State(st): State<AppState>,
    Path(p): Path<String>,
) -> Result<Json<ProviderNetwork>, ApiError> {
    let n = name("provider network", &p)?;
    let key = PROVIDER_NETWORKS.key(&Scope::Platform, &n)?;
    let rkey = allocations_key(&n)?;
    // The object and its record from one view.
    let (rows, _) = st
        .seam
        .read_prefixes(&[Prefix::from(&key), Prefix::from(&rkey)])
        .await?;
    let (mut obj, mut record) = (None, None);
    for (k, v) in rows {
        if k == key {
            obj = Some(v);
        } else if k == rkey {
            record = Some(v);
        }
    }
    let obj =
        obj.ok_or_else(|| ApiError::NotFound(PROVIDER_NETWORKS.full_name(&Scope::Platform, &n)))?;
    let mut pn: ProviderNetwork = decode(&st, obj)?;
    with_allocations(&mut pn, record.as_ref());
    Ok(Json(pn))
}

pub async fn list_provider_networks(
    State(st): State<AppState>,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<ProviderNetwork>>, ApiError> {
    let Json(mut page) = PROVIDER_NETWORKS.list(&st, &Scope::Platform, q).await?;
    // The page's objects read again with their records, from one view of every provider network
    // and record (two prefixes: one per item would pass the seam's limit), as `get` reads one; one
    // deleted since the page was read is left out.
    let prefixes = [
        PROVIDER_NETWORKS.prefix(&Scope::Platform)?,
        allocations::prefix().map_err(|e| ApiError::Internal(e.to_string()))?,
    ];
    let (rows, _) = st.seam.read_prefixes(&prefixes).await?;
    let mut rows: std::collections::BTreeMap<Key, Versioned> = rows.into_iter().collect();
    let mut items = Vec::new();
    for n in page.items.iter().map(|pn| &pn.metadata.name) {
        let Some(obj) = rows.remove(&PROVIDER_NETWORKS.key(&Scope::Platform, n)?) else {
            continue;
        };
        let mut pn: ProviderNetwork = decode(&st, obj)?;
        with_allocations(&mut pn, rows.get(&allocations_key(n)?));
        items.push(pn);
    }
    page.items = items;
    Ok(Json(page))
}

pub async fn update_provider_network(
    State(st): State<AppState>,
    Path(p): Path<String>,
    b: Body<Update<ProviderNetworkSpec>>,
) -> Result<Json<ProviderNetwork>, ApiError> {
    let n = name("provider network", &p)?;
    // Who may use it changes; where it is and its addresses do not.
    let check = async |old: ProviderNetwork, new: ProviderNetworkSpec| {
        new.validate()?;
        if (&old.spec.physnet, old.spec.vlan, &old.spec.pool) != (&new.physnet, new.vlan, &new.pool)
        {
            return Err(invalid("physnet, vlan and pool cannot change"));
        }
        Ok(())
    };
    let Json(mut pn) = PROVIDER_NETWORKS
        .update(&st, &Scope::Platform, &n, body(b)?, check)
        .await?;
    let record = st.seam.get(&allocations_key(&n)?).await?;
    with_allocations(&mut pn, record.as_ref());
    Ok(Json(pn))
}

pub async fn delete_provider_network(
    State(st): State<AppState>,
    Path(p): Path<String>,
    q: Params<DeleteQuery>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let n = name("provider network", &p)?;
    let cur = PROVIDER_NETWORKS
        .find_for_delete(&st, &Scope::Platform, &n, query(q)?)
        .await?;
    let record = st.seam.get(&allocations_key(&n)?).await?;
    delete_provider_network_read(&st, &n, cur, record).await
}

/// Deletes the provider network `n` as read (`cur`), with its allocation record as read
/// (`record`, `None`: absent): refused while the record holds an address, or cannot be read, or
/// a project's network names it. One transaction removes both, on the conditions that each is
/// still as read: an address given after these reads changes the record (and one given after the
/// delete finds no provider network at the revision its pass read), so a delete and an allocation
/// exclude each other in both orders. A test gives it readings older than a write made since.
async fn delete_provider_network_read(
    st: &AppState,
    n: &Name,
    cur: Versioned,
    record: Option<Versioned>,
) -> Result<Json<serde_json::Value>, ApiError> {
    let rev = cur.revision;
    let pn: ProviderNetwork = decode(st, cur)?;
    // A record of another uid is of a network deleted since: it goes with this one.
    let in_use = match record.as_ref().map(|v| Allocations::decode(&v.value)) {
        Some(Ok(r)) => r
            .of_network(pn.metadata.uid)
            .map_or(0, |r| r.allocations.len()),
        None => 0,
        Some(Err(_)) => {
            return Err(ApiError::FailedPrecondition(format!(
                "the addresses given on {n} cannot be read"
            )));
        }
    };
    if in_use > 0 {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} has {in_use} addresses in use"
        )));
    }
    let names =
        |net: &Network| matches!(&net.spec, NetworkSpec::Provider { network } if network == n);
    if any(st, &all_networks()?, names).await? {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} is used by networks of projects"
        )));
    }
    let key = PROVIDER_NETWORKS.key(&Scope::Platform, n)?;
    let rkey = allocations_key(n)?;
    let txn = Transaction::new(
        vec![
            Condition::Revision {
                key: key.clone(),
                revision: rev,
            },
            allocations::as_read(&rkey, record.as_ref()),
        ],
        vec![Operation::Delete { key }, Operation::Delete { key: rkey }],
    );
    match st.seam.transact(txn).await {
        Ok(_) => Ok(Json(serde_json::json!({}))),
        Err(StoreError::ConditionFailed { failed })
            if failed
                .iter()
                .any(|f| f.position == 0 && f.current.is_none()) =>
        {
            Err(ApiError::NotFound(
                PROVIDER_NETWORKS.full_name(&Scope::Platform, n),
            ))
        }
        Err(StoreError::ConditionFailed { .. }) => Err(ApiError::Aborted(format!(
            "{n} or its addresses changed meanwhile; re-read it and retry"
        ))),
        Err(e) => Err(e.into()),
    }
}

// ---------- networks of projects ----------

#[derive(Debug, Deserialize)]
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
    let within = Some(authorized.within()?);
    let made = NETWORKS.create(&st, within, n, Uuid::now_v7(), input);
    let made: Json<Network> = made.await?;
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
    let page: Json<ListResponse<Network>> = NETWORKS.list(&st, authorized.there()?, q).await?;
    Ok(page.into())
}

pub async fn update_network(
    State(st): State<AppState>,
    Path((org, project, net)): Path<(String, String, String)>,
    b: Body<Update<NetworkSpec>>,
) -> Result<Show<NetworkView>, ApiError> {
    let n = name("network", &net)?;
    let check = async |old: Network, new: NetworkSpec| Ok(old.spec.validate_update(&new)?);
    NETWORKS
        .update(&st, &project_scope(&org, &project)?, &n, body(b)?, check)
        .await
        .map(Into::into)
}

pub async fn delete_network(
    State(st): State<AppState>,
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
    NETWORKS.delete(&st, &scope, &n, rev).await?;
    Ok(Show(Empty {}))
}

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
    use serde_json::json;
    use torngat_store::Precondition;

    use super::*;

    /// #144 S2-4n: a delete of a provider network and an address given on it exclude each other
    /// in both orders. A delete made from readings older than an address given since (its record
    /// changed) is refused and deletes nothing. An address given as the interface pass gives it,
    /// on the condition that the provider network is as the pass read it before the delete, is
    /// refused and makes no record.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_delete_and_an_allocation_exclude_each_other() {
        let dir = tempfile::TempDir::new().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let n = Name::new("public").unwrap();
        let pkey = PROVIDER_NETWORKS.key(&Scope::Platform, &n).unwrap();
        let rkey = allocations_key(&n).unwrap();
        let uid = Uuid::now_v7();
        let object = json!({
            "metadata": {"name": "public", "scope": Scope::Platform, "uid": uid, "generation": 1},
            "spec": {"physnet": "physnet1", "tenants": true,
                     "pool": {"scope": "external", "cidr": "203.0.113.0/24",
                              "gateway": "203.0.113.1", "first": "203.0.113.10",
                              "last": "203.0.113.20"}},
        });
        let record = |entries: serde_json::Value| {
            serde_json::to_vec(&json!({"v": 1, "network_uid": uid, "allocations": entries}))
                .unwrap()
        };
        st.seam
            .put(
                pkey.clone(),
                serde_json::to_vec(&object).unwrap(),
                Precondition::None,
            )
            .await
            .unwrap();

        // The delete reads the network and no record; an address is given after.
        let cur = st.seam.get(&pkey).await.unwrap().unwrap();
        st.seam
            .put(
                rkey.clone(),
                record(json!({"203.0.113.10": Uuid::now_v7()})),
                Precondition::Absent,
            )
            .await
            .unwrap();
        let refused = delete_provider_network_read(&st, &n, cur, None).await;
        assert!(matches!(refused, Err(ApiError::Aborted(_))), "{refused:?}");
        assert!(st.seam.get(&pkey).await.unwrap().is_some());
        assert!(st.seam.get(&rkey).await.unwrap().is_some());

        // The address freed, the delete goes through and takes the record with it; then an
        // address given from a pass's reading made before the delete finds no network.
        st.seam
            .put(rkey.clone(), record(json!({})), Precondition::None)
            .await
            .unwrap();
        let cur = st.seam.get(&pkey).await.unwrap().unwrap();
        let read = cur.revision;
        let empty = st.seam.get(&rkey).await.unwrap();
        let Json(done) = delete_provider_network_read(&st, &n, cur, empty)
            .await
            .unwrap();
        assert_eq!(done, json!({}));
        assert!(st.seam.get(&pkey).await.unwrap().is_none());
        assert!(st.seam.get(&rkey).await.unwrap().is_none());
        let given = Transaction::new(
            vec![
                Condition::Revision {
                    key: pkey.clone(),
                    revision: read,
                },
                Condition::Absent { key: rkey.clone() },
            ],
            vec![Operation::Put {
                key: rkey.clone(),
                value: record(json!({"203.0.113.10": Uuid::now_v7()})),
            }],
        );
        let e = st.seam.transact(given).await.unwrap_err();
        assert!(
            matches!(&e, StoreError::ConditionFailed { failed } if failed.iter().any(|f| f.position == 0)),
            "{e:?}"
        );
        assert!(st.seam.get(&rkey).await.unwrap().is_none());
        store.shutdown().await.unwrap();
    }
}

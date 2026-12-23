//! Where instances, volumes and images are: for the operator, the stored objects of every project
//! and of the platform, whole. A tenant's routes answer views, which say nothing of it
//! ([`crate::answer`]).

use std::sync::{Mutex, PoisonError};

use axum::Json;
use axum::extract::State;
use serde::Deserialize;
use serde::de::DeserializeOwned;
use torngat_api::compute::Instance;
use torngat_api::image::Image;
use torngat_api::storage::{StoragePool, Volume};
use torngat_api::{Name, Object, Scope};
use torngat_store::{Key, Prefix};
use uuid::Uuid;

use crate::crud::{Kind, Params, any, invalid};
use crate::handlers::{
    DEFAULT_PAGE, ListResponse, MAX_PAGE, decode, name, node_uid, project_scope, query, shown,
};
use crate::images::IMAGES;
use crate::storage::{POOLS, VOLUMES};
use crate::{ApiError, AppState};

const INSTANCES: Kind = Kind {
    keyspace: "compute",
    segment: "instances",
    path: "instances",
};

/// Which objects, and which page of them.
#[derive(Debug, Deserialize)]
pub struct PlacementQuery {
    page_size: Option<usize>,
    /// The key of the last object before the page, without its keyspace: its name alone does not
    /// say its project.
    page_token: Option<String>,
    org: Option<String>,
    /// Of `org`.
    project: Option<String>,
    name: Option<String>,
    uid: Option<Uuid>,
    node: Option<String>,
    /// Of volumes only.
    pool: Option<String>,
}

/// The node that is asked for, by its id (#181): what names an earlier node of the same name is not
/// on it. Of a name that no node has, nothing is.
struct On(Option<Uuid>);

impl On {
    async fn asked(st: &AppState, q: &PlacementQuery) -> Result<Option<Self>, ApiError> {
        match filter("node", q.node.as_ref())? {
            Some(node) => Ok(Some(Self(node_uid(st, &node).await?))),
            None => Ok(None),
        }
    }

    /// [`On::asked`] for a kind that has no pool.
    async fn asked_alone(st: &AppState, q: &PlacementQuery) -> Result<Option<Self>, ApiError> {
        if q.pool.is_some() {
            return Err(invalid("pool: only volumes are listed by pool"));
        }
        Self::asked(st, q).await
    }

    fn is(&self, node_uid: Option<Uuid>) -> bool {
        self.0.is_some() && self.0 == node_uid
    }
}

fn filter(kind: &str, value: Option<&String>) -> Result<Option<Name>, ApiError> {
    value.map(|v| name(kind, v)).transpose()
}

/// Whether `found` is what is asked for, if something is.
fn is<T: PartialEq>(asked: Option<&T>, found: Option<&T>) -> bool {
    asked.is_none() || asked == found
}

/// One page of the objects of `kind` that `q` asks for and `there` takes, in the order of their
/// keys. It reads on until the page is full: a page that is not is the last.
async fn list<S, So>(
    st: &AppState,
    kind: &Kind,
    q: &PlacementQuery,
    there: impl Fn(&Object<S, So>) -> bool,
) -> Result<Json<ListResponse<Object<S, So>>>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
{
    let prefix = match (&q.org, &q.project) {
        (None, None) => kind.all(),
        (None, Some(_)) => Err(invalid("project: give its org too")),
        (Some(org), None) => {
            let org = name("organization", org)?;
            Prefix::new(kind.keyspace, ["orgs", org.as_str()])
                .map_err(|e| ApiError::Internal(e.to_string()))
        }
        (Some(org), Some(project)) => kind.prefix(&project_scope(org, project)?),
    }?;
    let named = filter(kind.segment, q.name.as_ref())?;
    let size = q.page_size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let key_of = |token: &String| {
        let key = Key::new(kind.keyspace, token.split('/')).ok();
        key.filter(|k| k.has_prefix(&prefix))
            .ok_or_else(|| invalid("invalid page_token"))
    };
    let mut after = q.page_token.as_ref().map(key_of).transpose()?;
    // Small pages of a filter that takes little are not read in small steps.
    let chunk = size.max(DEFAULT_PAGE);
    let mut items = Vec::new();
    let mut more = true;
    while more && items.len() < size {
        let rows = st.seam.list(&prefix, after.as_ref(), chunk).await?;
        more = rows.len() == chunk;
        for (key, v) in rows {
            if items.len() == size {
                more = true;
                break;
            }
            let object: Object<S, So> = decode(st, v)?;
            let meta = &object.metadata;
            if is(named.as_ref(), Some(&meta.name))
                && is(q.uid.as_ref(), Some(&meta.uid))
                && there(&object)
            {
                items.push(object);
            }
            after = Some(key);
        }
    }
    let last = after.filter(|_| more);
    let next_page_token = last.and_then(|k| Some(k.as_str().split_once('/')?.1.to_owned()));
    Ok(Json(ListResponse {
        items,
        next_page_token,
    }))
}

pub async fn list_instances(
    State(st): State<AppState>,
    q: Params<PlacementQuery>,
) -> Result<Json<ListResponse<Instance>>, ApiError> {
    let q = query(q)?;
    let node = On::asked_alone(&st, &q).await?;
    let on = |i: &Instance| node.as_ref().is_none_or(|n| n.is(i.status.node_uid));
    let Json(mut page) = list(&st, &INSTANCES, &q, on).await?;
    page.items = page.items.into_iter().map(shown).collect();
    Ok(Json(page))
}

pub async fn list_images(
    State(st): State<AppState>,
    q: Params<PlacementQuery>,
) -> Result<Json<ListResponse<Image>>, ApiError> {
    let q = query(q)?;
    let node = On::asked_alone(&st, &q).await?;
    let on = |i: &Image| node.as_ref().is_none_or(|n| n.is(i.status.node_uid));
    list(&st, &IMAGES, &q, on).await
}

/// A volume is on the node of its pool.
pub async fn list_volumes(
    State(st): State<AppState>,
    q: Params<PlacementQuery>,
) -> Result<Json<ListResponse<Volume>>, ApiError> {
    let q = query(q)?;
    let pool = filter("storage pool", q.pool.as_ref())?;
    let pools = match On::asked(&st, &q).await? {
        Some(node) => Some(pools_of(&st, &node).await?),
        None => None,
    };
    let there = |v: &Volume| {
        let at = v.status.pool.as_ref();
        let on_node = |pools: &Vec<Uuid>| at.is_some_and(|p| pools.contains(&p.uid));
        is(pool.as_ref(), at.map(|p| &p.name)) && pools.as_ref().is_none_or(on_node)
    };
    list(&st, &VOLUMES, &q, there).await
}

/// The uids of the storage pools that are on `node`.
async fn pools_of(st: &AppState, node: &On) -> Result<Vec<Uuid>, ApiError> {
    let found = Mutex::new(Vec::new());
    any(st, &POOLS.prefix(&Scope::Platform)?, |p: &StoragePool| {
        if node.is(p.status.node_uid) {
            let mut found = found.lock().unwrap_or_else(PoisonError::into_inner);
            found.push(p.metadata.uid);
        }
        false
    })
    .await?;
    Ok(found.into_inner().unwrap_or_else(PoisonError::into_inner))
}

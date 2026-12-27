//! Where instances, volumes and images are: for the operator, of every project and of the platform.
//! They are answered as a type of their own ([`torngat_api::placement`]), with nothing of what a
//! customer wrote in them but the names.

use std::sync::{Mutex, PoisonError};

use axum::Json;
use axum::extract::State;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use torngat_api::compute::Instance;
use torngat_api::image::Image;
use torngat_api::placement::{PlacedImage, PlacedInstance, PlacedVolume};
use torngat_api::storage::{StoragePool, Volume};
use torngat_api::{Name, Object, Scope};
use torngat_store::Prefix;
use uuid::Uuid;

use crate::crud::{Kind, Params, any, invalid};
use crate::handlers::{
    INSTANCES, ListResponse, decode, key_of_token, name, node_uid, project_scope, query, shown,
    token_of,
};
use crate::images::IMAGES;
use crate::pages::{self, MAX_PAGE, Page};
use crate::platform::pools::POOLS;
use crate::storage::VOLUMES;
use crate::{ApiError, AppState};

/// How many stored objects a request with a filter reads: at a time, and before it answers what it
/// has, with a token to go on from there.
#[derive(Clone, Copy)]
struct Reads {
    chunk: usize,
    most: usize,
    /// Of keys and values. The read that reaches it is the last, so a request reads
    /// [`pages::PAGE_BYTES`] more at most, or one larger object.
    bytes: usize,
}

const READS: Reads = Reads {
    chunk: MAX_PAGE,
    most: 10_000,
    bytes: 64 << 20,
};

/// Which objects, and which page of them.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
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

impl PlacementQuery {
    /// Whether it asks for some only of the objects it reads.
    fn filters(&self) -> bool {
        self.name.is_some() || self.uid.is_some() || self.node.is_some() || self.pool.is_some()
    }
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

    /// No node has the name that is asked for.
    fn is_nowhere(&self) -> bool {
        self.0.is_none()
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
/// keys, each as `placed` makes it. Without a `there` nothing can be, and nothing is read. It reads
/// on until the page is full or `reads` is spent: a page that is not full, or is empty, is the
/// last only when it has no token.
async fn list<S, So, P>(
    st: &AppState,
    kind: &Kind,
    q: &PlacementQuery,
    there: Option<impl Fn(&Object<S, So>) -> bool>,
    placed: impl Fn(Object<S, So>) -> P,
    reads: Reads,
) -> Result<Json<ListResponse<P>>, ApiError>
where
    S: DeserializeOwned,
    So: DeserializeOwned + Default,
    P: Serialize,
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
    let token = q.page_token.as_deref();
    let mut after = token.map(|t| key_of_token(&prefix, t)).transpose()?;
    // Small pages of a filter that takes little are not read in small steps.
    let chunk = if q.filters() {
        reads.chunk
    } else {
        pages::size(q.page_size)
    };
    let mut page = Page::new(q.page_size);
    let (mut read, mut bytes) = (0, 0);
    let mut more = there.is_some();
    'full: while more && !page.has_all_it_asked() && read < reads.most && bytes < reads.bytes {
        let found = pages::rows(st, &prefix, after.as_ref(), chunk).await?;
        read += found.rows.len();
        let sizes = found.rows.iter();
        bytes += sizes
            .map(|(k, v)| k.as_str().len() + v.value.len())
            .sum::<usize>();
        more = found.more;
        for (key, v) in found.rows {
            let object: Object<S, So> = decode(st, v)?;
            let meta = &object.metadata;
            if is(named.as_ref(), Some(&meta.name))
                && is(q.uid.as_ref(), Some(&meta.uid))
                && there.as_ref().is_some_and(|there| there(&object))
                && !page.push(token_of(&key), placed(object))
            {
                break 'full;
            }
            after = Some(key);
        }
    }
    let next = after.filter(|_| more).as_ref().map(token_of);
    Ok(Json(page.end(next)))
}

pub async fn list_instances(
    State(st): State<AppState>,
    q: Params<PlacementQuery>,
) -> Result<Json<ListResponse<PlacedInstance>>, ApiError> {
    let q = query(q)?;
    let node = On::asked_alone(&st, &q).await?;
    let nowhere = node.as_ref().is_some_and(On::is_nowhere);
    let on = |i: &Instance| node.as_ref().is_none_or(|n| n.is(i.status.node_uid));
    let placed = |i| shown(i).into();
    list(&st, &INSTANCES, &q, (!nowhere).then_some(on), placed, READS).await
}

pub async fn list_images(
    State(st): State<AppState>,
    q: Params<PlacementQuery>,
) -> Result<Json<ListResponse<PlacedImage>>, ApiError> {
    let q = query(q)?;
    let node = On::asked_alone(&st, &q).await?;
    let nowhere = node.as_ref().is_some_and(On::is_nowhere);
    let on = |i: &Image| node.as_ref().is_none_or(|n| n.is(i.status.node_uid));
    list(
        &st,
        &IMAGES,
        &q,
        (!nowhere).then_some(on),
        Into::into,
        READS,
    )
    .await
}

/// A volume is on the node of its pool.
pub async fn list_volumes(
    State(st): State<AppState>,
    q: Params<PlacementQuery>,
) -> Result<Json<ListResponse<PlacedVolume>>, ApiError> {
    let q = query(q)?;
    let pool = filter("storage pool", q.pool.as_ref())?;
    let pools = match On::asked(&st, &q).await? {
        Some(node) if node.is_nowhere() => Some(Vec::new()),
        Some(node) => Some(pools_of(&st, &node).await?),
        None => None,
    };
    let nowhere = pools.as_ref().is_some_and(Vec::is_empty);
    let there = |v: &Volume| {
        let at = v.status.pool.as_ref();
        let on_node = |pools: &Vec<Uuid>| at.is_some_and(|p| pools.contains(&p.uid));
        is(pool.as_ref(), at.map(|p| &p.name)) && pools.as_ref().is_none_or(on_node)
    };
    list(
        &st,
        &VOLUMES,
        &q,
        (!nowhere).then_some(there),
        Into::into,
        READS,
    )
    .await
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

#[cfg(all(test, feature = "test-util"))]
mod tests {
    #![allow(clippy::unwrap_used)]
    use serde_json::json;
    use torngat_store::{Key, Precondition};

    use super::*;

    const THERE: usize = 23;

    /// A page of `size` of the volumes named `name`, or of none that can be; it reads four at a
    /// time, and at most eight.
    async fn page(
        st: &AppState,
        name: &str,
        size: usize,
        token: Option<String>,
        nowhere: bool,
    ) -> ListResponse<PlacedVolume> {
        let reads = Reads {
            chunk: 4,
            most: 8,
            bytes: usize::MAX,
        };
        page_within(st, name, size, token, nowhere, reads).await
    }

    async fn page_within(
        st: &AppState,
        name: &str,
        size: usize,
        token: Option<String>,
        nowhere: bool,
        reads: Reads,
    ) -> ListResponse<PlacedVolume> {
        let q = json!({"name": name, "page_size": size, "page_token": token});
        let q = serde_json::from_value(q).unwrap();
        let there = (!nowhere).then_some(|_: &Volume| true);
        let page = list(st, &VOLUMES, &q, there, Into::into, reads).await;
        page.unwrap().0
    }

    /// A request reads no more than its bound, however little its filter takes: it answers what it
    /// has, which can be nothing, and the token to go on. The pages end, and give every object
    /// once. When nothing can be there, the first answer is the last.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_filter_that_takes_little_answers_short_pages() {
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let mut there = Vec::new();
        for i in 0..THERE {
            let name = match i {
                22 => "rare",
                i if i % 2 == 0 => "often",
                _ => "other",
            };
            let (project, uid) = (format!("p{i:02}"), Uuid::from_u128(i as u128 + 1));
            let volume = json!({
                "metadata": {"name": name, "uid": uid,
                    "scope": {"kind": "project", "org": "acme", "project": project}},
                "spec": {"volume_type": "fast", "size_gib": 1},
            });
            let key = ["orgs", "acme", "projects", &project, "volumes", name];
            let key = Key::new("storage", key).unwrap();
            let value = serde_json::to_vec(&volume).unwrap();
            st.seam.put(key, value, Precondition::None).await.unwrap();
            there.push((name, uid));
        }
        for name in ["rare", "often", "none"] {
            let named = there.iter().filter(|(n, _)| *n == name);
            let want: Vec<_> = named.map(|(_, uid)| *uid).collect();
            for size in [1, 2, 3, 100] {
                let (mut found, mut token, mut pages) = (Vec::new(), None, 0);
                loop {
                    let page = page(&st, name, size, token, false).await;
                    assert!(page.items.len() <= size);
                    found.extend(page.items.iter().map(|v| v.uid));
                    pages += 1;
                    token = page.next_page_token;
                    if token.is_none() {
                        break;
                    }
                    assert!(pages < THERE, "{name} by {size}: it never ends");
                }
                assert_eq!(found, want, "{name} by {size}");
                assert!(
                    pages >= THERE.div_ceil(8),
                    "{name} by {size}: {pages} pages"
                );
            }
        }
        let first = page(&st, "rare", 100, None, false).await;
        assert!(first.items.is_empty() && first.next_page_token.is_some());
        let first = page(&st, "often", 100, None, true).await;
        assert!(first.items.is_empty() && first.next_page_token.is_none());
        store.shutdown().await.unwrap();
    }

    /// A request whose filter takes nothing ends its look at its bound of bytes too, with the token to
    /// go on: large objects are not all read for one answer.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_look_ends_at_its_bytes() {
        assert_eq!(READS.bytes, 64 << 20);
        let dir = tempfile::tempdir().unwrap();
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let mut row = 0;
        for i in 0..5 {
            let name = format!("v{i}");
            let volume = json!({
                "metadata": {"name": name, "uid": Uuid::from_u128(i + 1),
                    "scope": {"kind": "project", "org": "acme", "project": "web"}},
                "spec": {"volume_type": "fast", "size_gib": 1},
            });
            let key = ["orgs", "acme", "projects", "web", "volumes", &name];
            let key = Key::new("storage", key).unwrap();
            let value = serde_json::to_vec(&volume).unwrap();
            // All of one size.
            row = key.as_str().len() + value.len();
            st.seam.put(key, value, Precondition::None).await.unwrap();
        }
        // The read that reaches the bound is the last.
        for (bytes, want) in [
            (2 * row, &["v1", "v3"][..]),
            (2 * row + 1, &["v2"]),
            (usize::MAX, &[]),
        ] {
            let (mut tokens, mut token) = (Vec::new(), None);
            loop {
                let reads = Reads {
                    chunk: 1,
                    most: 100,
                    bytes,
                };
                let page = page_within(&st, "none", 100, token, false, reads).await;
                assert!(page.items.is_empty());
                token = page.next_page_token;
                let Some(token) = &token else { break };
                assert!(tokens.len() < 5, "it never ends");
                tokens.push(token.rsplit('/').next().unwrap().to_owned());
            }
            assert_eq!(tokens, want, "{bytes} bytes");
        }
        store.shutdown().await.unwrap();
    }
}

//! Platform settings (`/v1/platform/settings/...`). Platform admin only.

use axum::Json;
use axum::extract::State;
use axum::extract::rejection::JsonRejection;
use torngat_api::Etag;
use torngat_api::settings::{
    BootSettings, ImageSettings, LevelHold, LevelSettings, NewNodes, NewNodesSettings, NodeStreams,
    NodeStreamsSettings, NodeWrites, NodeWritesSettings, StreamsFrom, TpmSettings,
};
use torngat_members::level::{self, LevelError, Stored};
use torngat_pki::{BOOT_POLICY_KEY, BOOT_POLICY_VERSION, BootPolicy, TPM_POLICY_KEY, TpmPolicy};
use torngat_seam::Unbuilt;
use torngat_store::{Key, Precondition, StoreError};

use crate::handlers::body;
use crate::revision::{etag, etag_position};
use crate::{ApiError, AppState};

fn tpm_key() -> Result<Key, ApiError> {
    Key::new(TPM_POLICY_KEY.0, TPM_POLICY_KEY.1).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The cluster's node key policy; a missing record means the secure default (required).
pub(crate) async fn tpm_policy(st: &AppState) -> Result<TpmPolicy, ApiError> {
    Ok(match st.seam.get(&tpm_key()?).await? {
        Some(v) => serde_json::from_slice(&v.value)?,
        None => TpmPolicy::default(),
    })
}

pub async fn get_tpm(State(st): State<AppState>) -> Result<Json<TpmSettings>, ApiError> {
    Ok(Json(TpmSettings {
        required: tpm_policy(&st).await?.required,
    }))
}

pub async fn put_tpm(
    State(st): State<AppState>,
    b: Result<Json<TpmSettings>, JsonRejection>,
) -> Result<Json<TpmSettings>, ApiError> {
    let req = body(b)?;
    let policy = TpmPolicy {
        required: req.required,
    };
    st.seam
        .put(tpm_key()?, serde_json::to_vec(&policy)?, Precondition::None)
        .await?;
    if req.required {
        tracing::info!("TPM policy changed: TPM required");
    } else {
        tracing::warn!("TPM requirement disabled: file-key nodes may join");
    }
    Ok(Json(req))
}

fn boot_key() -> Result<Key, ApiError> {
    Key::new(BOOT_POLICY_KEY.0, BOOT_POLICY_KEY.1).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The cluster's boot policy and the etag of its record (that of revision 0: no record yet). A
/// missing record means as required as TPMs are, nothing accepted (`BootPolicy::missing`).
async fn boot_policy(st: &AppState) -> Result<(BootPolicy, Etag), ApiError> {
    match st.seam.get(&boot_key()?).await? {
        Some(v) => Ok((
            BootPolicy::decode(&v.value).map_err(ApiError::Internal)?,
            etag(st.cluster, v.revision),
        )),
        None => Ok((
            BootPolicy::missing(&tpm_policy(st).await?),
            etag(st.cluster, 0),
        )),
    }
}

fn boot_settings(p: BootPolicy, etag: Etag) -> BootSettings {
    BootSettings {
        required: p.required,
        pk: p.pk.into_iter().collect(),
        kek: p.kek.into_iter().collect(),
        db: p.db.into_iter().collect(),
        boot: p.boot.into_iter().collect(),
        etag: Some(etag),
    }
}

pub async fn get_boot(State(st): State<AppState>) -> Result<Json<BootSettings>, ApiError> {
    let (policy, etag) = boot_policy(&st).await?;
    Ok(Json(boot_settings(policy, etag)))
}

/// The write's precondition for a setting's `etag` as `GET` gave it: the record at that revision,
/// or none yet for that of revision 0. Without one, unconditional.
fn precondition(st: &AppState, etag: Option<&Etag>) -> Result<Precondition, ApiError> {
    Ok(match etag {
        None => Precondition::None,
        Some(e) => match etag_position(st.cluster, e)? {
            0 => Precondition::Absent,
            rev => Precondition::Revision(rev),
        },
    })
}

/// Replaces the setting. With an `etag` (as `GET` gives it), only if the setting has not changed
/// since (that of revision 0: only if there is no record yet), otherwise `409`: a read, change
/// and write (`torngat boot add-signer`) loses no change made meanwhile. Without one,
/// unconditionally.
pub async fn put_boot(
    State(st): State<AppState>,
    b: Result<Json<BootSettings>, JsonRejection>,
) -> Result<Json<BootSettings>, ApiError> {
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    let precondition = precondition(&st, req.etag.as_ref())?;
    let policy = BootPolicy {
        version: BOOT_POLICY_VERSION,
        required: req.required,
        pk: req.pk.into_iter().collect(),
        kek: req.kek.into_iter().collect(),
        db: req.db.into_iter().collect(),
        boot: req.boot.into_iter().collect(),
    };
    let rev = st
        .seam
        .put(boot_key()?, serde_json::to_vec(&policy)?, precondition)
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { .. } => {
                ApiError::Aborted("the boot setting changed; read it again and retry".into())
            }
            e => e.into(),
        })?;
    tracing::info!(
        required = policy.required,
        pk = policy.pk.len(),
        kek = policy.kek.len(),
        db = policy.db.len(),
        boot = policy.boot.len(),
        "boot policy changed"
    );
    Ok(Json(boot_settings(policy, etag(st.cluster, rev))))
}

/// Where nodes take their `Sync` stream (#144 7d), as the controllers' node index reads it
/// (`torngat_controller::keys::node_streams`; this crate does not depend on the controller's, so
/// the key is named here too, and a test on each side pins it).
fn node_streams_key() -> Result<Key, ApiError> {
    Key::new("platform", ["settings", "nodestreams"]).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The setting and the etag of its record (that of revision 0: no record yet, which reads
/// `leader`). A stored value that does not decode is an error, never read as a value.
async fn node_streams(st: &AppState) -> Result<NodeStreamsSettings, ApiError> {
    let (streams, etag) = match st.seam.get(&node_streams_key()?).await? {
        Some(v) => (
            NodeStreams::decode(&v.value)
                .map_err(|e| {
                    ApiError::Internal(format!(
                        "the stored node streams setting is unreadable: {e}"
                    ))
                })?
                .streams,
            etag(st.cluster, v.revision),
        ),
        None => (StreamsFrom::Leader, etag(st.cluster, 0)),
    };
    Ok(NodeStreamsSettings {
        streams,
        etag: Some(etag),
    })
}

pub async fn get_node_streams(
    State(st): State<AppState>,
) -> Result<Json<NodeStreamsSettings>, ApiError> {
    Ok(Json(node_streams(&st).await?))
}

/// Replaces the setting, stored as the versioned record the controllers read ([`NodeStreams`]).
/// Only its form is checked: not the cluster level (Q151 a). With an `etag` (as `GET` gives it),
/// only if the setting has not changed since, otherwise `409`; without one, unconditionally (it
/// also replaces a stored value that does not decode).
pub async fn put_node_streams(
    State(st): State<AppState>,
    b: Result<Json<NodeStreamsSettings>, JsonRejection>,
) -> Result<Json<NodeStreamsSettings>, ApiError> {
    let req = body(b)?;
    let precondition = precondition(&st, req.etag.as_ref())?;
    let rev = st
        .seam
        .put(
            node_streams_key()?,
            serde_json::to_vec(&NodeStreams::new(req.streams))?,
            precondition,
        )
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { .. } => ApiError::Aborted(
                "the node streams setting changed; read it again and retry".into(),
            ),
            e => e.into(),
        })?;
    tracing::info!(streams = ?req.streams, "where nodes take their stream changed");
    Ok(Json(NodeStreamsSettings {
        streams: req.streams,
        etag: Some(etag(st.cluster, rev)),
    }))
}

/// The roles a new node receives at its join (#167), as the controller's join reads it
/// (`torngat_controller::join`; this crate does not depend on the controller's, so the key is
/// named here too). Besides the join, only the API's settings, its routes, the CLI and the type in
/// `api/` name it (source check `the_setting_is_read_only_in_the_join`).
fn new_nodes_key() -> Result<Key, ApiError> {
    Key::new("platform", ["settings", "newnodes"]).map_err(|e| ApiError::Internal(e.to_string()))
}

/// The setting and the etag of its record (that of revision 0: no record yet, which reads no
/// role). A stored value that does not decode is an error, never read as a value.
pub async fn get_new_nodes(State(st): State<AppState>) -> Result<Json<NewNodesSettings>, ApiError> {
    let (roles, etag) = match st.seam.get(&new_nodes_key()?).await? {
        Some(v) => (
            NewNodes::decode(&v.value)
                .map_err(|e| {
                    ApiError::Internal(format!(
                        "the stored setting for new nodes is unreadable: {e}"
                    ))
                })?
                .roles()
                .clone(),
            etag(st.cluster, v.revision),
        ),
        None => (Default::default(), etag(st.cluster, 0)),
    };
    Ok(Json(NewNodesSettings {
        roles,
        etag: Some(etag),
    }))
}

/// Replaces the setting, stored as the versioned record the join reads ([`NewNodes`]): `compute`,
/// `storage` and `gateway` only (a role that makes a member of the store is refused, Q251 a). With
/// an `etag` (as `GET` gives it), only if the setting has not changed since, otherwise `409`;
/// without one, unconditionally (it also replaces a stored value that does not decode).
pub async fn put_new_nodes(
    State(st): State<AppState>,
    b: Result<Json<NewNodesSettings>, JsonRejection>,
) -> Result<Json<NewNodesSettings>, ApiError> {
    let req = body(b)?;
    let setting = NewNodes::new(req.roles).map_err(ApiError::InvalidArgument)?;
    let precondition = precondition(&st, req.etag.as_ref())?;
    let rev = st
        .seam
        .put(
            new_nodes_key()?,
            serde_json::to_vec(&setting)?,
            precondition,
        )
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { .. } => ApiError::Aborted(
                "the setting for new nodes changed; read it again and retry".into(),
            ),
            e => e.into(),
        })?;
    let names: Vec<&str> = setting.roles().iter().map(|r| r.name()).collect();
    tracing::info!(roles = ?names, "the roles new nodes receive at their join changed");
    Ok(Json(NewNodesSettings {
        roles: setting.roles().clone(),
        etag: Some(etag(st.cluster, rev)),
    }))
}

/// The node write budget's setting (#158). Nothing reads it yet but this API: the budget of the
/// control service still runs on its constants, counting only.
fn node_writes_key() -> Result<Key, ApiError> {
    Key::new("platform", ["settings", "nodewrites"]).map_err(|e| ApiError::Internal(e.to_string()))
}

fn node_writes_answer(w: NodeWrites, etag: Etag) -> Json<NodeWritesSettings> {
    Json(NodeWritesSettings {
        writes_per_second: w.writes_per_second(),
        burst: w.burst(),
        mode: w.mode(),
        etag: Some(etag),
    })
}

/// The setting and the etag of its record (that of revision 0: no record yet, which reads
/// [`NodeWrites::default`]). A stored value that does not decode is an error, never read as a
/// value.
pub async fn get_node_writes(
    State(st): State<AppState>,
) -> Result<Json<NodeWritesSettings>, ApiError> {
    let (setting, etag) = match st.seam.get(&node_writes_key()?).await? {
        Some(v) => (
            NodeWrites::decode(&v.value).map_err(|e| {
                ApiError::Internal(format!(
                    "the stored node write budget setting is unreadable: {e}"
                ))
            })?,
            etag(st.cluster, v.revision),
        ),
        None => (NodeWrites::default(), etag(st.cluster, 0)),
    };
    Ok(node_writes_answer(setting, etag))
}

/// Replaces the setting, stored as the versioned record [`NodeWrites`]: both numbers in their
/// bounds, or `400`. With an `etag` (as `GET` gives it), only if the setting has not changed
/// since, otherwise `409`; without one, unconditionally (it also replaces a stored value that does
/// not decode).
pub async fn put_node_writes(
    State(st): State<AppState>,
    b: Result<Json<NodeWritesSettings>, JsonRejection>,
) -> Result<Json<NodeWritesSettings>, ApiError> {
    let req = body(b)?;
    let setting = NodeWrites::new(req.writes_per_second, req.burst, req.mode)
        .map_err(ApiError::InvalidArgument)?;
    let precondition = precondition(&st, req.etag.as_ref())?;
    let rev = st
        .seam
        .put(
            node_writes_key()?,
            serde_json::to_vec(&setting)?,
            precondition,
        )
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { .. } => ApiError::Aborted(
                "the node write budget setting changed; read it again and retry".into(),
            ),
            e => e.into(),
        })?;
    tracing::info!(
        writes_per_second = setting.writes_per_second(),
        burst = setting.burst(),
        mode = ?setting.mode(),
        "the node write budget setting changed"
    );
    Ok(node_writes_answer(setting, etag(st.cluster, rev)))
}

fn images_key() -> Result<Key, ApiError> {
    Key::new("platform", ["settings", "images"]).map_err(|e| ApiError::Internal(e.to_string()))
}

pub(crate) async fn image_settings(st: &AppState) -> Result<ImageSettings, ApiError> {
    Ok(match st.seam.get(&images_key()?).await? {
        Some(v) => serde_json::from_slice(&v.value)?,
        None => ImageSettings::default(),
    })
}

pub async fn get_images(State(st): State<AppState>) -> Result<Json<ImageSettings>, ApiError> {
    Ok(Json(image_settings(&st).await?))
}

pub async fn put_images(
    State(st): State<AppState>,
    b: Result<Json<ImageSettings>, JsonRejection>,
) -> Result<Json<ImageSettings>, ApiError> {
    let req = body(b)?;
    req.validate().map_err(ApiError::InvalidArgument)?;
    st.seam
        .put(images_key()?, serde_json::to_vec(&req)?, Precondition::None)
        .await?;
    tracing::info!(
        max_image_gib = req.max_image_gib,
        platform_private_sources = req.platform_private_sources,
        "image settings changed"
    );
    Ok(Json(req))
}

impl From<LevelError> for ApiError {
    fn from(e: LevelError) -> Self {
        match e {
            LevelError::Store(e) => e.into(),
            LevelError::Contended => ApiError::Aborted(e.to_string()),
            e => ApiError::Internal(e.to_string()),
        }
    }
}

fn level_answer(s: Stored) -> Json<LevelSettings> {
    Json(LevelSettings {
        level: s.level.to_string(),
        hold: s.hold,
    })
}

pub async fn get_level(State(st): State<AppState>) -> Result<Json<LevelSettings>, ApiError> {
    let (stored, _) = level::read(&st.seam).await?.ok_or(LevelError::Missing)?;
    Ok(level_answer(stored))
}

pub async fn put_level(
    State(st): State<AppState>,
    b: Result<Json<LevelHold>, JsonRejection>,
) -> Result<Json<LevelSettings>, ApiError> {
    let req = body(b)?;
    let stored = level::set_hold(st.seam.unbuilt_operation(Unbuilt::LevelHold), req.hold).await?;
    tracing::info!(level = %stored.level, hold = stored.hold, "cluster level hold changed");
    Ok(level_answer(stored))
}

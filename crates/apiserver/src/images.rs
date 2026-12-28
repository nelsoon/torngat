//! Images of a project (tenant API), and what those of the platform share with them
//! ([`crate::platform::images`]).

use std::collections::BTreeMap;
use std::sync::Mutex;
use std::time::Instant;

use axum::Json;
use axum::body::Bytes;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Extension, Path, State};
use futures_util::Stream;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use torngat_api::image::{
    Image, ImageError, ImagePhase, ImageSpec, ImageStatus, image_volume, staging_volume,
};
use torngat_api::operation::{Operation, OperationError, OperationVerb};
use torngat_api::settings::ImageSettings;
use torngat_api::storage::Volume;
use torngat_api::view::{ImageView, Upload, UploadPart};
use torngat_api::{Etag, Name, Scope};
use torngat_store::{Key, Operation as Write};
use torngat_uploads::{Target, UploadError};
use uuid::Uuid;

use crate::answer::Show;
use crate::auth::{Authorized, drain, due};
use crate::creates::with_new_uid;
use crate::crud::{CAS_RETRIES, Followed, Input, Kind, Params, any, invalid, retry_wait};
use crate::handlers::{
    Asked, DeleteQuery, ListQuery, ListResponse, body, create_followed, decode, in_own_task, name,
    now, op_key, project_scope, query,
};
use crate::merge::Update;
use crate::shares::Place;
use crate::tenancy::Resolved;
use crate::{ApiError, AppState};

type Body<T> = Result<Json<T>, JsonRejection>;

pub(crate) const IMAGES: Kind = Kind {
    keyspace: "images",
    segment: "images",
    path: "images",
};

impl From<ImageError> for ApiError {
    fn from(e: ImageError) -> Self {
        invalid(e)
    }
}

#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreateImageQuery {
    image_id: String,
    request_id: Option<Uuid>,
}

/// That of an image of the platform.
#[derive(Debug, Deserialize)]
#[cfg_attr(feature = "describe", derive(schemars::JsonSchema))]
pub struct CreatePlatformImageQuery {
    image_id: String,
    /// Refused with the reason ([`create_on_platform`]), and so not in the API's description.
    #[cfg_attr(feature = "describe", schemars(skip))]
    request_id: Option<Uuid>,
}

/// What the request id of an image's create was used for, as [`crate::handlers::RequestRecord`] says it
/// of an instance's. The image's URL is kept as its SHA-256 only: it can hold a signature, and the
/// record outlives the image.
#[derive(Debug, Clone, Deserialize, Serialize)]
pub(crate) struct ImageRequest {
    target: String,
    operation: Uuid,
    /// Without its `source.url`.
    spec: ImageSpec,
    labels: BTreeMap<String, String>,
    /// None: the image is uploaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    url_sha256: Option<String>,
}

impl ImageRequest {
    pub(crate) fn new(target: String, operation: Uuid, input: &Input<ImageSpec>) -> Self {
        let mut spec = input.spec.clone();
        let url = spec.source.url.take();
        Self {
            target,
            operation,
            spec,
            labels: input.labels.clone(),
            url_sha256: url.map(|u| torngat_pki::hex(&Sha256::digest(u))),
        }
    }
}

impl Asked for ImageRequest {
    const SEGMENT: &'static str = "imagerequests";

    fn target(&self) -> &str {
        &self.target
    }

    fn operation(&self) -> Uuid {
        self.operation
    }

    fn asks_as(&self, other: &Self) -> bool {
        (&self.target, &self.spec, &self.labels) == (&other.target, &other.spec, &other.labels)
            && self.url_sha256 == other.url_sha256
    }
}

/// The name of a new image and what it is made of, checked.
fn asked(id: &str, b: Body<Input<ImageSpec>>) -> Result<(Name, Input<ImageSpec>), ApiError> {
    let n = name("image", id)?;
    let input = body(b)?;
    input.spec.validate()?;
    image_volume(&n)?;
    staging_volume(&n)?;
    Ok((n, input))
}

/// The create's operation `op` as it begins, and the status of the image that names it.
fn begun(mut op: Operation, spec: &ImageSpec) -> (Operation, ImageStatus) {
    // Neither changes while the operation is open: the progress is in the image's own status.
    let waits = match spec.source.url {
        Some(_) => "waiting for its import",
        None => "waiting for its upload, then its import",
    };
    op.message = Some(waits.to_owned());
    let status = ImageStatus {
        pending_operation: Some(op.id),
        ..ImageStatus::default()
    };
    (op, status)
}

/// Makes an image of a project, and answers the operation that is done once the image is ready. The image,
/// its operation and the record of its request id are one write.
pub(crate) async fn create(
    st: AppState,
    within: Resolved,
    n: Name,
    input: Input<ImageSpec>,
    request_id: Option<Uuid>,
) -> Result<Operation, ApiError> {
    let scope = within.scope()?;
    let target = IMAGES.full_name(&scope, &n);
    let (id, verb) = (Uuid::now_v7(), OperationVerb::Create);
    let asked = request_id.map(|_| ImageRequest::new(target.clone(), id, &input));
    let mut op = Operation::in_project(&scope, within.uid, id, verb, target, now());
    op.request_id = request_id;
    let with = begun(op, &input.spec);
    create_followed(st, within, &IMAGES, (n, input), with, asked).await
}

/// [`create`] of an image of the platform, without a request id.
pub(crate) async fn create_on_platform(
    st: &AppState,
    by: &Authorized,
    q: Params<CreatePlatformImageQuery>,
    b: Body<Input<ImageSpec>>,
) -> Result<Show<Operation>, ApiError> {
    let q = query(q)?;
    let (n, input) = asked(&q.image_id, b)?;
    if q.request_id.is_some() {
        return Err(invalid(
            "an image of the platform takes no request_id, which is recorded with a project: a create \
             sent again answers that the image already exists",
        ));
    }
    let target = IMAGES.full_name(&Scope::Platform, &n);
    let op = Operation::of_platform(Uuid::now_v7(), OperationVerb::Create, target, now());
    let (op, status) = begun(op, &input.spec);
    let recorded = Write::Put {
        key: op_key(&Scope::Platform, op.id)?,
        value: serde_json::to_vec(&op)?,
    };
    let (st, by) = (st.clone(), by.clone());
    in_own_task(async move {
        let made = with_new_uid(&st, by.principal(), |uid| {
            let object = (n.clone(), uid.uid());
            let with = (status.clone(), Some(recorded.clone()));
            let made =
                IMAGES.create_on_platform(&st, &by, object, input.clone(), with, async || {});
            async move { made.await.inspect(|_| uid.used()) }
        });
        made.await.map(|_| Show(op))
    })
    .await
}

pub(crate) async fn get(st: &AppState, scope: Scope, image: &str) -> Result<Json<Image>, ApiError> {
    IMAGES.get(st, &scope, &name("image", image)?).await
}

pub(crate) async fn list(
    st: &AppState,
    scope: &Scope,
    q: Params<ListQuery>,
) -> Result<Json<ListResponse<Image>>, ApiError> {
    IMAGES.list(st, scope, q).await
}

/// `V` is what the caller reads of an image.
pub(crate) async fn update<V: Serialize + From<Image>>(
    st: &AppState,
    by: &Authorized,
    scope: Scope,
    image: &str,
    b: Body<Update<ImageSpec>>,
) -> Result<Json<Image>, ApiError> {
    let n = name("image", image)?;
    let check = async |old: Image, new: ImageSpec| Ok(old.spec.validate_update(&new)?);
    let of = (&scope, &n);
    IMAGES
        .update::<V, _, _, _>(st, by, of, body(b)?, check)
        .await
}

impl Followed for ImageStatus {
    type Spec = ImageSpec;
    const WHAT: &'static str = "image";

    fn link(&self) -> Option<Uuid> {
        self.pending_operation
    }

    fn create_ended(&self) -> Option<Option<OperationError>> {
        torngat_seam::record::image_create_ended(self)
    }

    /// The controller makes volumes only once it gave the image a node; giving it one changes the
    /// revision, so the removal of one without a node fails.
    fn stays(&self) -> bool {
        self.node.is_some()
    }

    fn mark(&mut self, id: Uuid) {
        self.phase = ImagePhase::Deleting;
        self.pending_operation = Some(id);
    }

    async fn refuses(st: &AppState, of: &Image, goes_on: bool) -> Result<(), ApiError> {
        if goes_on {
            return Ok(());
        }
        let uid = of.metadata.uid;
        // A boot disk of an instance, not yet filled.
        let filling = |v: &Volume| {
            v.status.fill.is_some_and(|f| f.image == uid)
                && !v.status.filled
                && v.status.owner.is_some()
                && v.metadata.delete_time.is_none()
        };
        // A boot disk is in its instance's project, and an instance boots only from an image of its own
        // project or of the platform (`ImageRef::scope`): a project's image fills no disk elsewhere.
        let volumes = match &of.metadata.scope {
            Scope::Platform => crate::storage::VOLUMES.all()?,
            scope => crate::storage::VOLUMES.prefix(scope)?,
        };
        if any(st, &volumes, filling).await? {
            return Err(ApiError::FailedPrecondition(format!(
                "{} is being copied to a boot disk: try again later",
                of.metadata.name
            )));
        }
        Ok(())
    }
}

/// [`Kind::delete_followed`].
pub(crate) async fn delete(
    st: &AppState,
    by: &Authorized,
    scope: Scope,
    image: &str,
    q: Params<DeleteQuery>,
) -> Result<Show<Operation>, ApiError> {
    let n = name("image", image)?;
    let sent = query(q)?.etag.map(Etag);
    let deleted = IMAGES.delete_followed::<ImageStatus>(st, by, (&scope, &n), sent, async || {});
    deleted.await.map(Show)
}

pub async fn create_image(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<CreateImageQuery>,
    b: Body<Input<ImageSpec>>,
) -> Result<Show<Operation>, ApiError> {
    let q = query(q)?;
    let (n, input) = asked(&q.image_id, b)?;
    let made = create(st, authorized.within()?, n, input, q.request_id);
    in_own_task(made).await.map(Show)
}

pub async fn get_image(
    State(st): State<AppState>,
    Path((org, project, image)): Path<(String, String, String)>,
) -> Result<Show<ImageView>, ApiError> {
    let found = get(&st, project_scope(&org, &project)?, &image).await;
    found.map(Into::into)
}

pub async fn list_images(
    State(st): State<AppState>,
    Extension(authorized): Extension<Authorized>,
    q: Params<ListQuery>,
) -> Result<Show<ListResponse<ImageView>>, ApiError> {
    list(&st, &authorized.scope_there()?, q)
        .await
        .map(Into::into)
}

pub async fn update_image(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, image)): Path<(String, String, String)>,
    b: Body<Update<ImageSpec>>,
) -> Result<Show<ImageView>, ApiError> {
    let changed = update::<ImageView>(&st, &by, project_scope(&org, &project)?, &image, b).await;
    changed.map(Into::into)
}

pub async fn delete_image(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, image)): Path<(String, String, String)>,
    q: Params<DeleteQuery>,
) -> Result<Show<Operation>, ApiError> {
    delete(&st, &by, project_scope(&org, &project)?, &image, q).await
}

// ---------- uploads ----------

pub(crate) fn images_key() -> Result<Key, ApiError> {
    Key::new("platform", ["settings", "images"]).map_err(|e| ApiError::Internal(e.to_string()))
}

pub(crate) async fn image_settings(st: &AppState) -> Result<ImageSettings, ApiError> {
    Ok(match st.seam.get(&images_key()?).await? {
        Some(v) => serde_json::from_slice(&v.value)?,
        None => ImageSettings::default(),
    })
}

impl From<UploadError> for ApiError {
    fn from(e: UploadError) -> Self {
        use UploadError as U;
        match e {
            // Of the request's body, not of the disk ([`put`]): the client's part was cut.
            U::Io(e) if e.get_ref().is_some_and(|e| e.is::<axum::Error>()) => {
                ApiError::InvalidArgument("invalid request body: it did not arrive whole".into())
            }
            U::Io(e) => ApiError::Internal(e.to_string()),
            U::Busy => ApiError::Busy(Place::Upload),
            U::ShareBusy => ApiError::OrganizationInFlight(Place::Upload),
            U::DiskFull(_) => ApiError::UploadsFull,
            U::ShareFull => ApiError::OrganizationUploadsFull,
            U::Finishing | U::Removing => ApiError::Aborted(format!("{e}: ask again later")),
            U::ShareFinishing => ApiError::OrganizationInFlight(Place::UploadFinish),
            U::FinishesBusy => ApiError::Busy(Place::UploadFinish),
            U::NotOurs => ApiError::Internal(e.to_string()),
            U::Finished | U::NotFinished => ApiError::FailedPrecondition(e.to_string()),
            e => invalid(e),
        }
    }
}

/// The image, if it takes an upload now.
async fn uploading(st: &AppState, scope: &Scope, image: &str) -> Result<(Image, u64), ApiError> {
    let n = name("image", image)?;
    let cur = IMAGES.find(st, scope, &n).await?;
    let rev = cur.revision;
    let i: Image = decode(st, cur)?;
    if i.spec.source.url.is_some() {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} is downloaded from its URL"
        )));
    }
    if i.metadata.delete_time.is_some()
        || i.status.uploaded
        || i.status.phase != ImagePhase::Pending
    {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} takes no upload now"
        )));
    }
    Ok((i, rev))
}

fn store_of(st: &AppState) -> Result<&torngat_uploads::Uploads, ApiError> {
    st.uploads
        .as_ref()
        .ok_or_else(|| ApiError::FailedPrecondition("uploads are not enabled".into()))
}

/// Tells the operator of an upload that was held back, each kind once in a while: the client is told
/// neither how full the disk is nor who else uploads.
fn log_refused(e: &UploadError, of: &Scope) {
    static LAST: [Mutex<Option<Instant>>; 5] = [const { Mutex::new(None) }; 5];
    let [disk, share, busy, share_busy, finishes] = &LAST;
    let last = match e {
        UploadError::DiskFull(_) => disk,
        UploadError::ShareFull => share,
        UploadError::Busy => busy,
        UploadError::ShareBusy => share_busy,
        UploadError::FinishesBusy => finishes,
        _ => return,
    };
    if due(last) {
        let of = crate::tenancy::path(of);
        let left = match e {
            UploadError::DiskFull(disk) => Some((disk.free, disk.floor())),
            _ => None,
        };
        let (free, kept_free) = left.unzip();
        tracing::warn!(%of, free, kept_free, "an upload was held back: {e} (said at most every 10 s)");
    }
}

pub(crate) async fn put(
    st: &AppState,
    scope: Scope,
    image: &str,
    part: u32,
    body: axum::body::Body,
) -> Result<UploadPart, ApiError> {
    use axum::body::{Body, HttpBody};
    use futures_util::TryStreamExt;
    let len = body.size_hint().exact();
    let mut data = body.into_data_stream().map_err(std::io::Error::other);
    let received = receive(st, scope, image, part, len, &mut data).await;
    if received.is_err() {
        // Else a client that is still sending may see its connection reset, and no answer.
        drain(Body::from_stream(data));
    }
    received
}

async fn receive(
    st: &AppState,
    scope: Scope,
    image: &str,
    part: u32,
    len: Option<u64>,
    data: impl Stream<Item = std::io::Result<Bytes>> + Unpin,
) -> Result<UploadPart, ApiError> {
    let uploads = store_of(st)?;
    let (i, _) = uploading(st, &scope, image).await?;
    let to = Target {
        image: i.metadata.uid,
        org: match &scope {
            Scope::Platform => None,
            Scope::Organization { org } | Scope::Project { org, .. } => Some(org.clone()),
        },
    };
    let data = tokio_util::io::StreamReader::new(data);
    let received = uploads.receive(to, part, len, data).await;
    let bytes = received.inspect_err(|e| log_refused(e, &scope))?;
    Ok(UploadPart { part, bytes })
}

pub(crate) async fn received(st: &AppState, scope: Scope, image: &str) -> Result<Upload, ApiError> {
    let uploads = store_of(st)?;
    let n = name("image", image)?;
    let i: Image = IMAGES.get(st, &scope, &n).await?.0;
    let parts = uploads.parts(i.metadata.uid).await?;
    let parts = parts.into_iter();
    Ok(Upload {
        parts: parts
            .map(|(part, bytes)| UploadPart { part, bytes })
            .collect(),
        uploaded: i.status.uploaded,
    })
}

pub(crate) async fn finish(
    st: &AppState,
    by: &Authorized,
    scope: Scope,
    image: &str,
) -> Result<Json<Image>, ApiError> {
    let (uploads, by) = (store_of(st)?, by.changing()?);
    let (i, _) = uploading(st, &scope, image).await?;
    let settings = image_settings(st).await?;
    let len = uploads
        .finish(
            i.metadata.uid,
            &i.spec.source.checksum,
            settings.max_image_bytes(),
        )
        .await
        .inspect_err(|e| log_refused(e, &scope))?;
    // Server-set: the controller gives it a node now.
    let n = i.metadata.name.clone();
    let uid = i.metadata.uid;
    for failed in 0..CAS_RETRIES {
        if failed > 0 {
            retry_wait(failed).await;
        }
        let cur = IMAGES.find(st, &scope, &n).await?;
        let rev = cur.revision;
        let mut img: Image = decode(st, cur)?;
        if img.metadata.uid != uid || img.metadata.delete_time.is_some() {
            return Err(ApiError::NotFound(IMAGES.full_name(&scope, &n)));
        }
        img.status.uploaded = true;
        img.status.download_bytes = Some(len);
        img.status.message = None;
        img.metadata.etag = None;
        match by
            .put(
                IMAGES.key(&scope, &n)?,
                serde_json::to_vec(&img)?,
                torngat_store::Precondition::Revision(rev),
            )
            .await
        {
            Ok(rev) => {
                img.metadata.etag = Some(crate::revision::etag(st.cluster, rev));
                return Ok(Json(img));
            }
            Err(torngat_store::StoreError::PreconditionFailed { .. }) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Err(ApiError::Aborted("the image changed; retry".into()))
}

pub async fn put_part(
    State(st): State<AppState>,
    Path((org, project, image, part)): Path<(String, String, String, u32)>,
    body: axum::body::Body,
) -> Result<Show<UploadPart>, ApiError> {
    put(&st, project_scope(&org, &project)?, &image, part, body)
        .await
        .map(Show)
}

pub async fn get_upload(
    State(st): State<AppState>,
    Path((org, project, image)): Path<(String, String, String)>,
) -> Result<Show<Upload>, ApiError> {
    received(&st, project_scope(&org, &project)?, &image)
        .await
        .map(Show)
}

pub async fn finish_upload(
    State(st): State<AppState>,
    Extension(by): Extension<Authorized>,
    Path((org, project, image)): Path<(String, String, String)>,
) -> Result<Show<ImageView>, ApiError> {
    let finished = finish(&st, &by, project_scope(&org, &project)?, &image).await;
    finished.map(Into::into)
}

//! Encrypted backup of the cluster (`/v1/platform/backup`). Platform admin only.

use std::pin::Pin;
use std::sync::Arc;

use axum::extract::State;
use axum::http::{HeaderName, header};
use axum::response::IntoResponse;
use base64::Engine as _;
use sha2::{Digest, Sha256};
use tokio::sync::Semaphore;

use crate::answer::Bytes;
use crate::{ApiError, AppState};

/// A backup, `None` without a recovery code, or why it was not made: a store that cannot answer
/// now (`NotLeader`, `Unavailable`) is `503`, so the client tries again.
type Made = Result<Option<Vec<u8>>, ApiError>;
type Make = dyn Fn() -> Pin<Box<dyn Future<Output = Made> + Send>> + Send + Sync;

/// Makes backups, encrypted for the recovery code; `None` if there is no code.
#[derive(Clone)]
pub struct Backup {
    make: Arc<Make>,
    /// The whole store is in memory meanwhile: one at a time.
    one: Arc<Semaphore>,
}

impl std::fmt::Debug for Backup {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Backup")
    }
}

impl Backup {
    pub fn new<F>(make: impl Fn() -> F + Send + Sync + 'static) -> Self
    where
        F: Future<Output = Made> + Send + 'static,
    {
        Self {
            make: Arc::new(move || Box::pin(make())),
            one: Arc::new(Semaphore::new(1)),
        }
    }

    /// No backup, on a side that makes none: one asked for all the same is unavailable.
    pub fn none() -> Self {
        Self::new(|| async { Err(ApiError::Unavailable) })
    }

    /// Backups made by `Backup.Make` on `seam`, the API's one handle, which carries the
    /// controller program's backup (#144 S2-5d): no second handle is made for it.
    pub fn through(seam: torngat_seam::Seam) -> Self {
        Self::new(move || {
            let seam = seam.clone();
            async move {
                seam.make_backup()
                    .await
                    .map(|made| made.map(torngat_seam::SealedBackup::into_bytes))
                    .map_err(ApiError::from)
            }
        })
    }
}

/// RFC 9530: the hash of the backup, for the client to check what it received and saved.
const REPR_DIGEST: HeaderName = HeaderName::from_static("repr-digest");

/// `Repr-Digest` of `bytes`: their SHA-256.
fn repr_digest(bytes: &[u8]) -> String {
    let hash = Sha256::digest(bytes);
    let hash = base64::engine::general_purpose::STANDARD.encode(hash);
    format!("sha-256=:{hash}:")
}

/// The backup, with its SHA-256 in `Repr-Digest`, taken from the bytes that are sent. It proves
/// that a copy is what the cluster sent, not that it opens.
pub async fn get_backup(State(st): State<AppState>) -> Result<Bytes, ApiError> {
    let one = st
        .backup
        .one
        .clone()
        .try_acquire_owned()
        .map_err(|_| ApiError::Aborted(torngat_seam::BACKUP_BUSY.into()))?;
    let making = (st.backup.make)();
    // A client that goes away does not stop it: it counts until it is done, as the one backup and
    // in the request's place.
    let made = tokio::spawn(crate::places::carry(async move {
        let _one = one;
        let Some(backup) = making.await? else {
            return Ok(None);
        };
        // It may be long: not on a thread that serves other requests.
        tokio::task::spawn_blocking(move || Some((repr_digest(&backup), backup)))
            .await
            .map_err(|e| ApiError::Internal(e.to_string()))
    }))
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))??;
    let (digest, backup) = made.ok_or_else(|| {
        ApiError::FailedPrecondition(
            "there is no recovery code: run `torngatd new-recovery-code`".into(),
        )
    })?;
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream".to_owned()),
        (header::CACHE_CONTROL, "no-store".to_owned()),
        (REPR_DIGEST, digest),
    ];
    Ok(Bytes((headers, backup).into_response()))
}

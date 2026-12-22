//! Encrypted backup of the cluster (`/v1/platform/backup`). Platform admin only.

use std::pin::Pin;
use std::sync::Arc;

use axum::extract::State;
use axum::http::header;
use axum::response::IntoResponse;
use tokio::sync::Semaphore;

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

pub async fn get_backup(State(st): State<AppState>) -> Result<impl IntoResponse, ApiError> {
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
        making.await
    }))
    .await
    .map_err(|e| ApiError::Internal(e.to_string()))??;
    let backup = made.ok_or_else(|| {
        ApiError::FailedPrecondition(
            "there is no recovery code: run `torngatd new-recovery-code`".into(),
        )
    })?;
    let headers = [
        (header::CONTENT_TYPE, "application/octet-stream"),
        (header::CACHE_CONTROL, "no-store"),
    ];
    Ok((headers, backup))
}

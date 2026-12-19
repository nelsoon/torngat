//! The controller program's backup (#144 S2-5c, owner's decision Q383 c): `Backup.Make`, a
//! sealed copy of the cluster's CA, platform key and store. The seam defines it; `torngatd`
//! implements it (`Backups`, which confirms its own leadership first and seals for the recovery
//! code), and the handle the API asks is given that implementation
//! ([`Seam::with_backup_operations`]). The seam's client is a second implementation of the same
//! trait.
//!
//! The answer is the backup sealed for the recovery code, never the keys in clear: the sealing
//! is done on the controller program's side.
//!
//! [`Seam::with_backup_operations`]: crate::Seam::with_backup_operations

use std::future::Future;
use std::pin::Pin;

use super::OpError;

/// What `Backup.Make` answers, later: the sealed backup, `None` when there is no recovery code to
/// seal it for, or why not.
pub type BackupFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, OpError>> + Send + 'a>>;

/// The controller program's backup, as the serving program asks it.
pub trait BackupOperations: Send + Sync {
    /// `Backup.Make`: a backup of the whole cluster, sealed for its recovery code.
    fn make_backup(&self) -> BackupFuture<'_>;
}

/// Without the operation: the refusal.
pub(crate) const NO_BACKUPS: &str = "this controller does not make backups";

/// A backup asked while another is being made: the API's text since before the seam, kept, so
/// that the seam's server, which makes one at a time too, refuses a second the same way
/// ([`OpError::Conflict`], which the API answers `ABORTED`).
pub const BACKUP_BUSY: &str = "a backup is being made; retry";

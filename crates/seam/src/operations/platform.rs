//! The controller program's operation that uses the platform key (#144 S2-3b, owner's decisions
//! Q363 a, Q365 c, Q367 a): `Volume.Key`, the release of a volume's key to the node that has the
//! volume. The seam defines it; `torngat_controller` implements it with the store and the
//! platform key, and every controller's handle is given that implementation
//! ([`Seam::with_platform_key_operations`], by `Controller::new`), a controller without the CA
//! too. Not a method of [`Operations`]: those are given only to a controller that holds the CA.
//! S2-5's socket client is a second implementation of the same trait.
//!
//! The answer counts the store writes the operation proposed for the call, a refusal's too: the
//! serving program charges them to the node's write budget after the call (Q367 a). The key is a
//! [`torngat_keys::Secret`], erased when dropped and never shown; no type here shows it.
//!
//! [`Seam::with_platform_key_operations`]: crate::Seam::with_platform_key_operations
//! [`Operations`]: crate::Operations

use std::future::Future;
use std::pin::Pin;

use torngat_api::{Name, Scope};
use uuid::Uuid;

use super::OpError;

/// What `Volume.Key` answers: the store writes it proposed for this call (0, 1 or 2: the
/// project's key record, then the volume's; a write that lost its race or that a refusal
/// followed is counted, and two are the most: past them the caller is told to ask again), and the
/// volume's key or the refusal. Its `Debug` shows the count and `Secret(<redacted>)`.
#[derive(Debug)]
pub struct VolumeKeyAnswer {
    pub writes: u8,
    pub key: Result<torngat_keys::Secret, OpError>,
}

/// What an operation of [`PlatformKeyOperations`] answers, later.
pub type KeyFuture<'a> = Pin<Box<dyn Future<Output = VolumeKeyAnswer> + Send + 'a>>;

/// The operations of the controller program that use the platform key, as the serving program
/// asks them. Each checks on its own reads.
pub trait PlatformKeyOperations: Send + Sync {
    /// `Volume.Key` (`GetVolumeKey`): the key of volume `name` of `scope`, of uid `uid`, for node
    /// `node`, the caller of enrollment `caller` (the id of the identity that authenticated it),
    /// if that node has the volume's grant at `epoch` and this is its present one. Logged on the
    /// controller program's side, given or refused.
    fn volume_key(
        &self,
        node: Name,
        caller: Uuid,
        scope: Scope,
        name: Name,
        uid: Uuid,
        epoch: u64,
    ) -> KeyFuture<'_>;
}

/// Without the operation: `GetVolumeKey`'s refusal.
pub(crate) const NO_VOLUME_KEYS: &str = "this controller does not give volume keys";

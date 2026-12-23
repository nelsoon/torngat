//! `Level.Hold` (#144 S2-3c).

use torngat_members::level::{self, LevelError, Stored};
use torngat_store::Store;

use super::{OpError, Proof};

/// `Level.Hold`: sets or clears the hold of the cluster level, keeping the level, by
/// compare-and-swap on what it reads (`torngat_members::level::set_hold`): the hold is all it
/// changes, so the level is never lowered here, and only while `proof` holds
/// ([`OpError::ProofMoved`]). What is stored after. A store's error as it is; a
/// value changed at each try as [`OpError::Conflict`]; a missing or unreadable value as
/// [`OpError::Internal`].
///
/// Not covered (S2-N7): the serving program's word is taken, so a taken-over serving program can
/// set or clear the hold.
pub async fn set_level_hold(store: &Store, hold: bool, proof: &Proof) -> Result<Stored, OpError> {
    let done = level::set_hold(store, hold, proof.conditions()).await;
    done.map_err(|e| match e {
        LevelError::Store(e) => OpError::Store(e),
        LevelError::ProofMoved => OpError::ProofMoved,
        e @ LevelError::Contended => OpError::Conflict(e.to_string()),
        e => OpError::Internal(e.to_string()),
    })
}

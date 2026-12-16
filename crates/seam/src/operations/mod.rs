//! The controller program's named operations that S2-2 builds (owner's decisions Q320 a, Q322 a,
//! Q323 a, Q331 a and Q332 a on #144): writes the serving program's lists leave out, each made by
//! the controller program after checks of its own, on its own reads.
//!
//! - `Volume.DestroyKey` ([`destroy_volume_key`]): a volume's key goes before its object.
//! - `Node.RenewalToken` ([`set_renewal_token`]): a renewal token's record into a node's identity.
//! - `Node.Remove` ([`remove_node`]): a node's identity, boot record, record and removal record of
//!   `compute`, in one write.
//!
//! Not covered (S2-N7, owner's decision Q330 a): the checks read records the serving program can
//! write itself. A taken-over serving program can mark a volume as being deleted and then have
//! its key destroyed, or make a node look empty (decommissioned, nothing on it) and then have it
//! removed; S2-4 narrows it. Pinned by `a_serving_program_that_marks_a_volume_deleting_has_its_key_destroyed`
//! and `a_serving_program_that_empties_a_node_has_it_removed`.

mod remove;
mod renewal;
mod volume;

use torngat_store::StoreError;

#[cfg(test)]
pub(crate) use remove::remove_between;
pub use remove::remove_node;
pub use renewal::set_renewal_token;
#[cfg(test)]
pub(crate) use volume::destroy_between;
pub use volume::{VolumeKeyRecord, destroy_volume_key};

/// Why an operation did not do what it was asked. Its text names no secret: no key material, no
/// token, no value.
#[derive(Debug, thiserror::Error)]
pub enum OpError {
    /// The controller program's check refused it: definite, nothing was written.
    #[error("{0}")]
    Refused(String),
    /// What is still on a node it was asked to remove ([`crate::on_node`]): definite, nothing was
    /// written.
    #[error("still on the node: {}", .0.join(", "))]
    Holds(Vec<&'static str>),
    /// What it read changed before its write, every time it tried: nothing was written; ask
    /// again.
    #[error("{0}")]
    Conflict(String),
    /// A member record or mark that cannot be read ([`crate::on_node`]).
    #[error(transparent)]
    Member(#[from] torngat_members::MemberError),
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A record that does not decode, a key that cannot be made.
    #[error("{0}")]
    Internal(String),
}

impl From<serde_json::Error> for OpError {
    fn from(e: serde_json::Error) -> Self {
        OpError::Internal(format!("encoding: {e}"))
    }
}

impl From<torngat_store::KeyError> for OpError {
    fn from(e: torngat_store::KeyError) -> Self {
        OpError::Internal(e.to_string())
    }
}

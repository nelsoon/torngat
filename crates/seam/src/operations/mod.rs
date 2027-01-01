//! The controller program's named operations that S2-2 builds (owner's decisions Q320 a, Q322 a,
//! Q323 a, Q331 a and Q332 a on #144): writes its clients' lists leave out, each made by
//! the controller program after checks of its own, on its own reads.
//!
//! - `Volume.DestroyKey` ([`destroy_volume_key`]): a volume's key goes before its object.
//! - `Node.RenewalToken` ([`set_renewal_token`]): a renewal token's record into a node's identity.
//! - `Node.Remove` ([`remove_node`]): a node's identity, boot record, record and removal record of
//!   `compute`, in one write.
//! - `Project.End` ([`end_project`], #555 R3-3c): a project's key, its record and its state key go
//!   in one write.
//!
//! And the eight of S2-3c (#144: plain functions here, reached through the methods of
//! [`crate::Seam`]), each checking again on its own reads what the API checked before it asked:
//!
//! - the six on member records: `Members.Create` ([`create_member`]),
//!   `Members.MarkRemoving` ([`mark_member_removing`]), `Members.Renew` ([`renew_member`]),
//!   `Members.SetAddress` ([`set_member_address`]), `Members.MakeController`
//!   ([`make_member_controller`]) and `Members.EndWait` ([`end_member_wait`]);
//! - `AdminKeys.Replace` ([`replace_admin_keys`]), with the stored format of the administrator
//!   keys ([`AdminKeys`]);
//! - `Level.Hold` ([`set_level_hold`]).
//!
//! `Node.RenewalToken`, `Level.Hold` and the six on member records are asked with what the request
//! was decided from ([`Proof`], #556) and write only while it holds. For what follows a commit that
//! the request made with it, the four that make a record follow its node's roles are given none.
//!
//! The operations that sign ([`Operations`]) are implemented in `torngat_controller`, which holds
//! the CA: `Node.RenewCertificate` and `Member.FirstCertificates` (S2-3a-1), and the join's five,
//! `Join.FileKey`, `Join.Begin`, `Join.Finish`, `Join.Resume` and `Join.RenewWithToken` (S2-3a-2,
//! their arguments in [`join`]), and `Server.Certificate` (Q364 c), the controller's own two
//! server certificates from a CSR of a key the serving half keeps.
//!
//! On a member without the CA, `Server.Certificate` is [`FromLeader`]'s (#144 S2-6b): the role
//! `api` asked of the leader on the member's peer connection, the role `controller` refused.
//!
//! The operation that uses the platform key ([`PlatformKeyOperations`]), `Volume.Key` (S2-3b,
//! owner's decisions Q363 a, Q365 c, Q367 a), is implemented in `torngat_controller` too, which
//! holds the platform key, and given to every controller's handle.
//!
//! So are the two on the client secret of an identity provider ([`ProviderSecretOperations`], #558).
//!
//! The backup ([`BackupOperations`]), `Backup.Make` (S2-5c, owner's decision Q383 c), is
//! implemented in `torngatd`, which seals it for the recovery code, and given to the handle the
//! API asks.
//!
//! Not covered (S2-N7, owner's decision Q330 a): the checks read records the program that
//! asks can write itself. A taken-over serving program can mark a volume as being deleted and then
//! have its key destroyed, and a taken-over operators' program can make a node look empty
//! (decommissioned, nothing on it) and then have it removed (#571). Pinned by
//! `a_serving_program_that_marks_a_volume_deleting_has_its_key_destroyed`
//! and `an_operators_program_that_empties_a_node_has_it_removed`.

pub mod admin_keys;
mod backup;
mod join;
mod level;
mod member_certs;
mod members;
mod platform;
mod project;
mod proof;
mod provider_secret;
mod remove;
mod renewal;
mod signing;
mod volume;

use torngat_store::StoreError;

pub use admin_keys::{
    AdminKey, AdminKeys, MAX_ADMIN_KEYS, admin_keys_key, former_token_key, replace_admin_keys,
};
pub(crate) use backup::NO_BACKUPS;
pub use backup::{BACKUP_BUSY, BackupFuture, BackupOperations, SealedBackup};
pub(crate) use join::NO_JOIN;
pub use join::{BootQuote, Challenge, FileKeyJoin, Secret, TpmAnswer, TpmJoin};
pub use level::set_level_hold;
pub use member_certs::{AskLeader, FromLeader, ServerCertificates};
pub use members::{
    EndWait, create_member, end_member_wait, make_member_controller, mark_member_removing,
    renew_member, set_member_address,
};
pub(crate) use platform::NO_VOLUME_KEYS;
pub use platform::{KeyFuture, PlatformKeyOperations, VolumeKeyAnswer};
pub(crate) use project::PROJECT_END_BUSY;
#[cfg(any(test, feature = "test-util"))]
pub(crate) use project::end_between;
pub use project::end_project;
pub use proof::Proof;
pub(crate) use provider_secret::NO_PROVIDER_SECRETS;
pub use provider_secret::{ProviderAt, ProviderSecretOperations};
#[cfg(test)]
pub(crate) use remove::remove_between;
pub use remove::remove_node;
pub use renewal::set_renewal_token;
pub use signing::{Certificate, FirstCertificates, OpFuture, Operations};
pub(crate) use signing::{NO_MEMBER_CERTIFICATES, NO_RENEWAL, NO_SERVER_CERTIFICATES};
#[cfg(test)]
pub(crate) use volume::destroy_between;
pub use volume::{VolumeKeyRecord, destroy_volume_key, is_a_platform_volume_s};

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
    /// The caller is not allowed what it asked (a node not enrolled with the key of its request,
    /// a key other than the one pinned): definite, nothing was written.
    #[error("{0}")]
    Denied(String),
    /// The request does not hold (a CSR that does not parse, a key the CA does not sign):
    /// definite, nothing was written.
    #[error("{0}")]
    Invalid(String),
    /// No answer now (the store's, said by the operation): ask again.
    #[error("{0}")]
    Unavailable(String),
    /// This controller program does not have the operation (no CA).
    #[error("{0}")]
    Unimplemented(String),
    /// What it would make exists already (a join's node name, enrolled or being enrolled):
    /// definite, nothing was written.
    #[error("{0}")]
    Exists(String),
    /// What it was asked about is not there (a recent enrollment of the key a join resumes
    /// with): definite, nothing was written.
    #[error("{0}")]
    NotFound(String),
    /// Too many of its kind are in progress (a TPM join's open challenges): nothing was done;
    /// ask again later.
    #[error("{0}")]
    Exhausted(String),
    /// A refusal by the rules of the member records (#144 S2-3c): definite, nothing was written.
    /// Only the refusal variants of `torngat_members::MemberError` are carried here (see the
    /// `From` below); the seam carries each with its fields (`seam.proto`'s `MemberFailure`).
    /// Its store errors are [`OpError::Store`], its records or keys that cannot be read
    /// [`OpError::Internal`] (but `Members.EndWait`'s: [`OpError::Refused`]).
    #[error(transparent)]
    Member(torngat_members::MemberError),
    #[error(transparent)]
    Store(#[from] StoreError),
    /// A record that does not decode, a key that cannot be made.
    #[error("{0}")]
    Internal(String),
    /// What was asked for is lost for good and is never made again (a formatted volume's key
    /// whose record is gone): definite, nothing was written. Its text is the caller's to show.
    #[error("{0}")]
    Lost(String),
    /// What the caller's request was decided from ([`Proof`]) is not as it was read: definite,
    /// nothing was written, but for a report time that `Members.EndWait` may have cleared before
    /// ([`end_member_wait`]). The caller decides the request again.
    #[error("what the request was decided from changed: send it again")]
    ProofMoved,
}

impl OpError {
    /// Whether its answer was lost: the store did not answer in time, or, across the seam's
    /// socket, the connection or the answer was lost ([`StoreError::Unavailable`]). The operation
    /// may or may not have done what it was asked, and the caller may ask again.
    ///
    /// Not the only unknown outcome: [`StoreError::Closed`], [`StoreError::Raft`] and
    /// [`StoreError::Io`] may leave a write done or not too, and are left out on purpose: the
    /// store is going away or failing, and nothing is asked again of it. Nor is
    /// [`OpError::Unavailable`] a definite "nothing written"; it is left out because the one
    /// caller, `Members.MakeController`'s (Q450 b), never gets it.
    pub fn is_lost_answer(&self) -> bool {
        matches!(self, OpError::Store(StoreError::Unavailable))
    }
}

impl From<torngat_members::MemberError> for OpError {
    /// By the error's kind (#144 S2-3c, owner's decision on review round 1): a refusal
    /// ([`torngat_members::MemberError::is_refusal`], which sorts every variant) is
    /// [`OpError::Member`], the store's error [`OpError::Store`], and what cannot be read or made
    /// (a record, a key, two current records of one node, a restore's or recovery's input)
    /// [`OpError::Internal`].
    fn from(e: torngat_members::MemberError) -> Self {
        match e {
            torngat_members::MemberError::Store(e) => OpError::Store(e),
            torngat_members::MemberError::ProofMoved => OpError::ProofMoved,
            e if e.is_refusal() => OpError::Member(e),
            e => OpError::Internal(e.to_string()),
        }
    }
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

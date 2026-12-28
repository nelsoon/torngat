//! The client secret of an organization's identity provider (#558, owner's decision Q829 a):
//! `Provider.SealSecret` and `Provider.OpenSecret`. The seam defines them; `torngat_controller`
//! implements them with the store and the platform key, and every controller's handle is given
//! that implementation. Apart from [`super::PlatformKeyOperations`], as the customers' API asks
//! these two and never for a volume's key.

use std::sync::Arc;

use torngat_api::Name;
use torngat_keys::Text;

use super::{OpFuture, Proof};

/// A provider of an organization as the caller read it: what is asked of it is done only while its
/// record is at that revision ([`super::OpError::Conflict`]), so the caller and the controller
/// program go by one and the same record.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderAt {
    pub organization: Name,
    pub provider: Name,
    pub revision: u64,
}

/// The operations on such a secret. Each checks on its own reads.
pub trait ProviderSecretOperations: Send + Sync {
    /// `Provider.SealSecret`: keeps `secret` for the provider in place of any it had, sealed for its
    /// issuer, its `web_client_id` and its `ca` as they are. Refused without a `web_client_id`. `by`
    /// is the caller's word. Written only while `proof` holds ([`super::OpError::ProofMoved`]).
    fn seal_provider_secret(
        &self,
        at: ProviderAt,
        secret: Arc<Text>,
        by: String,
        proof: Proof,
    ) -> OpFuture<'_, ()>;

    /// `Provider.OpenSecret`: the secret, for one request to the provider. Refused for one that is
    /// disabled or is not as it was when the secret was set; [`super::OpError::NotFound`] without one.
    fn open_provider_secret(&self, at: ProviderAt) -> OpFuture<'_, Text>;
}

/// Without the operations.
pub(crate) const NO_PROVIDER_SECRETS: &str =
    "this controller keeps no client secrets of identity providers";

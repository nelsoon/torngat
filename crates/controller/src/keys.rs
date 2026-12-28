//! Storage key layout shared with the API server (must stay identical).

use torngat_api::{Name, Scope};
use torngat_pki::{BOOT_POLICY_KEY, TPM_POLICY_KEY};
use torngat_seam::record;
use torngat_store::{Key, KeyError, Prefix};
use uuid::Uuid;

// These four are built, and read back, in [`torngat_seam::record`].

pub fn instance(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    record::instance_key(scope, name)
}

pub fn volume(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    record::volume_key(scope, name)
}

pub fn image(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    record::image_key(scope, name)
}

pub fn network(scope: &Scope, name: &Name) -> Result<Key, KeyError> {
    record::network_key(scope, name)
}

/// Prefix of every instance in every project (`compute/orgs`).
pub fn all_instances() -> Result<Prefix, KeyError> {
    Prefix::new("compute", ["orgs"])
}

pub fn node(name: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["nodes", name.as_str()])
}

pub fn nodes() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["nodes"])
}

/// The operation `id` of `scope`, a project or the platform ([`torngat_seam::operation_key`]).
pub fn operation(scope: &Scope, id: Uuid) -> Result<Key, KeyError> {
    torngat_seam::operation_key(scope, id)
}

/// Prefix of every operation, of the projects and of the platform.
pub fn all_operations() -> Result<Prefix, KeyError> {
    Prefix::new("ops", ["operations"])
}

/// Past every operation beside the one at the key `operation`, of the same project or of the platform:
/// at the last id there can be.
pub fn after_operations_beside(operation: &Key) -> Result<Key, KeyError> {
    let last = Uuid::max().hyphenated().to_string();
    let beside = operation.as_str().rsplit_once('/');
    Key::try_from(format!("{}/{last}", beside.map_or("", |(all, _)| all)))
}

/// The record of the request id `request` of a create of `target` in the project of the operation at the
/// key `operation`, which the API server writes (`RequestId` in `crates/apiserver/src/creates.rs`): an
/// image's in a family of its own, else an instance's.
pub fn request_of(operation: &Key, target: &str, request: Uuid) -> Result<Key, KeyError> {
    let family = match target.rsplit('/').nth(1) {
        Some("images") => "imagerequests",
        _ => "requests",
    };
    let id = request.hyphenated().to_string();
    let mut segs: Vec<&str> = operation.as_str().split('/').skip(1).collect();
    if let [of, .., last] = &mut segs[..] {
        (*of, *last) = (family, &id);
    }
    Key::new("ops", segs)
}

/// Credential record of an enrolled node ([`torngat_pki::NodeIdentity`]).
pub fn node_identity(name: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["nodeidentities", name.as_str()])
}

pub fn node_identities() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["nodeidentities"])
}

/// A node registered in advance ([`torngat_api::registration::NodeRegistration`], #74, #167), by
/// the node's future name: read and used up by the join of that name. The API server writes it
/// (same layout in `crates/apiserver/src/platform/registrations.rs`).
pub fn node_registration(name: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["noderegistrations", name.as_str()])
}

/// A join token record ([`torngat_pki::JoinTokenRecord`]), by token id.
pub fn join_token(id: &str) -> Result<Key, KeyError> {
    Key::new("platform", ["jointokens", id])
}

pub fn join_tokens() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["jointokens"])
}

/// The cluster's node key policy ([`torngat_pki::TpmPolicy`]).
pub fn tpm_policy() -> Result<Key, KeyError> {
    Key::new(TPM_POLICY_KEY.0, TPM_POLICY_KEY.1)
}

/// The cluster's boot policy ([`torngat_pki::BootPolicy`]).
pub fn boot_policy() -> Result<Key, KeyError> {
    Key::new(BOOT_POLICY_KEY.0, BOOT_POLICY_KEY.1)
}

/// The last check of a node's boot ([`torngat_pki::BootRecord`]).
pub fn boot_record(name: &Name) -> Result<Key, KeyError> {
    let (keyspace, path) = torngat_pki::boot_record_path(name);
    Key::new(keyspace, path)
}

/// The image settings ([`torngat_api::settings::ImageSettings`]).
pub fn image_settings() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "images"])
}

/// Where nodes take their `Sync` stream ([`torngat_api::settings::NodeStreams`], #144 7d).
pub fn node_streams() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "nodestreams"])
}

/// The node write budget's setting ([`torngat_api::settings::NodeWrites`], #158).
pub fn node_writes() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "nodewrites"])
}

pub fn storage_pool(name: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["storagepools", name.as_str()])
}

/// Every image, of the platform and of every project.
pub fn all_images() -> Result<Prefix, KeyError> {
    Prefix::new("images", [])
}

/// Prefix of every project's images (`images/orgs`): no platform image.
pub fn project_images() -> Result<Prefix, KeyError> {
    Prefix::new("images", ["orgs"])
}

pub fn all_keys() -> Result<Prefix, KeyError> {
    Prefix::new("keys", [])
}

/// The record of an organization's identity provider, which the customers' API makes.
pub fn provider(org: &Name, name: &Name) -> Result<Key, KeyError> {
    Key::new("iam", ["orgs", org.as_str(), "providers", name.as_str()])
}

/// Which platform key the cluster uses ([`crate::volume_keys::PlatformKeyRecord`]).
pub fn platform_key() -> Result<Key, KeyError> {
    Key::new("keys", ["platform"])
}

/// How backups are encrypted ([`torngat_keys::Recovery`]).
pub fn recovery() -> Result<Key, KeyError> {
    Key::new("keys", ["recovery"])
}

/// The wrapped key of the platform's own volumes ([`crate::volume_keys::PlatformScopeKeyRecord`]).
/// A project's is at [`project_key`].
pub fn platform_scope_key() -> Result<Key, KeyError> {
    Key::new("keys", ["projects", "platform"])
}

/// A project's wrapped key ([`torngat_seam::project_key`]), by the project's uid.
pub fn project_key(uid: Uuid) -> Result<Key, KeyError> {
    torngat_seam::project_key::key(uid)
}

/// A volume's wrapped key ([`crate::volume_keys::VolumeKeyRecord`]), by the volume's uid.
pub fn volume_key(uid: Uuid) -> Result<Key, KeyError> {
    Key::new("keys", ["volumes", &uid.hyphenated().to_string()])
}

pub fn volume_keys() -> Result<Prefix, KeyError> {
    Prefix::new("keys", ["volumes"])
}

pub fn storage_pools() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["storagepools"])
}

pub fn volume_type(name: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["volumetypes", name.as_str()])
}

pub fn volume_types() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["volumetypes"])
}

/// Every volume, of the platform and of every project.
pub fn all_volumes() -> Result<Prefix, KeyError> {
    Prefix::new("storage", [])
}

/// Every network of every project (`network/orgs`): not the whole keyspace, which holds the
/// provider networks' allocation records too ([`provider_allocations`]).
pub fn all_networks() -> Result<Prefix, KeyError> {
    Prefix::new("network", ["orgs"])
}

/// The address allocations of the provider network `name` ([`torngat_seam::allocations`]).
pub fn provider_allocations(name: &Name) -> Result<Key, KeyError> {
    torngat_seam::allocations::key(name)
}

/// Every provider network's allocation record.
pub fn all_provider_allocations() -> Result<Prefix, KeyError> {
    torngat_seam::allocations::prefix()
}

pub fn provider_network(name: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["providernetworks", name.as_str()])
}

pub fn provider_networks() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["providernetworks"])
}

pub fn host_networks() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["hostnetworks"])
}

pub fn host_network(name: &Name) -> Result<Key, KeyError> {
    Key::new("platform", ["hostnetworks", name.as_str()])
}

/// The identifier of the store's history (`crate::sync_history`): made by `init`, replaced by a
/// restore.
pub fn sync_history() -> Result<Key, KeyError> {
    Key::new("platform", ["synchistory"])
}

/// The prefix of [`sync_history`]: the key itself.
pub fn sync_history_prefix() -> Result<Prefix, KeyError> {
    Prefix::new("platform", ["synchistory"])
}

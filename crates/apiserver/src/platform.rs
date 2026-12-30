//! The operators' side of the API: the handlers of `/v1/platform/...`, of the version and of the
//! roles that every platform has, a file for each kind of object. What both sides use is in the
//! customers' files and the crate's others.

pub(crate) mod access_requests;
pub(crate) mod admin_keys;
pub(crate) mod backup;
pub(crate) mod host_networks;
pub(crate) mod identity_providers;
pub(crate) mod images;
pub(crate) mod join_tokens;
pub(crate) mod members;
pub(crate) mod node_records;
pub(crate) mod nodes;
pub(crate) mod operations;
pub(crate) mod organizations;
pub(crate) mod placement;
pub(crate) mod pools;
pub(crate) mod provider_networks;
pub(crate) mod quotas;
pub(crate) mod registrations;
pub(crate) mod removals;
pub(crate) mod renewal_tokens;
pub(crate) mod roles;
pub(crate) mod settings;
pub(crate) mod state;
pub(crate) mod super_admin_codes;
pub(crate) mod super_admin_status;
pub(crate) mod suspensions;
pub(crate) mod version;
pub(crate) mod volume_types;

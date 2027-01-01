//! For tests, here and in the crates that serve or read the views: the stored object of each
//! tenant kind with every field set, and the pinned lists of what its view shows and hides.
//!
//! The objects are written out field by field, each with a value that is not left out of the
//! JSON: a field added to a stored type does not compile here until it is given one, and is then
//! in neither list until somebody decides. Of each kind there is one object, and a list that also
//! has every variant of every enum its view shows (`every!`). What only the operator may read holds one of
//! [`MARKERS`] where its type can.

use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

use serde_json::Value;
use time::OffsetDateTime;
use uuid::Uuid;

use crate::access::{
    AccessRequest, AccessRequestKind, AccessRequestState, Actor, ApprovedAccess, AskedAccess,
    Eligibility, EligibilityMeta, EligibilitySpec, EligibilityStatus, EndCause, EndedAccess,
    Member,
};
use crate::compute::{
    BootDisk, Capability, DiskRef, ImageRef, Instance, InstancePhase, InstanceSpec, InstanceStatus,
    PowerState, Runtime,
};
use crate::condition::{Condition, ConditionTag, ConditionTagValue};
use crate::constraints::{
    ComputeConstraints, Constraints, ConstraintsSpec, MaxInstance, NetworkConstraints,
    ProjectImages, StorageConstraints,
};
use crate::custom_constraint::{ConstrainedKind, ConstrainedMethod, CustomConstraintView};
use crate::deny::{
    DenyPrincipal, DenyRule, DenyRuleMeta, DenyRuleSpec, DenyRuleState, DenyRuleStatus, NamedUser,
    NamedUserState, PermissionSet,
};
use crate::external::{
    AccountTrust, AgreementState, AllowedExternal, ExternalAgreement, ExternalId,
};
use crate::group::{Group, GroupMeta, GroupSpec, GroupStatus};
use crate::iam::{
    AccountOwner, AccountRef, Identity, Node, NodeKind, NotApplied, Origin, Policy, Principal,
    Role, RoleBinding, RoleBindingMeta, RoleBindingSpec, RoleBindingStatus, RoleName, RoleOwner,
    ServiceAccount, ServiceAccountKey, ServiceAccountMeta, ServiceAccountSpec,
    ServiceAccountStatus, UsableFrom,
};
use crate::identity::{
    IdentityProvider, IdentityProviderSpec, IdentityProviderStatus, SubjectClaim, TokenAlgorithm,
};
use crate::image::{Checksum, Image, ImageFormat, ImagePhase, ImageSource, ImageSpec, ImageStatus};
use crate::meta::Cell;
use crate::network::{
    Cidr, InterfaceRef, InterfaceStatus, IpPool, IpRange, Network, NetworkSpec, NetworkStatus,
    PoolScope, ProviderNetwork, ProviderNetworkSpec,
};
use crate::storage::{
    Burst, DiskLimits, Fill, Grant, Held, Limit, PoolRef, Volume, VolumeMode, VolumeOwner,
    VolumePhase, VolumeSpec, VolumeStatus, VolumeType, VolumeTypeSpec, VolumeUse,
};
use crate::suspension::{
    ENFORCED, Resumed, SuspendedInstances, Suspension, SuspensionChange, SuspensionDeletes,
    SuspensionLevel, SuspensionTerms,
};
use crate::tag::{TagBinding, TagKey, TagValue};
use crate::tenancy::{
    Folder, FolderSpec, FolderStatus, Organization, OrganizationSpec, OrganizationStatus, Project,
    ProjectSpec, ProjectStatus, TenancyPhase,
};
use crate::user::{User, UserMeta, UserPasskey, UserSpec, UserState, UserStatus};
use crate::view::{Deleted, Upload, UploadPart};
use crate::{Name, ObjectMeta, Scope};

const MARKER_UID: &str = "0193b2a4-dead-7000-8000-00000000dead";
const MARKER_BYTES: u64 = 7_340_917_340_917;

/// Texts found in the stored objects below, in fields a view hides, and in no view of them.
pub const MARKERS: [&str; 7] = [
    "marker-cell",
    "marker-node",
    "marker-pool",
    "marker-message",
    MARKER_UID,
    // `MARKER_BYTES`, as the JSON has it.
    "7340917340917",
    // The runtime.
    "cloud_hypervisor",
];

// The pinned lists: per kind, the [`paths`] its view shows, and those of the stored object it
// hides. Together they are every path of the stored object. The metadata's, the same for every
// kind, are in `META_SHOWN` and `META_HIDDEN`.

pub const META_SHOWN: &[&str] = &[
    "metadata.create_time",
    "metadata.delete_time",
    "metadata.etag",
    "metadata.generation",
    "metadata.labels.*",
    "metadata.name",
    "metadata.scope.kind",
    "metadata.scope.org",
    "metadata.scope.project",
    "metadata.uid",
    "metadata.update_time",
];

pub const META_HIDDEN: &[&str] = &["metadata.cell"];

pub const INSTANCE_SHOWN: &[&str] = &[
    "spec.boot_disk.image.name",
    "spec.boot_disk.image.platform",
    "spec.boot_disk.keep",
    "spec.boot_disk.size_gib",
    "spec.boot_disk.volume_type",
    "spec.capabilities[]",
    "spec.claims[]",
    "spec.disks[].volume",
    "spec.interfaces[].network",
    "spec.memory_mib",
    "spec.power_state",
    "spec.ssh_keys[]",
    "spec.user_data",
    "spec.vcpus",
    "status.interfaces[].ip",
    "status.interfaces[].mac",
    "status.interfaces[].network",
    "status.interfaces[].network_uid",
    "status.message",
    "status.observed_generation",
    "status.pending_operation",
    "status.phase",
];

pub const INSTANCE_HIDDEN: &[&str] = &[
    "status.node",
    "status.node_uid",
    "status.parked",
    "status.runtime",
    "status.start_asked",
];

pub const VOLUME_SHOWN: &[&str] = &[
    "spec.delete_protection",
    "spec.size_gib",
    "spec.volume_type",
    "status.attached_to",
    "status.fill.image",
    "status.filled",
    "status.message",
    "status.owner.delete_with_it",
    "status.owner.image",
    "status.owner.instance",
    "status.pending_operation",
    "status.phase",
    "status.size_bytes",
];

pub const VOLUME_HIDDEN: &[&str] = &[
    "status.epoch",
    "status.fill.size_bytes",
    "status.fill.volume",
    "status.format_started",
    "status.formatted",
    "status.granted_bytes",
    "status.grants[].ending",
    "status.grants[].epoch",
    "status.grants[].for.instance",
    "status.grants[].mode",
    "status.grants[].node_uid",
    "status.held[].epoch",
    "status.held[].mode",
    "status.held[].node_uid",
    "status.open",
    "status.pool.name",
    "status.pool.uid",
];

pub const IMAGE_SHOWN: &[&str] = &[
    "spec.description",
    "spec.source.checksum.sha256",
    "spec.source.checksum.sha512",
    "spec.source.url",
    "spec.volume_type",
    "status.download_bytes",
    "status.format",
    "status.message",
    "status.pending_operation",
    "status.phase",
    "status.progress_time",
    "status.size_bytes",
    "status.uploaded",
];

pub const IMAGE_HIDDEN: &[&str] = &["status.node", "status.node_uid"];

pub const NETWORK_SHOWN: &[&str] = &[
    "spec.private.cidr",
    "spec.provider.network",
    "status.allocations.*",
];

pub const NETWORK_HIDDEN: &[&str] = &["status.message"];

/// The description and the labels too, which the operator writes at the create (owner's decision
/// Q663 a).
pub const ORGANIZATION_SHOWN: &[&str] = &[
    "spec.cli_session_seconds",
    "spec.description",
    "spec.display_name",
    "spec.web_session_seconds",
    "status.phase",
];

// An organization, a folder, a project and an identity provider hide only what `META_HIDDEN` has.
pub const ORGANIZATION_HIDDEN: &[&str] = &[];

pub const FOLDER_SHOWN: &[&str] = &[
    "spec.description",
    "spec.display_name",
    "spec.parent",
    "status.ancestors[]",
    "status.phase",
];

pub const FOLDER_HIDDEN: &[&str] = &[];

pub const PROJECT_SHOWN: &[&str] = &[
    "spec.description",
    "spec.display_name",
    "spec.parent",
    "status.ancestors[]",
    "status.phase",
];

pub const PROJECT_HIDDEN: &[&str] = &[];

pub const IDENTITY_PROVIDER_SHOWN: &[&str] = &[
    "spec.algorithms[]",
    "spec.audiences[]",
    "spec.ca",
    "spec.disabled",
    "spec.groups_are_names",
    "spec.groups_claim",
    "spec.issuer",
    "spec.keys_generation",
    "spec.max_token_age_seconds",
    "spec.scopes[]",
    "spec.subject_claim",
    "spec.tokens_not_before",
    "spec.web_client_id",
    "status.keys_generation",
    "status.keys_time",
];

pub const IDENTITY_PROVIDER_HIDDEN: &[&str] = &[];

/// What a provider's view shows beside it, of a record of its own.
pub const IDENTITY_PROVIDER_APART: &[&str] = &[
    "status.web_client_secret",
    "status.web_client_secret_set_time",
];

/// The fields of a [`RoleBinding`] of a predefined role on a project.
pub const ROLE_BINDING_SHOWN: &[&str] = &[
    "metadata.create_time",
    "metadata.created_by",
    "metadata.node.kind",
    "metadata.node.org",
    "metadata.node.project",
    "metadata.node_uid",
    "metadata.origin",
    "metadata.request",
    "metadata.uid",
    "spec.condition.formula",
    "spec.condition.tags[].key",
    "spec.condition.tags[].key_uid",
    "spec.condition.tags[].values[].name",
    "spec.condition.tags[].values[].uid",
    "spec.condition.title",
    "spec.principal.id",
    "spec.principal.kind",
    "spec.principal.organization",
    "spec.principal.organization_uid",
    "spec.principal.provider",
    "spec.principal.provider_uid",
    "spec.role",
    "spec.role_owner",
    "spec.role_uid",
    "status.applies",
    "status.reason",
    "status.user_name",
];

/// The fields of the role bindings that count on a node ([`policy`]), all shown.
pub const POLICY_SHOWN: &[&str] = &[
    "bindings[].metadata.create_time",
    "bindings[].metadata.created_by",
    "bindings[].metadata.node.kind",
    "bindings[].metadata.node.org",
    "bindings[].metadata.node.project",
    "bindings[].metadata.node_uid",
    "bindings[].metadata.origin",
    "bindings[].metadata.request",
    "bindings[].metadata.uid",
    "bindings[].spec.condition.formula",
    "bindings[].spec.condition.tags[].key",
    "bindings[].spec.condition.tags[].key_uid",
    "bindings[].spec.condition.tags[].values[].name",
    "bindings[].spec.condition.tags[].values[].uid",
    "bindings[].spec.condition.title",
    "bindings[].spec.principal.id",
    "bindings[].spec.principal.kind",
    "bindings[].spec.principal.organization",
    "bindings[].spec.principal.organization_uid",
    "bindings[].spec.principal.provider",
    "bindings[].spec.principal.provider_uid",
    "bindings[].spec.role",
    "bindings[].spec.role_owner",
    "bindings[].spec.role_uid",
    "bindings[].status.applies",
    "bindings[].status.reason",
    "bindings[].status.user_name",
    "etag",
    "inherited_hidden",
    "node.kind",
    "node.org",
    "node.project",
];

/// The fields of an eligibility ([`eligibility`]), all shown.
pub const ELIGIBILITY_SHOWN: &[&str] = &[
    "metadata.create_time",
    "metadata.created_by",
    "metadata.node.kind",
    "metadata.node.org",
    "metadata.node.project",
    "metadata.node_uid",
    "metadata.uid",
    "spec.approvers[].id",
    "spec.approvers[].kind",
    "spec.approvers[].provider",
    "spec.approvers[].provider_uid",
    "spec.max_seconds",
    "spec.principal.id",
    "spec.principal.kind",
    "spec.principal.provider",
    "spec.principal.provider_uid",
    "spec.role",
    "spec.role_owner",
    "spec.role_uid",
    "status.approvers[].applies",
    "status.approvers[].reason",
    "status.approvers[].user_name",
    "status.principal.applies",
    "status.principal.reason",
    "status.principal.user_name",
];

/// The fields of a request for a role for a time ([`access_request`]) that its view shows.
pub const ACCESS_REQUEST_SHOWN: &[&str] = &[
    "answer_by",
    "approved.binding",
    "approved.by",
    "approved.node.kind",
    "approved.node.org",
    "approved.node.project",
    "approved.node_uid",
    "approved.role",
    "approved.seconds",
    "approved.time",
    "approved.until",
    "approved.who.id",
    "approved.who.kind",
    "approved.who.provider",
    "approved.who.provider_uid",
    "asked.node.kind",
    "asked.node.org",
    "asked.node.project",
    "asked.node_uid",
    "asked.role",
    "asked.role_owner",
    "asked.role_uid",
    "asked.seconds",
    "asker.id",
    "asker.kind",
    "asker.provider",
    "asker.provider_uid",
    "eligibility",
    "ended.by",
    "ended.cause",
    "ended.time",
    "ended.who.kind",
    "etag",
    "kind",
    "local_users[].id",
    "local_users[].name",
    "local_users[].state",
    "reason",
    "reference",
    "request_time",
    "state",
    "uid",
];

/// The fields of a request of the platform's support as the operators read it.
pub const SUPPORT_REQUEST_SHOWN: &[&str] = &[
    "answer_by",
    "approved.node.kind",
    "approved.node.org",
    "approved.node.project",
    "approved.node_uid",
    "approved.role",
    "approved.seconds",
    "approved.time",
    "approved.until",
    "asked.node.kind",
    "asked.node.org",
    "asked.node.project",
    "asked.node_uid",
    "asked.role",
    "asked.seconds",
    "ended.cause",
    "ended.key.fingerprint",
    "ended.key.name",
    "ended.time",
    "etag",
    "key.fingerprint",
    "key.name",
    "reason",
    "reference",
    "request_time",
    "state",
    "uid",
];

/// The administrator's key that ended it.
pub const ACCESS_REQUEST_HIDDEN: &[&str] = &["ended.who.fingerprint", "ended.who.label"];

/// The fields of a deny rule ([`deny_rule`]), all shown.
pub const DENY_RULE_SHOWN: &[&str] = &[
    "metadata.create_time",
    "metadata.created_by",
    "metadata.etag",
    "metadata.name",
    "metadata.node.kind",
    "metadata.node.org",
    "metadata.node.project",
    "metadata.node_uid",
    "metadata.uid",
    "spec.condition.formula",
    "spec.condition.tags[].key",
    "spec.condition.tags[].key_uid",
    "spec.condition.tags[].values[].name",
    "spec.condition.tags[].values[].uid",
    "spec.condition.title",
    "spec.except[].account",
    "spec.except[].account_uid",
    "spec.except[].id",
    "spec.except[].kind",
    "spec.except[].organization",
    "spec.except[].organization_uid",
    "spec.except[].owner.kind",
    "spec.except[].owner.org",
    "spec.except[].owner.project",
    "spec.except[].provider",
    "spec.except[].provider_uid",
    "spec.permissions[]",
    "spec.principals[].account",
    "spec.principals[].account_uid",
    "spec.principals[].id",
    "spec.principals[].kind",
    "spec.principals[].organization",
    "spec.principals[].organization_uid",
    "spec.principals[].owner.kind",
    "spec.principals[].owner.org",
    "spec.principals[].owner.project",
    "spec.principals[].provider",
    "spec.principals[].provider_uid",
    "spec.sets[]",
    "status.local_users[].id",
    "status.local_users[].name",
    "status.local_users[].state",
    "status.state",
];

/// The fields of the constraints of an organization ([`constraints`]), all shown.
pub const CONSTRAINTS_SHOWN: &[&str] = &[
    "etag",
    "spec.compute.max_instance.memory_mib",
    "spec.compute.max_instance.vcpus",
    "spec.compute.project_images",
    "spec.network.external_networks",
    "spec.storage.max_volume_gib",
    "unreadable",
    "update_time",
];

/// The fields of a custom constraint ([`custom_constraint`]), all shown.
pub const CUSTOM_CONSTRAINT_SHOWN: &[&str] = &[
    "create_time",
    "etag",
    "expression",
    "kind",
    "message",
    "name",
    "on[]",
    "update_time",
];

/// The fields of what an organization is shown of its super admin ([`super_admin`]).
pub const SUPER_ADMIN_ACCOUNT_SHOWN: &[&str] = &[
    "changes",
    "code_expire_time",
    "counter_back_time",
    "passkeys[].create_time",
    "passkeys[].last_use_time",
    "passkeys[].name",
    "state",
    "uses",
];

pub fn super_admin() -> crate::passkey::SuperAdminAccount {
    let at = time::OffsetDateTime::UNIX_EPOCH;
    crate::passkey::SuperAdminAccount {
        state: crate::passkey::SuperAdminState::Blocked,
        code_expire_time: Some(at),
        passkeys: vec![crate::passkey::SuperAdminPasskey {
            name: "safe".to_owned(),
            create_time: at,
            last_use_time: Some(at),
        }],
        uses: 2,
        changes: 1,
        counter_back_time: Some(at),
    }
}

/// The fields of what an organization is shown of its quota ([`organization_quota`]).
pub const ORGANIZATION_QUOTA_SHOWN: &[&str] = &[
    "in_force.images",
    "in_force.instances",
    "in_force.memory_mib",
    "in_force.networks",
    "in_force.projects",
    "in_force.storage_gib",
    "in_force.vcpus",
    "in_force.volumes",
    "limits.images",
    "limits.instances",
    "limits.memory_mib",
    "limits.networks",
    "limits.projects",
    "limits.storage_gib",
    "limits.vcpus",
    "limits.volumes",
    "organization",
    "over[]",
    "usage.images",
    "usage.instances",
    "usage.memory_mib",
    "usage.networks",
    "usage.projects",
    "usage.storage_gib",
    "usage.unreadable",
    "usage.vcpus",
    "usage.volumes",
];

pub fn organization_quota() -> crate::quota::OrganizationQuotaView {
    let limits = crate::quota::QuotaLimits::new(|_| Some(crate::quota::QuotaLimit::At(0)));
    crate::quota::OrganizationQuotaView {
        organization: name("acme"),
        limits,
        in_force: limits,
        usage: crate::quota::QuotaUsage {
            instances: 1,
            vcpus: 2,
            memory_mib: 3,
            volumes: 4,
            storage_gib: 5,
            images: 6,
            networks: 7,
            projects: 8,
            unreadable: 9,
        },
        over: vec![crate::quota::QuotaName::Vcpus],
    }
}

/// The fields of what a project is shown of the quota ([`project_quota`]): nothing of what the
/// organization holds.
pub const PROJECT_QUOTA_SHOWN: &[&str] = &[
    "etag",
    "limits.images",
    "limits.instances",
    "limits.memory_mib",
    "limits.networks",
    "limits.storage_gib",
    "limits.vcpus",
    "limits.volumes",
    "organization",
    "organization_limits.images",
    "organization_limits.instances",
    "organization_limits.memory_mib",
    "organization_limits.networks",
    "organization_limits.projects",
    "organization_limits.storage_gib",
    "organization_limits.vcpus",
    "organization_limits.volumes",
    "over[]",
    "project",
    "unreadable",
    "usage.images",
    "usage.instances",
    "usage.memory_mib",
    "usage.networks",
    "usage.storage_gib",
    "usage.unreadable",
    "usage.vcpus",
    "usage.volumes",
];

pub fn project_quota() -> crate::quota::ProjectQuotaView {
    crate::quota::ProjectQuotaView {
        organization: name("acme"),
        project: name("web"),
        limits: crate::quota::ProjectQuotaLimits {
            instances: Some(0),
            vcpus: Some(0),
            memory_mib: Some(0),
            volumes: Some(0),
            storage_gib: Some(0),
            images: Some(0),
            networks: Some(0),
        },
        over: vec![crate::quota::QuotaName::Vcpus],
        usage: Some(crate::quota::ProjectQuotaUsage {
            instances: 1,
            vcpus: 2,
            memory_mib: 3,
            volumes: 4,
            storage_gib: 5,
            images: 6,
            networks: 7,
            unreadable: 8,
        }),
        organization_limits: Some(organization_quota().limits),
        etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
        unreadable: true,
    }
}

/// The fields of a tag key ([`tag_key`]), all shown.
pub const TAG_KEY_SHOWN: &[&str] = &[
    "create_time",
    "description",
    "etag",
    "name",
    "uid",
    "unreadable",
    "values[].description",
    "values[].name",
    "values[].uid",
];

/// The fields of a tag on a project ([`tag_binding`]), all shown.
pub const TAG_BINDING_SHOWN: &[&str] = &[
    "key",
    "key_uid",
    "node.kind",
    "node.org",
    "node.project",
    "value",
    "value_uid",
];

/// The fields of what an organization says of another ([`external_agreement`]), all shown.
pub const EXTERNAL_AGREEMENT_SHOWN: &[&str] = &[
    "etag",
    "inbound_access",
    "inbound_state",
    "name",
    "outbound_access",
    "outbound_state",
    "unreadable",
    "update_time",
];

/// The fields of another organization that a service account may act in ([`allowed_outside`]), all shown.
pub const ALLOWED_EXTERNAL_SHOWN: &[&str] = &[
    "etag",
    "external_id",
    "external_id_time",
    "name",
    "unreadable",
];

/// The fields of a role ([`role`]), all shown.
pub const ROLE_SHOWN: &[&str] = &[
    "create_time",
    "created_by",
    "description",
    "etag",
    "granted_on[]",
    "inactive_permissions[]",
    "name",
    "owner",
    "permissions[]",
    "same_name_as_predefined",
    "title",
    "uid",
    "unreadable",
    "update_time",
    "updated_by",
];

/// The fields of a [`ServiceAccount`] of a project.
pub const SERVICE_ACCOUNT_SHOWN: &[&str] = &[
    "metadata.create_time",
    "metadata.created_by",
    "metadata.etag",
    "metadata.name",
    "metadata.owner.kind",
    "metadata.owner.org",
    "metadata.owner.project",
    "metadata.owner_uid",
    "metadata.uid",
    "spec.disabled",
    "spec.usable_from.addresses[]",
    "status.keys[].create_time",
    "status.keys[].created_by",
    "status.keys[].expire_time",
    "status.keys[].fingerprint",
    "status.keys[].name",
    "status.trusts[].account",
    "status.trusts[].create_time",
    "status.trusts[].created_by",
    "status.trusts[].external_id",
    "status.trusts[].organization",
    "status.unreadable",
];

/// The fields of a local [`User`].
pub const USER_SHOWN: &[&str] = &[
    "metadata.create_time",
    "metadata.created_by",
    "metadata.etag",
    "metadata.name",
    "metadata.uid",
    "spec.display_name",
    "status.code_expire_time",
    "status.groups[]",
    "status.passkeys[].create_time",
    "status.passkeys[].last_use_time",
    "status.passkeys[].name",
    "status.state",
];

/// The fields of a [`Group`] of local users.
pub const GROUP_SHOWN: &[&str] = &[
    "metadata.create_time",
    "metadata.created_by",
    "metadata.etag",
    "metadata.name",
    "metadata.uid",
    "spec.display_name",
    "status.member_count",
];

/// The fields of a [`crate::group::GroupMember`].
pub const GROUP_MEMBER_SHOWN: &[&str] = &["name", "uid"];

/// The fields of an operation ([`crate::Operation::sample`]), all shown: it is its own view.
pub const OPERATION_SHOWN: &[&str] = &[
    "create_time",
    "done",
    "end_time",
    "error.code",
    "error.message",
    "error.reason",
    "id",
    "message",
    "name",
    "project_uid",
    "request_id",
    "target",
    "verb",
];

/// The fields of an [`Upload`], and of an [`UploadPart`] alone.
pub const UPLOAD_SHOWN: &[&str] = &["parts[].bytes", "parts[].part", "uploaded"];
pub const UPLOAD_PART_SHOWN: &[&str] = &["bytes", "part"];

/// The fields of a [`Deleted`].
pub const DELETED_SHOWN: &[&str] = &["cleanup"];

/// Of a [`Suspension`]: what the customer reads, and what is the operator's.
pub const SUSPENSION_SHOWN: &[&str] = &[
    "deletes",
    "enforced[]",
    "level",
    "not_enforced_yet[]",
    "object_uid",
    "organization",
    "project",
    "reason",
    "time",
    "uid",
];

pub const SUSPENSION_HIDDEN: &[&str] = &[
    "by",
    "changes[].by",
    "changes[].from.deletes",
    "changes[].from.level",
    "changes[].reason",
    "changes[].time",
    "changes[].to.deletes",
    "changes[].to.level",
    "etag",
    "instances.nodes[]",
    "instances.not_placed",
    "instances.not_reported_stopped",
    "instances.reported_stopped",
    "instances.total",
    "note",
    "resumed.by",
    "resumed.reason",
    "resumed.time",
];

// The catalog's items. All of these objects are the operator's, so the hidden lists are the long ones.

pub const CATALOG_META_SHOWN: &[&str] = &["metadata.create_time", "metadata.name", "metadata.uid"];

pub const CATALOG_META_HIDDEN: &[&str] = &[
    "metadata.cell",
    "metadata.delete_time",
    "metadata.etag",
    "metadata.generation",
    "metadata.labels.*",
    "metadata.scope.kind",
    "metadata.update_time",
];

pub const CATALOG_IMAGE_SHOWN: &[&str] = &["spec.description", "status.size_bytes"];

pub const CATALOG_IMAGE_HIDDEN: &[&str] = &[
    "spec.source.checksum.sha256",
    "spec.source.url",
    "spec.volume_type",
    "status.download_bytes",
    "status.format",
    "status.message",
    "status.node",
    "status.node_uid",
    "status.pending_operation",
    "status.phase",
    "status.progress_time",
    "status.uploaded",
];

pub const CATALOG_VOLUME_TYPE_SHOWN: &[&str] = &[
    "spec.description",
    "spec.limits.burst.factor",
    "spec.limits.burst.seconds",
    "spec.limits.bytes_per_sec.max",
    "spec.limits.bytes_per_sec.min",
    "spec.limits.bytes_per_sec.per_gib",
    "spec.limits.bytes_per_sec.value",
    "spec.limits.iops.max",
    "spec.limits.iops.min",
    "spec.limits.iops.per_gib",
    "spec.limits.iops.value",
    "spec.limits.read_bytes_per_sec.max",
    "spec.limits.read_bytes_per_sec.min",
    "spec.limits.read_bytes_per_sec.per_gib",
    "spec.limits.read_bytes_per_sec.value",
    "spec.limits.read_iops.max",
    "spec.limits.read_iops.min",
    "spec.limits.read_iops.per_gib",
    "spec.limits.read_iops.value",
    "spec.limits.write_bytes_per_sec.max",
    "spec.limits.write_bytes_per_sec.min",
    "spec.limits.write_bytes_per_sec.per_gib",
    "spec.limits.write_bytes_per_sec.value",
    "spec.limits.write_iops.max",
    "spec.limits.write_iops.min",
    "spec.limits.write_iops.per_gib",
    "spec.limits.write_iops.value",
];

// The object has no status: it is stored as `null`.
pub const CATALOG_VOLUME_TYPE_HIDDEN: &[&str] = &["spec.pools[]", "status"];

pub const CATALOG_NETWORK_SHOWN: &[&str] = &["spec.pool.scope"];

pub const CATALOG_NETWORK_HIDDEN: &[&str] = &[
    "spec.dns[]",
    "spec.egress",
    "spec.physnet",
    "spec.pool.cidr",
    "spec.pool.first",
    "spec.pool.gateway",
    "spec.pool.last",
    "spec.tenants",
    "spec.vlan",
    "status.allocations.*",
    "status.message",
];

/// The path of every value in `v`: names joined by dots, `[]` for the entries of an array, `*`
/// for a key that is data (a label's, an address), not a field.
pub fn paths(v: &Value) -> BTreeSet<String> {
    let mut out = BTreeSet::from([]);
    walk(v, "", &mut out);
    out
}

fn walk(v: &Value, at: &str, out: &mut BTreeSet<String>) {
    match v {
        Value::Object(o) if !o.is_empty() => {
            let keys_are_data = ["metadata.labels", "status.allocations"]
                .iter()
                .any(|p| at.ends_with(p));
            let dot = if at.is_empty() { "" } else { "." };
            for (k, v) in o {
                let k = if keys_are_data { "*" } else { k };
                walk(v, &format!("{at}{dot}{k}"), out);
            }
        }
        Value::Array(a) if !a.is_empty() => {
            for v in a {
                walk(v, &format!("{at}[]"), out);
            }
        }
        _ => {
            out.insert(at.to_owned());
        }
    }
}

/// Every variant of an enum, by name, or as `pattern => value` where a variant has fields. A
/// variant that is not listed does not compile: the list is also an exhaustive `match`.
macro_rules! every {
    ($t:ident: $($v:ident),+) => {
        every!($t: $($t::$v => $t::$v),+)
    };
    ($t:ident: $($p:pat => $v:expr),+) => {{
        let _ = |v: $t| match v { $($p => ()),+ };
        [$($v),+]
    }};
}

/// Every form of a scope. A view would show any.
pub fn scopes() -> [Scope; 3] {
    every!(Scope:
        Scope::Platform => Scope::Platform,
        Scope::Organization { org: _ } => in_organization(),
        Scope::Project { org: _, project: _ } => in_project()
    )
}

fn in_organization() -> Scope {
    Scope::Organization { org: name("acme") }
}

fn in_project() -> Scope {
    Scope::Project {
        org: name("acme"),
        project: name("web"),
    }
}

/// Adds to `all` a copy of its first object for each of `values`, changed by `set`.
fn vary<O: Clone, V, const N: usize>(all: &mut Vec<O>, values: [V; N], set: impl Fn(&mut O, V)) {
    for v in values {
        let mut o = all[0].clone();
        set(&mut o, v);
        all.push(o);
    }
}

fn name(s: &str) -> Name {
    Name::new(s).unwrap_or_else(|e| unreachable!("{e}"))
}

fn marker_uid() -> Uuid {
    MARKER_UID.parse().unwrap_or_else(|e| unreachable!("{e}"))
}

fn time(seconds: i64) -> OffsetDateTime {
    OffsetDateTime::UNIX_EPOCH + time::Duration::seconds(1_000_000_000 + seconds)
}

fn meta(scope: Scope, n: &str, uid: u128) -> ObjectMeta {
    ObjectMeta {
        name: name(n),
        scope,
        uid: Uuid::from_u128(uid),
        cell: Some(Cell(name("marker-cell"))),
        labels: BTreeMap::from([("env".to_owned(), "prod".to_owned())]),
        generation: 3,
        // Read, as a client does: only the server makes one.
        etag: serde_json::from_str(r#""opaque""#).ok(),
        create_time: Some(time(0)),
        update_time: Some(time(1)),
        delete_time: Some(time(2)),
    }
}

/// An instance, `vm`.
pub fn instance() -> Instance {
    Instance {
        metadata: meta(in_project(), "vm", 1),
        spec: InstanceSpec {
            vcpus: 2,
            memory_mib: 2048,
            capabilities: BTreeSet::from([Capability::LiveMigratable]),
            power_state: PowerState::Running,
            claims: vec![name("claim")],
            boot_disk: Some(BootDisk {
                volume_type: name("fast"),
                size_gib: 10,
                keep: true,
                image: Some(ImageRef {
                    name: name("debian"),
                    platform: true,
                }),
            }),
            disks: vec![DiskRef {
                volume: name("data"),
            }],
            interfaces: vec![InterfaceRef {
                network: name("net"),
            }],
            ssh_keys: vec!["ssh-ed25519 AAAA".to_owned()],
            user_data: Some("#cloud-config".to_owned()),
        },
        status: InstanceStatus {
            phase: InstancePhase::Running,
            node: Some(name("marker-node")),
            node_uid: Some(marker_uid()),
            runtime: Some(Runtime::CloudHypervisor),
            observed_generation: 3,
            message: Some("waiting".to_owned()),
            interfaces: vec![InterfaceStatus {
                network: name("net"),
                network_uid: Uuid::from_u128(4),
                mac: "02:00:00:00:00:01".to_owned(),
                ip: Some(Ipv4Addr::new(192, 0, 2, 5)),
            }],
            pending_operation: Some(Uuid::from_u128(5)),
            start_asked: true,
            parked: true,
        },
    }
}

/// [`instance`], and one with each variant.
pub fn instances() -> Vec<Instance> {
    let mut all = vec![instance()];
    let capabilities = every!(Capability:
        LiveMigratable, GraphicalConsole, LegacyGuest, Gpu, Vgpu, Sriov, Confidential, Realtime);
    vary(&mut all, capabilities, |i, c| {
        i.spec.capabilities = BTreeSet::from([c]);
    });
    vary(&mut all, every!(PowerState: Running, Stopped), |i, p| {
        i.spec.power_state = p;
    });
    let phases = every!(InstancePhase:
        Pending, Scheduled, Starting, Running, Stopping, Stopped, Failed, Deleting);
    vary(&mut all, phases, |i, p| i.status.phase = p);
    all
}

/// The volume of [`instance`]'s boot disk, `vm-boot`.
pub fn volume() -> Volume {
    Volume {
        metadata: meta(in_project(), "vm-boot", 2),
        spec: VolumeSpec {
            volume_type: name("fast"),
            size_gib: 10,
            delete_protection: true,
        },
        status: VolumeStatus {
            phase: VolumePhase::Ready,
            pool: Some(PoolRef {
                name: name("marker-pool"),
                uid: marker_uid(),
            }),
            granted_bytes: MARKER_BYTES,
            size_bytes: 10 << 30,
            formatted: true,
            format_started: true,
            attached_to: Some(Uuid::from_u128(1)),
            epoch: 4,
            grants: vec![Grant {
                node_uid: marker_uid(),
                mode: VolumeMode::Writer,
                epoch: 4,
                used_for: VolumeUse::Instance(Uuid::from_u128(1)),
                ending: true,
            }],
            held: vec![Held {
                node_uid: marker_uid(),
                mode: VolumeMode::Writer,
                epoch: 4,
            }],
            open: true,
            owner: Some(VolumeOwner::Instance {
                instance: Uuid::from_u128(1),
                delete_with_it: true,
            }),
            fill: Some(Fill {
                image: Uuid::from_u128(3),
                volume: marker_uid(),
                size_bytes: MARKER_BYTES,
            }),
            filled: true,
            message: Some("waiting".to_owned()),
            pending_operation: Some(Uuid::from_u128(5)),
        },
    }
}

/// [`volume`], and one with each variant.
pub fn volumes() -> Vec<Volume> {
    let mut all = vec![volume()];
    let phases = every!(VolumePhase: Pending, Placing, Placed, Ready, Deleting, Failed);
    vary(&mut all, phases, |v, p| v.status.phase = p);
    let owners = every!(VolumeOwner:
        VolumeOwner::Instance { instance: _, delete_with_it: _ } => VolumeOwner::Instance {
            instance: Uuid::from_u128(1),
            delete_with_it: true,
        },
        VolumeOwner::Image { image: _ } => VolumeOwner::Image { image: Uuid::from_u128(3) }
    );
    vary(&mut all, owners, |v, o| v.status.owner = Some(o));
    all
}

/// An image, `debian`.
pub fn image() -> Image {
    Image {
        metadata: meta(in_project(), "debian", 3),
        spec: ImageSpec {
            source: ImageSource {
                url: Some("https://images.example/debian.qcow2".to_owned()),
                checksum: Checksum::Sha256("0".repeat(64)),
            },
            volume_type: name("fast"),
            description: "Debian".to_owned(),
        },
        status: ImageStatus {
            phase: ImagePhase::Importing,
            node: Some(name("marker-node")),
            node_uid: Some(marker_uid()),
            download_bytes: Some(1 << 20),
            format: Some(ImageFormat::Qcow2),
            size_bytes: 2 << 30,
            message: Some("downloading".to_owned()),
            uploaded: true,
            progress_time: Some(time(3)),
            pending_operation: Some(Uuid::from_u128(5)),
        },
    }
}

/// [`image`], and one with each variant.
pub fn images() -> Vec<Image> {
    let mut all = vec![image()];
    let checksums = every!(Checksum:
        Checksum::Sha256(_) => Checksum::Sha256("0".repeat(64)),
        Checksum::Sha512(_) => Checksum::Sha512("0".repeat(128))
    );
    vary(&mut all, checksums, |i, c| i.spec.source.checksum = c);
    let phases = every!(ImagePhase: Pending, Importing, Ready, Failed, Deleting);
    vary(&mut all, phases, |i, p| i.status.phase = p);
    vary(&mut all, every!(ImageFormat: Raw, Qcow2), |i, f| {
        i.status.format = Some(f);
    });
    all
}

/// An upload of one part.
pub fn upload() -> Upload {
    Upload {
        parts: vec![UploadPart { part: 1, bytes: 5 }],
        uploaded: true,
    }
}

/// The answer of a delete whose clean-up is not finished.
pub fn deleted() -> Deleted {
    Deleted {
        cleanup: Some("send the same delete again".to_owned()),
    }
}

/// A suspension of the project, every field set.
pub fn suspension() -> Suspension {
    Suspension {
        organization: name("acme"),
        project: Some(name("web")),
        uid: Some(Uuid::from_u128(11)),
        object_uid: Some(Uuid::from_u128(12)),
        level: SuspensionLevel::Stopped,
        deletes: SuspensionDeletes::Refused,
        reason: Some("unpaid".to_owned()),
        note: Some("marker-message".to_owned()),
        by: Some("marker-node".to_owned()),
        time: Some(time(4)),
        changes: vec![SuspensionChange {
            by: "marker-node".to_owned(),
            time: time(5),
            reason: "marker-message".to_owned(),
            from: SuspensionTerms {
                level: SuspensionLevel::Stopped,
                deletes: SuspensionDeletes::Allowed,
            },
            to: SuspensionTerms {
                level: SuspensionLevel::Stopped,
                deletes: SuspensionDeletes::Refused,
            },
        }],
        etag: serde_json::from_str(r#""opaque""#).ok(),
        resumed: Some(Resumed {
            by: "marker-node".to_owned(),
            time: time(5),
            reason: "marker-message".to_owned(),
        }),
        enforced: vec![ENFORCED[0].to_owned()],
        not_enforced_yet: vec!["changes".to_owned()],
        instances: Some(SuspendedInstances {
            total: MARKER_BYTES,
            not_placed: MARKER_BYTES,
            reported_stopped: MARKER_BYTES,
            not_reported_stopped: MARKER_BYTES,
            nodes: vec![name("marker-node")],
        }),
    }
}

/// A private network, `net`.
pub fn network() -> Network {
    Network {
        metadata: meta(in_project(), "net", 4),
        spec: NetworkSpec::Private {
            cidr: Cidr {
                addr: Ipv4Addr::new(192, 0, 2, 0),
                prefix: 24,
            },
        },
        status: NetworkStatus {
            allocations: BTreeMap::from([(Ipv4Addr::new(192, 0, 2, 5), Uuid::from_u128(1))]),
            message: Some("marker-message".to_owned()),
        },
    }
}

/// [`network`], and one with each variant.
pub fn networks() -> Vec<Network> {
    let mut all = vec![network()];
    let specs = every!(NetworkSpec:
        NetworkSpec::Private { cidr: _ } => network().spec,
        NetworkSpec::Provider { network: _ } => NetworkSpec::Provider { network: name("public") }
    );
    vary(&mut all, specs, |n, s| n.spec = s);
    all
}

/// The platform's image `debian`, ready.
pub fn platform_image() -> Image {
    let mut i = image();
    i.metadata.scope = Scope::Platform;
    i.status.phase = ImagePhase::Ready;
    i.status.message = Some("marker-message".to_owned());
    i
}

/// A volume type, `fast`, with every limit.
pub fn volume_type() -> VolumeType {
    let limit = Some(Limit {
        value: Some(1),
        per_gib: Some(2),
        min: Some(3),
        max: Some(4),
    });
    VolumeType {
        metadata: meta(Scope::Platform, "fast", 10),
        spec: VolumeTypeSpec {
            pools: BTreeSet::from([name("marker-pool")]),
            description: "local disks".to_owned(),
            limits: DiskLimits {
                iops: limit,
                read_iops: limit,
                write_iops: limit,
                bytes_per_sec: limit,
                read_bytes_per_sec: limit,
                write_bytes_per_sec: limit,
                burst: Some(Burst {
                    factor: 3,
                    seconds: 60,
                }),
            },
        },
        status: (),
    }
}

/// A provider network open to projects, `public`.
pub fn provider_network() -> ProviderNetwork {
    let address = |last| Ipv4Addr::new(198, 51, 100, last);
    ProviderNetwork {
        metadata: meta(Scope::Platform, "public", 11),
        spec: ProviderNetworkSpec {
            physnet: name("marker-node"),
            vlan: Some(200),
            pool: IpPool {
                scope: PoolScope::External,
                cidr: Cidr {
                    addr: address(0),
                    prefix: 24,
                },
                gateway: address(1),
                first: address(10),
                last: address(200),
            },
            tenants: true,
            egress: true,
            dns: vec![address(53)],
        },
        status: network().status,
    }
}

/// [`provider_network`], and one with each variant.
pub fn provider_networks() -> Vec<ProviderNetwork> {
    let mut all = vec![provider_network()];
    vary(&mut all, every!(PoolScope: External, Internal), |n, s| {
        n.spec.pool.scope = s;
    });
    all
}

/// Every phase of an organization, a folder or a project.
fn tenancy_phases() -> [TenancyPhase; 2] {
    every!(TenancyPhase: Active, Deleting)
}

/// An organization, `acme`.
pub fn organization() -> Organization {
    Organization {
        metadata: meta(Scope::Platform, "acme", 6),
        spec: OrganizationSpec {
            display_name: "Acme Inc.".to_owned(),
            description: "web shop".to_owned(),
            web_session_seconds: Some(1800),
            cli_session_seconds: Some(14_400),
        },
        status: OrganizationStatus {
            phase: Some(TenancyPhase::Active),
        },
    }
}

/// [`organization`], and one with each variant.
pub fn organizations() -> Vec<Organization> {
    let mut all = vec![organization()];
    vary(&mut all, tenancy_phases(), |o, p| o.status.phase = Some(p));
    all
}

/// A folder, `sites`.
pub fn folder() -> Folder {
    Folder {
        metadata: meta(in_organization(), "sites", 7),
        spec: FolderSpec {
            display_name: "Sites".to_owned(),
            description: "public sites".to_owned(),
            parent: Some(name("products")),
        },
        status: FolderStatus {
            phase: Some(TenancyPhase::Active),
            ancestors: Some(vec![name("products")]),
        },
    }
}

/// [`folder`], and one with each variant.
pub fn folders() -> Vec<Folder> {
    let mut all = vec![folder()];
    vary(&mut all, tenancy_phases(), |o, p| o.status.phase = Some(p));
    all
}

/// A project, `web`.
pub fn project() -> Project {
    Project {
        metadata: meta(in_organization(), "web", 8),
        spec: ProjectSpec {
            display_name: "Website".to_owned(),
            description: "public site".to_owned(),
            parent: Some(name("sites")),
        },
        status: ProjectStatus {
            phase: Some(TenancyPhase::Active),
            ancestors: Some(vec![name("sites"), name("products")]),
        },
    }
}

/// [`project`], and one with each variant.
pub fn projects() -> Vec<Project> {
    let mut all = vec![project()];
    vary(&mut all, tenancy_phases(), |o, p| o.status.phase = Some(p));
    all
}

/// An identity provider, `corp`, disabled.
pub fn identity_provider() -> IdentityProvider {
    let ca = "-----BEGIN CERTIFICATE-----\nMAA=\n-----END CERTIFICATE-----\n";
    IdentityProvider {
        metadata: meta(in_organization(), "corp", 9),
        spec: IdentityProviderSpec {
            issuer: "https://idp.example".to_owned(),
            audiences: vec!["torngat".to_owned(), "web".to_owned()],
            subject_claim: SubjectClaim::Oid,
            algorithms: every!(TokenAlgorithm: Es256, Rs256, MlDsa44, MlDsa65, MlDsa87).to_vec(),
            groups_claim: "groups".to_owned(),
            groups_are_names: true,
            ca: Some(ca.to_owned()),
            max_token_age_seconds: 600,
            tokens_not_before: Some(time(4)),
            disabled: true,
            keys_generation: 2,
            scopes: vec!["profile".to_owned()],
            web_client_id: Some("web".to_owned()),
        },
        status: IdentityProviderStatus {
            keys_generation: 3,
            keys_time: Some(time(5)),
        },
    }
}

/// [`identity_provider`], and one with each variant.
pub fn identity_providers() -> Vec<IdentityProvider> {
    let mut all = vec![identity_provider()];
    vary(&mut all, every!(SubjectClaim: Sub, Oid), |o, c| {
        o.spec.subject_claim = c;
    });
    all
}

/// What counts on the node of [`role_binding`]: that one.
pub fn policy() -> Policy {
    let binding = role_binding();
    Policy {
        node: binding.metadata.node.clone(),
        etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
        bindings: vec![binding],
        inherited_hidden: true,
    }
}

/// The condition of a role binding or a deny rule, with the tag that it names.
pub fn condition() -> Condition {
    Condition {
        title: "In production".to_owned(),
        formula: "resource.tags['env'] == 'prod'".to_owned(),
        tags: vec![ConditionTag {
            key: name("env"),
            key_uid: Uuid::from_u128(16),
            values: vec![ConditionTagValue {
                name: name("prod"),
                uid: Uuid::from_u128(17),
            }],
        }],
    }
}

/// Who may ask for a role that the organization made, on a project.
pub fn eligibility() -> Eligibility {
    // An eligibility names nobody of another organization, so no answer has that of its identities.
    let of_corp = |id: &str| Identity::at_home(name("corp"), Uuid::from_u128(9), id.to_owned());
    let whether = RoleBindingStatus {
        applies: Some(true),
        reason: Some(NotApplied::ProviderDisabled),
        user_name: Some("marie".to_owned()),
    };
    Eligibility {
        metadata: EligibilityMeta {
            uid: Uuid::from_u128(19).to_string(),
            node: Some(Node::Project {
                org: name("acme"),
                project: name("web"),
            }),
            node_uid: Some(Uuid::from_u128(8)),
            create_time: Some(time(1)),
            created_by: Some("test".to_owned()),
        },
        spec: RoleName::new("viewer").ok().map(|role| EligibilitySpec {
            role,
            role_owner: Some(RoleOwner::Organization),
            role_uid: Some(Uuid::from_u128(13)),
            principal: Member::Group(of_corp("ops")),
            max_seconds: 3600,
            approvers: vec![Member::User(of_corp("ann"))],
        }),
        status: EligibilityStatus {
            principal: whether.clone(),
            approvers: vec![whether],
        },
    }
}

/// A request by an eligibility like [`eligibility`], approved by a colleague of who asked and ended by the
/// operator.
pub fn access_request() -> AccessRequest {
    let of_corp = |id: &str| {
        let provider = Uuid::from_u128(9);
        Actor::User(Identity::at_home(name("corp"), provider, id.to_owned()))
    };
    let node = || Node::Project {
        org: name("acme"),
        project: name("web"),
    };
    let viewer = RoleName::new("viewer").ok();
    let approved = time(3);
    AccessRequest {
        uid: Uuid::from_u128(20).to_string(),
        etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
        state: AccessRequestState::Ended,
        kind: Some(AccessRequestKind::Member),
        asker: Some(of_corp("ann")),
        eligibility: Some(Uuid::from_u128(19)),
        reason: Some("the disk of web is full".to_owned()),
        reference: Some("ticket 1".to_owned()),
        asked: viewer.clone().map(|role| AskedAccess {
            role,
            role_owner: Some(RoleOwner::Organization),
            role_uid: Some(Uuid::from_u128(13)),
            node: node(),
            node_uid: Uuid::from_u128(8),
            seconds: 3600,
        }),
        request_time: Some(time(2)),
        answer_by: Some(time(2) + time::Duration::hours(24)),
        approved: viewer.map(|role| ApprovedAccess {
            by: "test".to_owned(),
            who: of_corp("bob"),
            time: approved,
            role,
            node: node(),
            node_uid: Uuid::from_u128(8),
            seconds: 1800,
            until: approved + time::Duration::seconds(1800),
            binding: Uuid::from_u128(21),
        }),
        ended: Some(EndedAccess {
            cause: EndCause::Ended,
            by: Some(MARKERS[0].to_owned()),
            who: Some(Actor::AdminKey {
                label: name(MARKERS[0]),
                fingerprint: format!("torngatk1-sha256:{}", "0f".repeat(32)),
            }),
            time: time(4),
        }),
        local_users: vec![disabled_user()],
    }
}

/// A local user as what names them shows them.
fn disabled_user() -> NamedUser {
    NamedUser {
        id: Uuid::from_u128(21).to_string(),
        name: Some("marie".to_owned()),
        state: NamedUserState::Disabled,
    }
}

/// A deny rule on a project, about a group and an account that it also lets through.
pub fn deny_rule() -> DenyRule {
    let (org, project) = (name("acme"), name("web"));
    let group = DenyPrincipal::Group(Identity {
        organization: Some(name("partner")),
        organization_uid: Some(Uuid::from_u128(18)),
        provider: name("corp"),
        provider_uid: Some(Uuid::from_u128(9)),
        id: "ops".to_owned(),
    });
    let account = DenyPrincipal::ServiceAccount(AccountRef {
        owner: AccountOwner::Project {
            org: org.clone(),
            project: project.clone(),
        },
        account: name("deploy"),
        account_uid: Some(Uuid::from_u128(14)),
    });
    DenyRule {
        metadata: DenyRuleMeta {
            name: "suspension".to_owned(),
            uid: Some(Uuid::from_u128(15)),
            etag: serde_json::from_str(r#""opaque""#).ok(),
            node: Some(Node::Project { org, project }),
            node_uid: Some(Uuid::from_u128(8)),
            create_time: Some(time(1)),
            created_by: Some("test".to_owned()),
        },
        spec: Some(DenyRuleSpec {
            principals: vec![group.clone(), account.clone()],
            except: vec![group, account],
            permissions: vec!["storage.volumes.delete".to_owned()],
            sets: vec![PermissionSet::Changes],
            condition: Some(condition()),
        }),
        status: DenyRuleStatus {
            state: Some(DenyRuleState::Active),
            local_users: vec![disabled_user()],
        },
    }
}

/// The constraints of an organization with every field; no answer has both the limits and that they
/// cannot be read.
pub fn constraints() -> Constraints {
    Constraints {
        spec: Some(ConstraintsSpec {
            compute: ComputeConstraints {
                project_images: ProjectImages::UploadsOnly,
                max_instance: MaxInstance {
                    vcpus: Some(8),
                    memory_mib: Some(16384),
                },
            },
            storage: StorageConstraints {
                max_volume_gib: Some(100),
            },
            network: NetworkConstraints {
                external_networks: true,
            },
        }),
        etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
        update_time: Some(time(1)),
        unreadable: true,
    }
}

/// A custom constraint with every field.
pub fn custom_constraint() -> CustomConstraintView {
    CustomConstraintView {
        name: name("prod-size"),
        kind: ConstrainedKind::Instance,
        on: [ConstrainedMethod::Create, ConstrainedMethod::Update].into(),
        expression: "resource.spec.vcpus <= 8".to_owned(),
        message: "At most 8 vCPUs.".to_owned(),
        etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
        create_time: time(1),
        update_time: time(1),
    }
}

/// A tag key with every field, also the one that says it cannot be read.
pub fn tag_key() -> TagKey {
    TagKey {
        name: name("env"),
        uid: Some(Uuid::from_u128(14)),
        etag: serde_json::from_str(r#""opaque""#).ok(),
        description: "where it runs".to_owned(),
        values: vec![TagValue {
            name: name("prod"),
            uid: Uuid::from_u128(15),
            description: "customers use it".to_owned(),
        }],
        create_time: Some(time(1)),
        unreadable: true,
    }
}

/// The value of [`tag_key`], attached to a project.
pub fn tag_binding() -> TagBinding {
    TagBinding {
        node: Node::Project {
            org: name("acme"),
            project: name("web"),
        },
        key: Some(name("env")),
        key_uid: Uuid::from_u128(14),
        value: Some(name("prod")),
        value_uid: Uuid::from_u128(15),
    }
}

/// What an organization says of another with every field, also the one that says it cannot be read.
pub fn external_agreement() -> ExternalAgreement {
    ExternalAgreement {
        name: name("partner"),
        inbound_access: Some(true),
        outbound_access: Some(true),
        inbound_state: Some(AgreementState::Agreed),
        outbound_state: Some(AgreementState::Waiting),
        etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
        update_time: Some(time(1)),
        unreadable: true,
    }
}

/// Another organization that a service account may act in with every field, also the one that says it
/// cannot be read.
pub fn allowed_outside() -> AllowedExternal {
    let external_id = ExternalId::new("0123456789abcdef".repeat(2));
    AllowedExternal {
        name: name("partner"),
        external_id: Some(external_id.unwrap_or_else(|e| unreachable!("{e}"))),
        etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
        external_id_time: Some(time(1)),
        unreadable: true,
    }
}

/// A role with every field, those of a custom one too.
pub fn role() -> Role {
    Role {
        name: RoleName::new("viewer").unwrap_or_else(|e| unreachable!("{e}")),
        owner: Some(RoleOwner::Organization),
        uid: Some(Uuid::from_u128(13)),
        etag: serde_json::from_str(r#""opaque""#).ok(),
        title: "Viewer".to_owned(),
        description: "reads".to_owned(),
        granted_on: vec![NodeKind::Project],
        permissions: vec!["compute.instances.get".to_owned()],
        inactive_permissions: vec!["later.things.get".to_owned()],
        create_time: Some(time(1)),
        created_by: Some("test".to_owned()),
        update_time: Some(time(2)),
        updated_by: Some("test".to_owned()),
        unreadable: true,
        same_name_as_predefined: true,
    }
}

/// A service account of another organization that one trusts: its fields are among
/// [`SERVICE_ACCOUNT_SHOWN`].
pub fn account_trust() -> AccountTrust {
    let external_id = ExternalId::new("0123456789abcdef".repeat(2));
    AccountTrust {
        organization: name("partner"),
        account: name("prog"),
        external_id: external_id.unwrap_or_else(|e| unreachable!("{e}")),
        create_time: time(1),
        created_by: "test".to_owned(),
    }
}

/// A disabled service account with a key, which trusts another organization's.
pub fn service_account() -> ServiceAccount {
    let key = ServiceAccountKey {
        name: name("ci"),
        fingerprint: format!("torngatk1-sha256:{}", "0f".repeat(32)),
        create_time: time(1),
        expire_time: time(2),
        created_by: "platform".to_owned(),
    };
    ServiceAccount {
        metadata: ServiceAccountMeta {
            name: name("app"),
            owner: AccountOwner::Project {
                org: name("acme"),
                project: name("web"),
            },
            owner_uid: Some(Uuid::from_u128(8)),
            uid: Some(Uuid::from_u128(12)),
            etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
            create_time: Some(time(1)),
            created_by: Some("platform".to_owned()),
        },
        spec: Some(ServiceAccountSpec {
            disabled: true,
            usable_from: Some(UsableFrom {
                addresses: vec![
                    IpRange::parse("203.0.113.0/24").unwrap_or_else(|e| unreachable!("{e}")),
                ],
            }),
        }),
        status: ServiceAccountStatus {
            keys: vec![key],
            trusts: vec![account_trust()],
            unreadable: true,
        },
    }
}

/// A local user whose passkeys wait for a new code to be used.
pub fn user() -> User {
    User {
        metadata: UserMeta {
            name: name("marie"),
            uid: Some(Uuid::from_u128(21)),
            etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
            create_time: Some(time(1)),
            created_by: Some("test".to_owned()),
        },
        spec: Some(UserSpec {
            display_name: "Marie Tremblay".to_owned(),
        }),
        status: UserStatus {
            state: UserState::Reset,
            code_expire_time: Some(time(2)),
            passkeys: vec![UserPasskey {
                name: "laptop".to_owned(),
                create_time: time(1),
                last_use_time: Some(time(2)),
            }],
            groups: vec![Uuid::from_u128(22)],
        },
    }
}

/// A group of local users with one member.
pub fn group() -> Group {
    Group {
        metadata: GroupMeta {
            name: name("ops"),
            uid: Some(Uuid::from_u128(22)),
            etag: serde_json::from_str(r#""opaque""#).unwrap_or_else(|e| unreachable!("{e}")),
            create_time: Some(time(1)),
            created_by: Some("test".to_owned()),
        },
        spec: Some(GroupSpec {
            display_name: "Operations".to_owned(),
        }),
        status: GroupStatus { member_count: 1 },
    }
}

/// A role binding that gives nothing, as its identity provider is disabled.
pub fn role_binding() -> RoleBinding {
    let node = Node::Project {
        org: name("acme"),
        project: name("web"),
    };
    let principal = Principal::User(Identity {
        organization: Some(name("partner")),
        organization_uid: Some(Uuid::from_u128(18)),
        provider: name("corp"),
        provider_uid: Some(Uuid::from_u128(9)),
        id: "ann".to_owned(),
    });
    RoleBinding {
        metadata: RoleBindingMeta {
            uid: Uuid::from_u128(10).to_string(),
            node,
            node_uid: Some(Uuid::from_u128(8)),
            create_time: Some(time(1)),
            created_by: Some("laptop".to_owned()),
            origin: Some(Origin::Approval),
            request: Some(Uuid::from_u128(19)),
        },
        spec: Some(RoleBindingSpec {
            role: RoleName::new("billing").unwrap_or_else(|e| unreachable!("{e}")),
            role_owner: Some(RoleOwner::Organization),
            role_uid: Some(Uuid::from_u128(11)),
            principal,
            condition: Some(condition()),
        }),
        status: RoleBindingStatus {
            applies: Some(true),
            reason: Some(NotApplied::ProviderDisabled),
            user_name: Some("marie".to_owned()),
        },
    }
}

//! Which roles a permission may be in.

use crate::Permission;

/// Which roles a permission may be in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// In no role: the administrator's key alone has it ([`crate::KEY_ONLY`]).
    KeyOnly,
    /// In predefined roles, and in no custom one: who holds it can become somebody else, let
    /// somebody else in with more than they hold themselves, or change how what comes in is
    /// checked. That nobody gives more than they hold does not catch any of the three.
    PredefinedOnly,
    /// In any role.
    Open,
}

impl Permission {
    /// Every permission is named here, so that a new one does not build until someone has decided:
    /// no arm takes the rest (`the_class_of_a_permission_has_no_catch_all`).
    pub const fn class(self) -> Class {
        match self {
            Self::PlatformMembersForget
            | Self::PlatformAdminKeysList
            | Self::PlatformAdminKeysCreate
            | Self::PlatformAdminKeysDelete
            | Self::PlatformBackupDownload => Class::KeyOnly,
            Self::PlatformJoinTokensCreate
            | Self::PlatformNodeRegistrationsCreate
            | Self::PlatformTpmSettingsUpdate
            | Self::PlatformBootSettingsUpdate
            | Self::PlatformNewNodesSettingsUpdate => Class::PredefinedOnly,
            Self::ComputeInstancesList
            | Self::ComputeInstancesCreate
            | Self::ComputeInstancesGet
            | Self::ComputeInstancesUpdate
            | Self::ComputeInstancesDelete
            | Self::ComputeInstancesOpenConsole
            | Self::ComputeInstancesReadConsoleOutput
            | Self::ComputeImagesList
            | Self::ComputeImagesCreate
            | Self::ComputeImagesGet
            | Self::ComputeImagesUpdate
            | Self::ComputeImagesDelete
            | Self::ComputeImagesUpload
            | Self::StorageVolumesList
            | Self::StorageVolumesCreate
            | Self::StorageVolumesGet
            | Self::StorageVolumesUpdate
            | Self::StorageVolumesDelete
            | Self::NetworkNetworksList
            | Self::NetworkNetworksCreate
            | Self::NetworkNetworksGet
            | Self::NetworkNetworksUpdate
            | Self::NetworkNetworksDelete
            | Self::OpsOperationsGet
            | Self::TenancyOrganizationsGet
            | Self::TenancyOrganizationsUpdate
            | Self::TenancyProjectsList
            | Self::TenancyProjectsCreate
            | Self::TenancyProjectsGet
            | Self::TenancyProjectsUpdate
            | Self::PlatformOrganizationsList
            | Self::PlatformOrganizationsCreate
            | Self::PlatformOrganizationsGet
            | Self::PlatformNodesList
            | Self::PlatformNodesGet
            | Self::PlatformNodesUpdate
            | Self::PlatformNodesDelete
            | Self::PlatformNodesCreateRenewalToken
            | Self::PlatformNodesForceRemoveRole
            | Self::PlatformNodesWithdrawForce
            | Self::PlatformMembersList
            | Self::PlatformMembersRenew
            | Self::PlatformRoleRemovalsList
            | Self::PlatformJoinTokensList
            | Self::PlatformJoinTokensGet
            | Self::PlatformJoinTokensDelete
            | Self::PlatformNodeRegistrationsList
            | Self::PlatformNodeRegistrationsGet
            | Self::PlatformNodeRegistrationsDelete
            | Self::PlatformTpmSettingsGet
            | Self::PlatformLevelSettingsGet
            | Self::PlatformLevelSettingsUpdate
            | Self::PlatformBootSettingsGet
            | Self::PlatformNodeStreamsSettingsGet
            | Self::PlatformNodeStreamsSettingsUpdate
            | Self::PlatformNewNodesSettingsGet
            | Self::PlatformNodeWritesSettingsGet
            | Self::PlatformNodeWritesSettingsUpdate
            | Self::PlatformImageSettingsGet
            | Self::PlatformImageSettingsUpdate
            | Self::PlatformStoragePoolsList
            | Self::PlatformStoragePoolsCreate
            | Self::PlatformStoragePoolsGet
            | Self::PlatformStoragePoolsUpdate
            | Self::PlatformStoragePoolsDelete
            | Self::PlatformVolumeTypesList
            | Self::PlatformVolumeTypesCreate
            | Self::PlatformVolumeTypesGet
            | Self::PlatformVolumeTypesUpdate
            | Self::PlatformVolumeTypesDelete
            | Self::PlatformHostNetworksList
            | Self::PlatformHostNetworksCreate
            | Self::PlatformHostNetworksGet
            | Self::PlatformHostNetworksUpdate
            | Self::PlatformHostNetworksDelete
            | Self::PlatformProviderNetworksList
            | Self::PlatformProviderNetworksCreate
            | Self::PlatformProviderNetworksGet
            | Self::PlatformProviderNetworksUpdate
            | Self::PlatformProviderNetworksDelete
            | Self::PlatformImagesList
            | Self::PlatformImagesCreate
            | Self::PlatformImagesGet
            | Self::PlatformImagesUpdate
            | Self::PlatformImagesDelete
            | Self::PlatformImagesUpload => Class::Open,
        }
    }
}

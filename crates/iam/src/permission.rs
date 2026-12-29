//! The catalogue of permissions, `service.resource.verb`, no wildcard.
//!
//! The service is the API's area (`platform` for what is under `/v1/platform/`), the resource is
//! named as in the path, and the verb is the standard method (`list`, `get`, `create`, `update`,
//! `delete`) or the custom method's name. What reads data rather than a resource's description (an
//! instance's console and console output, a backup) has a verb of its own, never `get`, so that a
//! role made of every `get` and `list` does not hold it.

macro_rules! catalogue {
    ($($variant:ident = $name:literal,)*) => {
        /// One permission.
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum Permission {
            $(#[doc = concat!("`", $name, "`")] $variant,)*
        }

        impl Permission {
            /// Every permission there is.
            pub const ALL: &'static [Self] = &[$(Self::$variant,)*];

            /// Its name, `service.resource.verb`.
            pub const fn name(self) -> &'static str {
                match self {
                    $(Self::$variant => $name,)*
                }
            }

            /// The permission of this name, if there is one.
            pub fn from_name(name: &str) -> Option<Self> {
                match name {
                    $($name => Some(Self::$variant),)*
                    _ => None,
                }
            }
        }
    };
}

catalogue! {
    ComputeInstancesList = "compute.instances.list",
    ComputeInstancesCreate = "compute.instances.create",
    ComputeInstancesGet = "compute.instances.get",
    ComputeInstancesUpdate = "compute.instances.update",
    ComputeInstancesDelete = "compute.instances.delete",
    ComputeInstancesOpenConsole = "compute.instances.openConsole",
    ComputeInstancesReadConsoleOutput = "compute.instances.readConsoleOutput",
    ComputeImagesList = "compute.images.list",
    ComputeImagesCreate = "compute.images.create",
    ComputeImagesGet = "compute.images.get",
    ComputeImagesUpdate = "compute.images.update",
    ComputeImagesDelete = "compute.images.delete",
    ComputeImagesUpload = "compute.images.upload",
    StorageVolumesList = "storage.volumes.list",
    StorageVolumesCreate = "storage.volumes.create",
    StorageVolumesGet = "storage.volumes.get",
    StorageVolumesUpdate = "storage.volumes.update",
    StorageVolumesDelete = "storage.volumes.delete",
    NetworkNetworksList = "network.networks.list",
    NetworkNetworksCreate = "network.networks.create",
    NetworkNetworksGet = "network.networks.get",
    NetworkNetworksUpdate = "network.networks.update",
    NetworkNetworksDelete = "network.networks.delete",
    OpsOperationsList = "ops.operations.list",
    OpsOperationsGet = "ops.operations.get",
    TenancyOrganizationsGet = "tenancy.organizations.get",
    TenancyOrganizationsUpdate = "tenancy.organizations.update",
    TenancyFoldersList = "tenancy.folders.list",
    TenancyFoldersCreate = "tenancy.folders.create",
    TenancyFoldersGet = "tenancy.folders.get",
    TenancyFoldersUpdate = "tenancy.folders.update",
    TenancyFoldersDelete = "tenancy.folders.delete",
    TenancyProjectsList = "tenancy.projects.list",
    TenancyProjectsCreate = "tenancy.projects.create",
    TenancyProjectsGet = "tenancy.projects.get",
    TenancyProjectsUpdate = "tenancy.projects.update",
    TenancyProjectsDelete = "tenancy.projects.delete",
    TenancyConstraintsGet = "tenancy.constraints.get",
    TenancyConstraintsUpdate = "tenancy.constraints.update",
    TenancyFreezesList = "tenancy.freezes.list",
    IamIdentityProvidersList = "iam.identityProviders.list",
    IamIdentityProvidersCreate = "iam.identityProviders.create",
    IamIdentityProvidersGet = "iam.identityProviders.get",
    IamIdentityProvidersUpdate = "iam.identityProviders.update",
    IamIdentityProvidersDelete = "iam.identityProviders.delete",
    IamRoleBindingsList = "iam.roleBindings.list",
    IamRoleBindingsCreate = "iam.roleBindings.create",
    IamRoleBindingsGet = "iam.roleBindings.get",
    IamRoleBindingsDelete = "iam.roleBindings.delete",
    IamPolicyGet = "iam.policy.get",
    IamEmergencyGet = "iam.emergency.get",
    IamEmergencyRemovePasskey = "iam.emergency.removePasskey",
    IamRolesCreate = "iam.roles.create",
    IamRolesUpdate = "iam.roles.update",
    IamRolesDelete = "iam.roles.delete",
    IamDenyRulesList = "iam.denyRules.list",
    IamDenyRulesCreate = "iam.denyRules.create",
    IamDenyRulesGet = "iam.denyRules.get",
    IamDenyRulesDelete = "iam.denyRules.delete",
    IamTagKeysList = "iam.tagKeys.list",
    IamTagKeysCreate = "iam.tagKeys.create",
    IamTagKeysDelete = "iam.tagKeys.delete",
    IamTagBindingsCreate = "iam.tagBindings.create",
    IamTagBindingsDelete = "iam.tagBindings.delete",
    IamServiceAccountsList = "iam.serviceAccounts.list",
    IamServiceAccountsCreate = "iam.serviceAccounts.create",
    IamServiceAccountsGet = "iam.serviceAccounts.get",
    IamServiceAccountsUpdate = "iam.serviceAccounts.update",
    IamServiceAccountsDelete = "iam.serviceAccounts.delete",
    IamServiceAccountKeysCreate = "iam.serviceAccountKeys.create",
    IamServiceAccountKeysDelete = "iam.serviceAccountKeys.delete",
    IamServiceAccountsAllowOutside = "iam.serviceAccounts.allowOutside",
    IamServiceAccountsTrust = "iam.serviceAccounts.trust",
    IamServiceAccountsDeleteTrust = "iam.serviceAccounts.deleteTrust",
    IamOutsideOrganizationsList = "iam.outsideOrganizations.list",
    IamOutsideOrganizationsGet = "iam.outsideOrganizations.get",
    IamOutsideOrganizationsSet = "iam.outsideOrganizations.set",
    IamOutsideOrganizationsDelete = "iam.outsideOrganizations.delete",
    IamEligibilitiesList = "iam.eligibilities.list",
    IamEligibilitiesGet = "iam.eligibilities.get",
    IamEligibilitiesCreate = "iam.eligibilities.create",
    IamEligibilitiesDelete = "iam.eligibilities.delete",
    IamAccessRequestsList = "iam.accessRequests.list",
    IamAccessRequestsGet = "iam.accessRequests.get",
    IamAccessRequestsCancel = "iam.accessRequests.cancel",
    IamAccessRequestsRevoke = "iam.accessRequests.revoke",
    PlatformOrganizationsList = "platform.organizations.list",
    PlatformOrganizationsCreate = "platform.organizations.create",
    PlatformOrganizationsGet = "platform.organizations.get",
    PlatformOrganizationsDelete = "platform.organizations.delete",
    PlatformOrganizationsNewSetupCode = "platform.organizations.newSetupCode",
    PlatformOrganizationsRecoverEmergencyAccount =
        "platform.organizations.recoverEmergencyAccount",
    PlatformOrganizationsGetEmergencyAccount = "platform.organizations.getEmergencyAccount",
    PlatformIdentityProvidersList = "platform.identityProviders.list",
    PlatformIdentityProvidersCreate = "platform.identityProviders.create",
    PlatformIdentityProvidersGet = "platform.identityProviders.get",
    PlatformIdentityProvidersUpdate = "platform.identityProviders.update",
    PlatformIdentityProvidersDelete = "platform.identityProviders.delete",
    PlatformFreezesList = "platform.freezes.list",
    PlatformFreezesCreate = "platform.freezes.create",
    PlatformFreezesGet = "platform.freezes.get",
    PlatformFreezesUpdate = "platform.freezes.update",
    PlatformFreezesLift = "platform.freezes.lift",
    PlatformQuotasList = "platform.quotas.list",
    PlatformQuotasGet = "platform.quotas.get",
    PlatformQuotasUpdate = "platform.quotas.update",
    PlatformOperationsGet = "platform.operations.get",
    PlatformNodesList = "platform.nodes.list",
    PlatformNodesGet = "platform.nodes.get",
    PlatformNodesUpdate = "platform.nodes.update",
    PlatformNodesDelete = "platform.nodes.delete",
    PlatformNodesMakeController = "platform.nodes.makeController",
    PlatformNodesCreateRenewalToken = "platform.nodes.createRenewalToken",
    PlatformNodesForceRemoveRole = "platform.nodes.forceRemoveRole",
    PlatformNodesWithdrawForce = "platform.nodes.withdrawForce",
    PlatformMembersList = "platform.members.list",
    PlatformMembersRenew = "platform.members.renew",
    PlatformMembersForget = "platform.members.forget",
    PlatformRoleRemovalsList = "platform.roleRemovals.list",
    PlatformJoinTokensList = "platform.joinTokens.list",
    PlatformJoinTokensCreate = "platform.joinTokens.create",
    PlatformJoinTokensGet = "platform.joinTokens.get",
    PlatformJoinTokensDelete = "platform.joinTokens.delete",
    PlatformNodeRegistrationsList = "platform.nodeRegistrations.list",
    PlatformNodeRegistrationsCreate = "platform.nodeRegistrations.create",
    PlatformNodeRegistrationsGet = "platform.nodeRegistrations.get",
    PlatformNodeRegistrationsDelete = "platform.nodeRegistrations.delete",
    PlatformAdminKeysList = "platform.adminKeys.list",
    PlatformAdminKeysCreate = "platform.adminKeys.create",
    PlatformAdminKeysDelete = "platform.adminKeys.delete",
    PlatformBackupDownload = "platform.backup.download",
    PlatformTpmSettingsGet = "platform.tpmSettings.get",
    PlatformTpmSettingsUpdate = "platform.tpmSettings.update",
    PlatformLevelSettingsGet = "platform.levelSettings.get",
    PlatformLevelSettingsUpdate = "platform.levelSettings.update",
    PlatformBootSettingsGet = "platform.bootSettings.get",
    PlatformBootSettingsUpdate = "platform.bootSettings.update",
    PlatformNodeStreamsSettingsGet = "platform.nodeStreamsSettings.get",
    PlatformNodeStreamsSettingsUpdate = "platform.nodeStreamsSettings.update",
    PlatformNewNodesSettingsGet = "platform.newNodesSettings.get",
    PlatformNewNodesSettingsUpdate = "platform.newNodesSettings.update",
    PlatformNodeWritesSettingsGet = "platform.nodeWritesSettings.get",
    PlatformNodeWritesSettingsUpdate = "platform.nodeWritesSettings.update",
    PlatformImageSettingsGet = "platform.imageSettings.get",
    PlatformImageSettingsUpdate = "platform.imageSettings.update",
    PlatformQuotaSettingsGet = "platform.quotaSettings.get",
    PlatformQuotaSettingsUpdate = "platform.quotaSettings.update",
    PlatformStoragePoolsList = "platform.storagePools.list",
    PlatformStoragePoolsCreate = "platform.storagePools.create",
    PlatformStoragePoolsGet = "platform.storagePools.get",
    PlatformStoragePoolsUpdate = "platform.storagePools.update",
    PlatformStoragePoolsDelete = "platform.storagePools.delete",
    PlatformVolumeTypesList = "platform.volumeTypes.list",
    PlatformVolumeTypesCreate = "platform.volumeTypes.create",
    PlatformVolumeTypesGet = "platform.volumeTypes.get",
    PlatformVolumeTypesUpdate = "platform.volumeTypes.update",
    PlatformVolumeTypesDelete = "platform.volumeTypes.delete",
    PlatformHostNetworksList = "platform.hostNetworks.list",
    PlatformHostNetworksCreate = "platform.hostNetworks.create",
    PlatformHostNetworksGet = "platform.hostNetworks.get",
    PlatformHostNetworksUpdate = "platform.hostNetworks.update",
    PlatformHostNetworksDelete = "platform.hostNetworks.delete",
    PlatformProviderNetworksList = "platform.providerNetworks.list",
    PlatformProviderNetworksCreate = "platform.providerNetworks.create",
    PlatformProviderNetworksGet = "platform.providerNetworks.get",
    PlatformProviderNetworksUpdate = "platform.providerNetworks.update",
    PlatformProviderNetworksDelete = "platform.providerNetworks.delete",
    PlatformImagesList = "platform.images.list",
    PlatformImagesCreate = "platform.images.create",
    PlatformImagesGet = "platform.images.get",
    PlatformImagesUpdate = "platform.images.update",
    PlatformImagesDelete = "platform.images.delete",
    PlatformImagesUpload = "platform.images.upload",
    PlatformPlacementList = "platform.placement.list",
}

impl Permission {
    /// Whether it is asked on the platform; every other is asked on an organization or below.
    pub fn is_platform(self) -> bool {
        self.name().starts_with("platform.")
    }

    /// Whether who asks for it gives somebody a role, which is then read for the decision.
    pub fn gives_a_role(self) -> bool {
        self == Self::IamRoleBindingsCreate
    }
}

impl std::fmt::Display for Permission {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The names, all of them. They become a contract, only ever added to, once the API serves
    /// them.
    #[test]
    fn the_permission_catalogue_known_answer() {
        let known = [
            "compute.instances.list",
            "compute.instances.create",
            "compute.instances.get",
            "compute.instances.update",
            "compute.instances.delete",
            "compute.instances.openConsole",
            "compute.instances.readConsoleOutput",
            "compute.images.list",
            "compute.images.create",
            "compute.images.get",
            "compute.images.update",
            "compute.images.delete",
            "compute.images.upload",
            "storage.volumes.list",
            "storage.volumes.create",
            "storage.volumes.get",
            "storage.volumes.update",
            "storage.volumes.delete",
            "network.networks.list",
            "network.networks.create",
            "network.networks.get",
            "network.networks.update",
            "network.networks.delete",
            "ops.operations.list",
            "ops.operations.get",
            "tenancy.organizations.get",
            "tenancy.organizations.update",
            "tenancy.folders.list",
            "tenancy.folders.create",
            "tenancy.folders.get",
            "tenancy.folders.update",
            "tenancy.folders.delete",
            "tenancy.projects.list",
            "tenancy.projects.create",
            "tenancy.projects.get",
            "tenancy.projects.update",
            "tenancy.projects.delete",
            "tenancy.constraints.get",
            "tenancy.constraints.update",
            "tenancy.freezes.list",
            "iam.identityProviders.list",
            "iam.identityProviders.create",
            "iam.identityProviders.get",
            "iam.identityProviders.update",
            "iam.identityProviders.delete",
            "iam.roleBindings.list",
            "iam.roleBindings.create",
            "iam.roleBindings.get",
            "iam.roleBindings.delete",
            "iam.policy.get",
            "iam.emergency.get",
            "iam.emergency.removePasskey",
            "iam.roles.create",
            "iam.roles.update",
            "iam.roles.delete",
            "iam.denyRules.list",
            "iam.denyRules.create",
            "iam.denyRules.get",
            "iam.denyRules.delete",
            "iam.tagKeys.list",
            "iam.tagKeys.create",
            "iam.tagKeys.delete",
            "iam.tagBindings.create",
            "iam.tagBindings.delete",
            "iam.serviceAccounts.list",
            "iam.serviceAccounts.create",
            "iam.serviceAccounts.get",
            "iam.serviceAccounts.update",
            "iam.serviceAccounts.delete",
            "iam.serviceAccountKeys.create",
            "iam.serviceAccountKeys.delete",
            "iam.serviceAccounts.allowOutside",
            "iam.serviceAccounts.trust",
            "iam.serviceAccounts.deleteTrust",
            "iam.outsideOrganizations.list",
            "iam.outsideOrganizations.get",
            "iam.outsideOrganizations.set",
            "iam.outsideOrganizations.delete",
            "iam.eligibilities.list",
            "iam.eligibilities.get",
            "iam.eligibilities.create",
            "iam.eligibilities.delete",
            "iam.accessRequests.list",
            "iam.accessRequests.get",
            "iam.accessRequests.cancel",
            "iam.accessRequests.revoke",
            "platform.organizations.list",
            "platform.organizations.create",
            "platform.organizations.get",
            "platform.organizations.delete",
            "platform.organizations.newSetupCode",
            "platform.organizations.recoverEmergencyAccount",
            "platform.organizations.getEmergencyAccount",
            "platform.identityProviders.list",
            "platform.identityProviders.create",
            "platform.identityProviders.get",
            "platform.identityProviders.update",
            "platform.identityProviders.delete",
            "platform.freezes.list",
            "platform.freezes.create",
            "platform.freezes.get",
            "platform.freezes.update",
            "platform.freezes.lift",
            "platform.quotas.list",
            "platform.quotas.get",
            "platform.quotas.update",
            "platform.operations.get",
            "platform.nodes.list",
            "platform.nodes.get",
            "platform.nodes.update",
            "platform.nodes.delete",
            "platform.nodes.makeController",
            "platform.nodes.createRenewalToken",
            "platform.nodes.forceRemoveRole",
            "platform.nodes.withdrawForce",
            "platform.members.list",
            "platform.members.renew",
            "platform.members.forget",
            "platform.roleRemovals.list",
            "platform.joinTokens.list",
            "platform.joinTokens.create",
            "platform.joinTokens.get",
            "platform.joinTokens.delete",
            "platform.nodeRegistrations.list",
            "platform.nodeRegistrations.create",
            "platform.nodeRegistrations.get",
            "platform.nodeRegistrations.delete",
            "platform.adminKeys.list",
            "platform.adminKeys.create",
            "platform.adminKeys.delete",
            "platform.backup.download",
            "platform.tpmSettings.get",
            "platform.tpmSettings.update",
            "platform.levelSettings.get",
            "platform.levelSettings.update",
            "platform.bootSettings.get",
            "platform.bootSettings.update",
            "platform.nodeStreamsSettings.get",
            "platform.nodeStreamsSettings.update",
            "platform.newNodesSettings.get",
            "platform.newNodesSettings.update",
            "platform.nodeWritesSettings.get",
            "platform.nodeWritesSettings.update",
            "platform.imageSettings.get",
            "platform.imageSettings.update",
            "platform.quotaSettings.get",
            "platform.quotaSettings.update",
            "platform.storagePools.list",
            "platform.storagePools.create",
            "platform.storagePools.get",
            "platform.storagePools.update",
            "platform.storagePools.delete",
            "platform.volumeTypes.list",
            "platform.volumeTypes.create",
            "platform.volumeTypes.get",
            "platform.volumeTypes.update",
            "platform.volumeTypes.delete",
            "platform.hostNetworks.list",
            "platform.hostNetworks.create",
            "platform.hostNetworks.get",
            "platform.hostNetworks.update",
            "platform.hostNetworks.delete",
            "platform.providerNetworks.list",
            "platform.providerNetworks.create",
            "platform.providerNetworks.get",
            "platform.providerNetworks.update",
            "platform.providerNetworks.delete",
            "platform.images.list",
            "platform.images.create",
            "platform.images.get",
            "platform.images.update",
            "platform.images.delete",
            "platform.images.upload",
            "platform.placement.list",
        ];
        let names: Vec<_> = Permission::ALL.iter().map(|p| p.name()).collect();
        assert_eq!(names, known);
    }

    /// Three parts, each a camelCase word, and no name twice.
    #[test]
    fn every_permission_is_service_resource_verb() {
        let mut seen = std::collections::BTreeSet::new();
        for p in Permission::ALL {
            let parts: Vec<_> = p.name().split('.').collect();
            assert_eq!(parts.len(), 3, "{p}");
            for part in parts {
                assert!(part.starts_with(|c: char| c.is_ascii_lowercase()), "{p}");
                assert!(part.chars().all(|c| c.is_ascii_alphabetic()), "{p}");
            }
            assert!(seen.insert(p.name()), "{p} twice");
        }
    }
}

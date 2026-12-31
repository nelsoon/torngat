//! What the operator's suspension of an organization or a project leaves to its people (#552 R3-12).

use crate::Permission;

/// What becomes of a permission on what is suspended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnderSuspension {
    /// It stays: it changes nothing. So everybody there still reads, also why it is suspended, and uses
    /// the console of what runs.
    Stays,
    /// Refused to every caller, the administrator's key included.
    Refused,
    /// Refused to every caller too, unless every suspension on it allows deletes: it removes what is in
    /// an organization or project.
    RefusedUnlessDeletes,
    /// It is asked on the platform alone, where there is no suspension: what the operator does, the resume
    /// of a suspension too. On an organization or a project it would be refused.
    Platform,
}

impl Permission {
    /// Every permission is named here, so that a new one does not build until someone has decided
    /// (`the_suspension_of_a_permission_has_no_catch_all`).
    pub const fn under_a_suspension(self) -> UnderSuspension {
        match self {
            Self::ComputeInstancesList
            | Self::ComputeInstancesGet
            | Self::ComputeInstancesOpenConsole
            | Self::ComputeInstancesReadConsoleOutput
            | Self::ComputeImagesList
            | Self::ComputeImagesGet
            | Self::StorageVolumesList
            | Self::StorageVolumesGet
            | Self::NetworkNetworksList
            | Self::NetworkNetworksGet
            | Self::OpsOperationsList
            | Self::OpsOperationsGet
            | Self::TenancyOrganizationsGet
            | Self::TenancyOrganizationQuotasGet
            | Self::TenancyConstraintsGet
            | Self::TenancyFoldersList
            | Self::TenancyFoldersGet
            | Self::TenancyProjectsList
            | Self::TenancyProjectsGet
            | Self::TenancyProjectQuotasGet
            | Self::TenancySuspensionsList
            | Self::IamIdentityProvidersList
            | Self::IamIdentityProvidersGet
            | Self::IamRoleBindingsList
            | Self::IamRoleBindingsGet
            | Self::IamPolicyGet
            | Self::IamPolicyTroubleshooterGet
            | Self::IamSuperAdminGet
            | Self::IamTagKeysList
            | Self::IamDenyRulesList
            | Self::IamDenyRulesGet
            | Self::IamUsersList
            | Self::IamUsersGet
            | Self::IamGroupsList
            | Self::IamGroupsGet
            | Self::IamServiceAccountsList
            | Self::IamServiceAccountsGet
            | Self::IamExternalOrganizationsList
            | Self::IamExternalOrganizationsGet
            | Self::IamEligibilitiesList
            | Self::IamEligibilitiesGet
            | Self::IamAccessRequestsList
            | Self::IamAccessRequestsGet => UnderSuspension::Stays,
            Self::ComputeInstancesCreate
            | Self::ComputeInstancesUpdate
            | Self::ComputeImagesCreate
            | Self::ComputeImagesUpdate
            | Self::ComputeImagesUpload
            | Self::StorageVolumesCreate
            | Self::StorageVolumesUpdate
            | Self::NetworkNetworksCreate
            | Self::NetworkNetworksUpdate
            | Self::TenancyOrganizationsUpdate
            | Self::TenancyConstraintsUpdate
            | Self::TenancyFoldersCreate
            | Self::TenancyFoldersUpdate
            | Self::TenancyFoldersMove
            | Self::TenancyProjectQuotasUpdate
            | Self::TenancyProjectsCreate
            | Self::TenancyProjectsUpdate
            | Self::TenancyProjectsMove
            | Self::IamIdentityProvidersCreate
            | Self::IamIdentityProvidersUpdate
            | Self::IamIdentityProvidersDelete
            | Self::IamRoleBindingsCreate
            | Self::IamRoleBindingsDelete
            | Self::IamRolesCreate
            | Self::IamRolesUpdate
            | Self::IamRolesDelete
            | Self::IamDenyRulesCreate
            | Self::IamDenyRulesDelete
            | Self::IamTagKeysCreate
            | Self::IamTagKeysDelete
            | Self::IamTagBindingsCreate
            | Self::IamTagBindingsDelete
            | Self::IamUsersCreate
            | Self::IamUsersUpdate
            | Self::IamUsersDisable
            | Self::IamUsersResetPasskeys
            | Self::IamUsersRemovePasskey
            | Self::IamUsersDelete
            | Self::IamGroupsCreate
            | Self::IamGroupsUpdate
            | Self::IamGroupsDelete
            | Self::IamGroupsAddMember
            | Self::IamGroupsRemoveMember
            | Self::IamServiceAccountsCreate
            | Self::IamServiceAccountsUpdate
            | Self::IamServiceAccountsDelete
            | Self::IamServiceAccountKeysCreate
            | Self::IamServiceAccountKeysDelete
            | Self::IamSuperAdminRemovePasskey
            | Self::IamServiceAccountsAllowExternal
            | Self::IamServiceAccountsTrust
            | Self::IamServiceAccountsDeleteTrust
            | Self::IamExternalOrganizationsSet
            | Self::IamExternalOrganizationsDelete
            | Self::IamEligibilitiesCreate
            | Self::IamEligibilitiesDelete
            | Self::IamAccessRequestsCancel
            | Self::IamAccessRequestsRevoke
            | Self::IamAccessRequestsApproveSupport => UnderSuspension::Refused,
            Self::ComputeInstancesDelete
            | Self::ComputeImagesDelete
            | Self::StorageVolumesDelete
            | Self::NetworkNetworksDelete
            | Self::TenancyFoldersDelete
            | Self::TenancyProjectsDelete => UnderSuspension::RefusedUnlessDeletes,
            Self::PlatformOrganizationsList
            | Self::PlatformOrganizationsCreate
            | Self::PlatformOrganizationsGet
            | Self::PlatformOrganizationsDelete
            | Self::PlatformOrganizationsNewSetupCode
            | Self::PlatformOrganizationsRecoverSuperAdmin
            | Self::PlatformOrganizationsGetSuperAdmin
            | Self::PlatformAccessRequestsList
            | Self::PlatformAccessRequestsGet
            | Self::PlatformAccessRequestsCreate
            | Self::PlatformAccessRequestsCancel
            | Self::PlatformAccessRequestsRevoke
            | Self::PlatformIdentityProvidersList
            | Self::PlatformIdentityProvidersCreate
            | Self::PlatformIdentityProvidersGet
            | Self::PlatformIdentityProvidersUpdate
            | Self::PlatformIdentityProvidersDelete
            | Self::PlatformSuspensionsList
            | Self::PlatformSuspensionsCreate
            | Self::PlatformSuspensionsGet
            | Self::PlatformSuspensionsUpdate
            | Self::PlatformSuspensionsResume
            | Self::PlatformQuotasList
            | Self::PlatformQuotasGet
            | Self::PlatformQuotasUpdate
            | Self::PlatformOperationsGet
            | Self::PlatformNodesList
            | Self::PlatformNodesGet
            | Self::PlatformNodesUpdate
            | Self::PlatformNodesDelete
            | Self::PlatformNodesMakeController
            | Self::PlatformNodesCreateRenewalToken
            | Self::PlatformNodesForceRemoveRole
            | Self::PlatformNodesCancelForceRemoveRole
            | Self::PlatformMembersList
            | Self::PlatformMembersRenew
            | Self::PlatformMembersRemove
            | Self::PlatformRoleRemovalsList
            | Self::PlatformJoinTokensList
            | Self::PlatformJoinTokensCreate
            | Self::PlatformJoinTokensGet
            | Self::PlatformJoinTokensDelete
            | Self::PlatformNodeRegistrationsList
            | Self::PlatformNodeRegistrationsCreate
            | Self::PlatformNodeRegistrationsGet
            | Self::PlatformNodeRegistrationsDelete
            | Self::PlatformAdminKeysList
            | Self::PlatformAdminKeysCreate
            | Self::PlatformAdminKeysDelete
            | Self::PlatformBackupDownload
            | Self::PlatformTpmSettingsGet
            | Self::PlatformTpmSettingsUpdate
            | Self::PlatformLevelSettingsGet
            | Self::PlatformLevelSettingsUpdate
            | Self::PlatformBootSettingsGet
            | Self::PlatformBootSettingsUpdate
            | Self::PlatformNodeStreamsSettingsGet
            | Self::PlatformNodeStreamsSettingsUpdate
            | Self::PlatformDefaultNodeRolesSettingsGet
            | Self::PlatformDefaultNodeRolesSettingsUpdate
            | Self::PlatformNodeWritesSettingsGet
            | Self::PlatformNodeWritesSettingsUpdate
            | Self::PlatformImageSettingsGet
            | Self::PlatformImageSettingsUpdate
            | Self::PlatformQuotaSettingsGet
            | Self::PlatformQuotaSettingsUpdate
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
            | Self::PlatformImagesUpload
            | Self::PlatformPlacementList => UnderSuspension::Platform,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// F7: what a suspension does with each permission that a customer can hold, written out. Lines are
    /// only ever added: one that moves to `Stays` is something that a suspended customer can do from
    /// then on. A permission on the platform is of no suspension, and no other is.
    #[test]
    fn every_permission_is_classed_for_a_suspension() {
        const KNOWN: &str = "\
compute.instances.list: Stays
compute.instances.create: Refused
compute.instances.get: Stays
compute.instances.update: Refused
compute.instances.delete: RefusedUnlessDeletes
compute.instances.openConsole: Stays
compute.instances.readConsoleOutput: Stays
compute.images.list: Stays
compute.images.create: Refused
compute.images.get: Stays
compute.images.update: Refused
compute.images.delete: RefusedUnlessDeletes
compute.images.upload: Refused
storage.volumes.list: Stays
storage.volumes.create: Refused
storage.volumes.get: Stays
storage.volumes.update: Refused
storage.volumes.delete: RefusedUnlessDeletes
network.networks.list: Stays
network.networks.create: Refused
network.networks.get: Stays
network.networks.update: Refused
network.networks.delete: RefusedUnlessDeletes
ops.operations.list: Stays
ops.operations.get: Stays
tenancy.organizations.get: Stays
tenancy.organizations.update: Refused
tenancy.folders.list: Stays
tenancy.folders.create: Refused
tenancy.folders.get: Stays
tenancy.folders.update: Refused
tenancy.folders.delete: RefusedUnlessDeletes
tenancy.folders.move: Refused
tenancy.organizationQuotas.get: Stays
tenancy.projects.list: Stays
tenancy.projects.create: Refused
tenancy.projects.get: Stays
tenancy.projects.update: Refused
tenancy.projects.delete: RefusedUnlessDeletes
tenancy.projects.move: Refused
tenancy.projectQuotas.get: Stays
tenancy.projectQuotas.update: Refused
tenancy.constraints.get: Stays
tenancy.constraints.update: Refused
tenancy.suspensions.list: Stays
iam.identityProviders.list: Stays
iam.identityProviders.create: Refused
iam.identityProviders.get: Stays
iam.identityProviders.update: Refused
iam.identityProviders.delete: Refused
iam.roleBindings.list: Stays
iam.roleBindings.create: Refused
iam.roleBindings.get: Stays
iam.roleBindings.delete: Refused
iam.policy.get: Stays
iam.policyTroubleshooter.get: Stays
iam.superAdmin.get: Stays
iam.superAdmin.removePasskey: Refused
iam.roles.create: Refused
iam.roles.update: Refused
iam.roles.delete: Refused
iam.denyRules.list: Stays
iam.denyRules.create: Refused
iam.denyRules.get: Stays
iam.denyRules.delete: Refused
iam.tagKeys.list: Stays
iam.tagKeys.create: Refused
iam.tagKeys.delete: Refused
iam.tagBindings.create: Refused
iam.tagBindings.delete: Refused
iam.users.list: Stays
iam.users.create: Refused
iam.users.get: Stays
iam.users.update: Refused
iam.users.delete: Refused
iam.users.disable: Refused
iam.users.resetPasskeys: Refused
iam.users.removePasskey: Refused
iam.groups.list: Stays
iam.groups.create: Refused
iam.groups.get: Stays
iam.groups.update: Refused
iam.groups.delete: Refused
iam.groups.addMember: Refused
iam.groups.removeMember: Refused
iam.serviceAccounts.list: Stays
iam.serviceAccounts.create: Refused
iam.serviceAccounts.get: Stays
iam.serviceAccounts.update: Refused
iam.serviceAccounts.delete: Refused
iam.serviceAccountKeys.create: Refused
iam.serviceAccountKeys.delete: Refused
iam.serviceAccounts.allowExternal: Refused
iam.serviceAccounts.trust: Refused
iam.serviceAccounts.deleteTrust: Refused
iam.externalOrganizations.list: Stays
iam.externalOrganizations.get: Stays
iam.externalOrganizations.set: Refused
iam.externalOrganizations.delete: Refused
iam.eligibilities.list: Stays
iam.eligibilities.get: Stays
iam.eligibilities.create: Refused
iam.eligibilities.delete: Refused
iam.accessRequests.list: Stays
iam.accessRequests.get: Stays
iam.accessRequests.cancel: Refused
iam.accessRequests.revoke: Refused
iam.accessRequests.approveSupport: Refused
";
        let (mut found, mut platform) = (Vec::new(), 0);
        for p in Permission::ALL {
            let under = p.under_a_suspension();
            let on_platform = p.name().starts_with("platform.");
            assert_eq!(under == UnderSuspension::Platform, on_platform, "{p}");
            if on_platform {
                platform += 1;
            } else {
                found.push(format!("{p}: {under:?}"));
            }
        }
        assert_eq!(found, KNOWN.lines().collect::<Vec<_>>());
        assert!(platform > 0);
    }

    #[test]
    fn the_suspension_of_a_permission_has_no_catch_all() {
        let source = include_str!("suspension.rs");
        let decided = source.split("#[cfg(test)]").next().unwrap_or_default();
        assert!(decided.contains("match self") && !decided.contains("_ =>"));
    }
}

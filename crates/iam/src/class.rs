//! Which roles a permission may be in.

use crate::Permission;

/// Which roles a permission may be in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Class {
    /// In no role: the administrator's key alone has it ([`crate::KEY_ONLY`]).
    KeyOnly,
    /// In predefined roles, and in no custom one: who holds it can become somebody else, let
    /// somebody else in with more than they hold themselves, change how what comes in is checked, or
    /// resume the limits that hold for everybody in the organization, themselves included. Who writes
    /// an identity provider signs in as any of its users, and who sets an organization up names its
    /// administrator. Who adds a key to a service account is that
    /// account, and who changes an account makes a disabled one's keys good again. Who creates a local
    /// user has the code that signs them in, who changes one lets a disabled one in again, and who
    /// disables them can take every administrator away. Who adds a member to a group of local users gives
    /// them all that the group has, and who removes one takes it, and what a deny rule says of the group.
    /// Who renames one can give its name to another, to which an administrator then adds by mistake.
    /// Who adds a platform image, or changes
    /// where images may come from, gets into the instances that customers start from platform
    /// images. Who deletes a deny rule resumes it, and who makes one takes away what others hold.
    /// Who removes a passkey of the super admin can leave it only one that is lost.
    /// Who allows a service account into another organization lets it out, as an agreement lets people,
    /// and who has an account trust one of another organization lets that one be it.
    /// Who moves a project or a folder into another one lets in everybody who has a role there, with more than
    /// they may hold themselves.
    /// Who defines, attaches or removes a tag can lift a rule that reads it. That
    /// nobody gives more than they hold does not catch any of these.
    /// Who sets the quotas of organizations is not among them: that lets nobody in and gives them nothing.
    PredefinedOnly,
    /// In any role.
    Open,
}

impl Permission {
    /// Every permission is named here, so that a new one does not build until someone has decided:
    /// no arm takes the rest (`the_class_of_a_permission_has_no_catch_all`).
    pub const fn class(self) -> Class {
        match self {
            Self::PlatformMembersRemove
            | Self::PlatformOrganizationsRecoverSuperAdmin
            | Self::PlatformAccessRequestsCreate
            | Self::PlatformAccessRequestsCancel
            | Self::PlatformAccessRequestsRevoke
            | Self::PlatformAdminKeysList
            | Self::PlatformAdminKeysCreate
            | Self::PlatformAdminKeysDelete
            | Self::PlatformBackupDownload
            | Self::PlatformNodesMakeController => Class::KeyOnly,
            Self::TenancyConstraintsUpdate
            | Self::TenancyFoldersMove
            | Self::TenancyProjectsMove
            | Self::IamIdentityProvidersCreate
            | Self::IamIdentityProvidersUpdate
            | Self::IamIdentityProvidersDelete
            | Self::IamDenyRulesCreate
            | Self::IamDenyRulesDelete
            | Self::IamTagKeysCreate
            | Self::IamTagKeysDelete
            | Self::IamTagBindingsCreate
            | Self::IamTagBindingsDelete
            | Self::PlatformOrganizationsNewSetupCode
            | Self::PlatformIdentityProvidersCreate
            | Self::PlatformIdentityProvidersUpdate
            | Self::PlatformIdentityProvidersDelete
            | Self::IamUsersCreate
            | Self::IamUsersUpdate
            | Self::IamUsersDisable
            | Self::IamUsersResetPasskeys
            | Self::IamUsersRemovePasskey
            | Self::IamGroupsUpdate
            | Self::IamGroupsAddMember
            | Self::IamGroupsRemoveMember
            | Self::IamServiceAccountsUpdate
            | Self::IamServiceAccountKeysCreate
            | Self::IamSuperAdminRemovePasskey
            | Self::IamServiceAccountsAllowExternal
            | Self::IamServiceAccountsTrust
            | Self::IamExternalOrganizationsSet
            | Self::IamExternalOrganizationsDelete
            | Self::PlatformJoinTokensCreate
            | Self::PlatformNodeRegistrationsCreate
            | Self::PlatformTpmSettingsUpdate
            | Self::PlatformBootSettingsUpdate
            | Self::PlatformDefaultNodeRolesSettingsUpdate
            | Self::PlatformImageSettingsUpdate
            | Self::PlatformImagesCreate
            | Self::PlatformImagesUpload => Class::PredefinedOnly,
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
            | Self::OpsOperationsList
            | Self::OpsOperationsGet
            | Self::TenancyOrganizationsGet
            | Self::TenancyOrganizationQuotasGet
            | Self::TenancyOrganizationsUpdate
            | Self::TenancyFoldersList
            | Self::TenancyFoldersCreate
            | Self::TenancyFoldersGet
            | Self::TenancyFoldersUpdate
            | Self::TenancyFoldersDelete
            | Self::TenancyProjectsList
            | Self::TenancyProjectsCreate
            | Self::TenancyProjectsGet
            | Self::TenancyProjectQuotasGet
            | Self::TenancyProjectQuotasUpdate
            | Self::TenancyProjectsUpdate
            | Self::TenancyProjectsDelete
            | Self::TenancyConstraintsGet
            | Self::TenancySuspensionsList
            | Self::IamIdentityProvidersList
            | Self::IamIdentityProvidersGet
            | Self::IamRoleBindingsList
            | Self::IamRoleBindingsCreate
            | Self::IamRoleBindingsGet
            | Self::IamRoleBindingsDelete
            | Self::IamPolicyGet
            | Self::IamPolicyTroubleshooterGet
            | Self::IamSuperAdminGet
            | Self::IamRolesCreate
            | Self::IamRolesUpdate
            | Self::IamRolesDelete
            | Self::IamDenyRulesList
            | Self::IamDenyRulesGet
            | Self::IamTagKeysList
            | Self::IamUsersList
            | Self::IamUsersGet
            | Self::IamUsersDelete
            | Self::IamGroupsList
            | Self::IamGroupsGet
            | Self::IamGroupsCreate
            | Self::IamGroupsDelete
            | Self::IamServiceAccountsList
            | Self::IamServiceAccountsCreate
            | Self::IamServiceAccountsGet
            | Self::IamServiceAccountsDelete
            | Self::IamServiceAccountKeysDelete
            | Self::IamServiceAccountsDeleteTrust
            | Self::IamExternalOrganizationsList
            | Self::IamExternalOrganizationsGet
            | Self::IamEligibilitiesList
            | Self::IamEligibilitiesGet
            | Self::IamEligibilitiesCreate
            | Self::IamEligibilitiesDelete
            | Self::IamAccessRequestsList
            | Self::IamAccessRequestsGet
            | Self::IamAccessRequestsCancel
            | Self::IamAccessRequestsRevoke
            | Self::IamAccessRequestsApproveSupport
            | Self::PlatformAccessRequestsList
            | Self::PlatformAccessRequestsGet
            | Self::PlatformOrganizationsList
            | Self::PlatformOrganizationsCreate
            | Self::PlatformOrganizationsGet
            | Self::PlatformOrganizationsGetSuperAdmin
            | Self::PlatformIdentityProvidersList
            | Self::PlatformIdentityProvidersGet
            | Self::PlatformOrganizationsDelete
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
            | Self::PlatformNodesCreateRenewalToken
            | Self::PlatformNodesForceRemoveRole
            | Self::PlatformNodesCancelForceRemoveRole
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
            | Self::PlatformDefaultNodeRolesSettingsGet
            | Self::PlatformNodeWritesSettingsGet
            | Self::PlatformNodeWritesSettingsUpdate
            | Self::PlatformImageSettingsGet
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
            | Self::PlatformImagesGet
            | Self::PlatformImagesUpdate
            | Self::PlatformImagesDelete
            | Self::PlatformPlacementList => Class::Open,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::KEY_ONLY;

    /// X29: every permission and its class, written out. Lines are only ever added: one that moves
    /// to a more open class is an access that custom roles can give from then on.
    #[test]
    fn the_permission_classes_known_answer() {
        const KNOWN: &str = "\
compute.instances.list: Open
compute.instances.create: Open
compute.instances.get: Open
compute.instances.update: Open
compute.instances.delete: Open
compute.instances.openConsole: Open
compute.instances.readConsoleOutput: Open
compute.images.list: Open
compute.images.create: Open
compute.images.get: Open
compute.images.update: Open
compute.images.delete: Open
compute.images.upload: Open
storage.volumes.list: Open
storage.volumes.create: Open
storage.volumes.get: Open
storage.volumes.update: Open
storage.volumes.delete: Open
network.networks.list: Open
network.networks.create: Open
network.networks.get: Open
network.networks.update: Open
network.networks.delete: Open
ops.operations.list: Open
ops.operations.get: Open
tenancy.organizations.get: Open
tenancy.organizations.update: Open
tenancy.folders.list: Open
tenancy.folders.create: Open
tenancy.folders.get: Open
tenancy.folders.update: Open
tenancy.folders.delete: Open
tenancy.folders.move: PredefinedOnly
tenancy.organizationQuotas.get: Open
tenancy.projects.list: Open
tenancy.projects.create: Open
tenancy.projects.get: Open
tenancy.projects.update: Open
tenancy.projects.delete: Open
tenancy.projects.move: PredefinedOnly
tenancy.projectQuotas.get: Open
tenancy.projectQuotas.update: Open
tenancy.constraints.get: Open
tenancy.constraints.update: PredefinedOnly
tenancy.suspensions.list: Open
iam.identityProviders.list: Open
iam.identityProviders.create: PredefinedOnly
iam.identityProviders.get: Open
iam.identityProviders.update: PredefinedOnly
iam.identityProviders.delete: PredefinedOnly
iam.roleBindings.list: Open
iam.roleBindings.create: Open
iam.roleBindings.get: Open
iam.roleBindings.delete: Open
iam.policy.get: Open
iam.policyTroubleshooter.get: Open
iam.superAdmin.get: Open
iam.superAdmin.removePasskey: PredefinedOnly
iam.roles.create: Open
iam.roles.update: Open
iam.roles.delete: Open
iam.denyRules.list: Open
iam.denyRules.create: PredefinedOnly
iam.denyRules.get: Open
iam.denyRules.delete: PredefinedOnly
iam.tagKeys.list: Open
iam.tagKeys.create: PredefinedOnly
iam.tagKeys.delete: PredefinedOnly
iam.tagBindings.create: PredefinedOnly
iam.tagBindings.delete: PredefinedOnly
iam.users.list: Open
iam.users.create: PredefinedOnly
iam.users.get: Open
iam.users.update: PredefinedOnly
iam.users.delete: Open
iam.users.disable: PredefinedOnly
iam.users.resetPasskeys: PredefinedOnly
iam.users.removePasskey: PredefinedOnly
iam.groups.list: Open
iam.groups.create: Open
iam.groups.get: Open
iam.groups.update: PredefinedOnly
iam.groups.delete: Open
iam.groups.addMember: PredefinedOnly
iam.groups.removeMember: PredefinedOnly
iam.serviceAccounts.list: Open
iam.serviceAccounts.create: Open
iam.serviceAccounts.get: Open
iam.serviceAccounts.update: PredefinedOnly
iam.serviceAccounts.delete: Open
iam.serviceAccountKeys.create: PredefinedOnly
iam.serviceAccountKeys.delete: Open
iam.serviceAccounts.allowExternal: PredefinedOnly
iam.serviceAccounts.trust: PredefinedOnly
iam.serviceAccounts.deleteTrust: Open
iam.externalOrganizations.list: Open
iam.externalOrganizations.get: Open
iam.externalOrganizations.set: PredefinedOnly
iam.externalOrganizations.delete: PredefinedOnly
iam.eligibilities.list: Open
iam.eligibilities.get: Open
iam.eligibilities.create: Open
iam.eligibilities.delete: Open
iam.accessRequests.list: Open
iam.accessRequests.get: Open
iam.accessRequests.cancel: Open
iam.accessRequests.revoke: Open
iam.accessRequests.approveSupport: Open
platform.organizations.list: Open
platform.organizations.create: Open
platform.organizations.get: Open
platform.organizations.delete: Open
platform.organizations.newSetupCode: PredefinedOnly
platform.organizations.recoverSuperAdmin: KeyOnly
platform.organizations.getSuperAdmin: Open
platform.accessRequests.list: Open
platform.accessRequests.get: Open
platform.accessRequests.create: KeyOnly
platform.accessRequests.cancel: KeyOnly
platform.accessRequests.revoke: KeyOnly
platform.identityProviders.list: Open
platform.identityProviders.create: PredefinedOnly
platform.identityProviders.get: Open
platform.identityProviders.update: PredefinedOnly
platform.identityProviders.delete: PredefinedOnly
platform.suspensions.list: Open
platform.suspensions.create: Open
platform.suspensions.get: Open
platform.suspensions.update: Open
platform.suspensions.resume: Open
platform.quotas.list: Open
platform.quotas.get: Open
platform.quotas.update: Open
platform.operations.get: Open
platform.nodes.list: Open
platform.nodes.get: Open
platform.nodes.update: Open
platform.nodes.delete: Open
platform.nodes.makeController: KeyOnly
platform.nodes.createRenewalToken: Open
platform.nodes.forceRemoveRole: Open
platform.nodes.cancelForceRemoveRole: Open
platform.members.list: Open
platform.members.renew: Open
platform.members.remove: KeyOnly
platform.roleRemovals.list: Open
platform.joinTokens.list: Open
platform.joinTokens.create: PredefinedOnly
platform.joinTokens.get: Open
platform.joinTokens.delete: Open
platform.nodeRegistrations.list: Open
platform.nodeRegistrations.create: PredefinedOnly
platform.nodeRegistrations.get: Open
platform.nodeRegistrations.delete: Open
platform.adminKeys.list: KeyOnly
platform.adminKeys.create: KeyOnly
platform.adminKeys.delete: KeyOnly
platform.backup.download: KeyOnly
platform.tpmSettings.get: Open
platform.tpmSettings.update: PredefinedOnly
platform.levelSettings.get: Open
platform.levelSettings.update: Open
platform.bootSettings.get: Open
platform.bootSettings.update: PredefinedOnly
platform.nodeStreamsSettings.get: Open
platform.nodeStreamsSettings.update: Open
platform.defaultNodeRolesSettings.get: Open
platform.defaultNodeRolesSettings.update: PredefinedOnly
platform.nodeWritesSettings.get: Open
platform.nodeWritesSettings.update: Open
platform.imageSettings.get: Open
platform.imageSettings.update: PredefinedOnly
platform.quotaSettings.get: Open
platform.quotaSettings.update: Open
platform.storagePools.list: Open
platform.storagePools.create: Open
platform.storagePools.get: Open
platform.storagePools.update: Open
platform.storagePools.delete: Open
platform.volumeTypes.list: Open
platform.volumeTypes.create: Open
platform.volumeTypes.get: Open
platform.volumeTypes.update: Open
platform.volumeTypes.delete: Open
platform.hostNetworks.list: Open
platform.hostNetworks.create: Open
platform.hostNetworks.get: Open
platform.hostNetworks.update: Open
platform.hostNetworks.delete: Open
platform.providerNetworks.list: Open
platform.providerNetworks.create: Open
platform.providerNetworks.get: Open
platform.providerNetworks.update: Open
platform.providerNetworks.delete: Open
platform.images.list: Open
platform.images.create: PredefinedOnly
platform.images.get: Open
platform.images.update: Open
platform.images.delete: Open
platform.images.upload: PredefinedOnly
platform.placement.list: Open
";
        let found: String = Permission::ALL
            .iter()
            .map(|p| format!("{p}: {:?}\n", p.class()))
            .collect();
        assert_eq!(found, KNOWN);
    }

    /// X29.
    #[test]
    fn the_key_only_list_is_the_class() {
        for p in Permission::ALL {
            assert_eq!(p.class() == Class::KeyOnly, KEY_ONLY.contains(p), "{p}");
        }
    }

    /// X29: each arm of `class` names permissions and nothing else.
    #[test]
    fn the_class_of_a_permission_has_no_catch_all() {
        let source = include_str!("class.rs");
        let body = source.split_once("match self {").map(|(_, rest)| rest);
        let body = body.and_then(|b| b.split_once('}')).map(|(body, _)| body);
        let mut named = 0;
        for arm in body.unwrap_or_default().split_terminator(',') {
            let Some((names, class)) = arm.split_once("=>") else {
                assert!(arm.trim().is_empty(), "{arm}");
                continue;
            };
            assert!(class.trim().starts_with("Class::"), "{arm}");
            for name in names.split('|').map(str::trim) {
                let name = name.strip_prefix("Self::").unwrap_or_default();
                assert!(name.starts_with(|c: char| c.is_ascii_uppercase()), "{arm}");
                assert!(name.chars().all(|c| c.is_ascii_alphanumeric()), "{arm}");
                named += 1;
            }
        }
        assert_eq!(named, Permission::ALL.len());
    }
}

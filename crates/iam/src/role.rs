//! Roles: named lists of permissions, and the catalogue of them a decision is made with.

use std::collections::BTreeSet;
use std::sync::Arc;

use torngat_api::iam::{ACCOUNT_KEY_ROLE, NodeKind, RoleName, RoleOwner};

use crate::custom::{Custom, DamagedRole, IMPLIES, Implies, StoredRoles, imply};
use crate::{Class, Permission, Scope};

/// The permissions the administrator's key alone has: no catalogue takes a role that holds one.
/// Each is worth the whole platform, but for the three of support's requests: they are the key's as
/// support is (#552), whom an organization lets in by what the key asked for.
pub const KEY_ONLY: [Permission; 10] = [
    Permission::PlatformAdminKeysList,
    Permission::PlatformAdminKeysCreate,
    Permission::PlatformAdminKeysDelete,
    Permission::PlatformBackupDownload,
    Permission::PlatformMembersRemove,
    Permission::PlatformNodesMakeController,
    Permission::PlatformOrganizationsRecoverSuperAdmin,
    Permission::PlatformAccessRequestsCreate,
    Permission::PlatformAccessRequestsCancel,
    Permission::PlatformAccessRequestsRevoke,
];

/// A role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: RoleName,
    pub title: String,
    pub description: String,
    pub permissions: BTreeSet<Permission>,
    /// Whose it is and which, for a custom role; `None` for a predefined one.
    pub custom: Option<Custom>,
}

impl Role {
    /// Whether it can be granted on a node of this kind. A custom role's side is its owner's: its
    /// name says nothing of it.
    pub fn is_for(&self, kind: NodeKind) -> bool {
        match self.owner() {
            None => self.name.check_on(kind).is_ok(),
            Some(owner) => owner.check_on(&self.name, kind).is_ok(),
        }
    }

    /// Whether it is one of the roles of `scope`: predefined, or of the owner that `scope` is or is
    /// in. A catalogue made for another organization has none.
    pub(crate) fn is_of(&self, scope: Scope<'_>) -> bool {
        self.custom.as_ref().is_none_or(|c| c.owner.has(scope))
    }

    /// The kind of its owner; `None` for a predefined role.
    pub fn owner(&self) -> Option<RoleOwner> {
        self.custom.as_ref().map(|c| c.owner.kind())
    }

    /// Whether it may be in a catalogue.
    pub(crate) fn check(&self) -> Result<(), CatalogueError> {
        let is_custom = self.custom.is_some();
        if is_custom && self.name.is_platform() {
            return Err(CatalogueError::CustomName(self.name.clone()));
        }
        let on_platform = self.is_for(NodeKind::Platform);
        for p in &self.permissions {
            let refused = match p.class() {
                Class::KeyOnly => CatalogueError::KeyOnly,
                Class::PredefinedOnly if is_custom => CatalogueError::PredefinedOnly,
                _ if p.is_platform() != on_platform => CatalogueError::Misplaced,
                Class::PredefinedOnly | Class::Open => continue,
            };
            return Err(refused(self.name.clone(), *p));
        }
        Ok(())
    }
}

/// Why a role cannot be in a catalogue.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum CatalogueError {
    #[error("the role {0} is there twice")]
    Twice(RoleName),
    #[error("the role {0} holds {1}, which the administrator's key alone has")]
    KeyOnly(RoleName, Permission),
    /// A tenant's role with a permission of the platform, or the reverse.
    #[error("the role {0} holds {1}, which is not asked where the role is granted")]
    Misplaced(RoleName, Permission),
    #[error("the custom role {0} holds {1}, which only predefined roles hold")]
    PredefinedOnly(RoleName, Permission),
    #[error("the custom role {0} is named as a role of the platform")]
    CustomName(RoleName),
}

/// The roles there are. A value handed to each decision, not a global: the custom roles of the
/// organization, or the platform, that a request is about are more entries of it.
///
/// A role is its name and its owner together. What has a name alone can only find a role with no
/// owner ([`Catalogue::role`]).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalogue {
    /// Those with no owner. Shared: a catalogue is made for each request from the predefined one,
    /// and copies none of this.
    roles: Arc<Vec<Role>>,
    /// The custom ones, of one owner.
    custom: Vec<Role>,
    /// Custom ones that are stored and cannot be read. They give nothing.
    damaged: Vec<DamagedRole>,
}

impl Catalogue {
    /// The roles every platform has.
    pub fn predefined() -> Self {
        Self::default()
            .with(predefined_roles())
            .unwrap_or_else(|e| unreachable!("the predefined roles are a catalogue: {e}"))
    }

    /// This catalogue and `roles`. Every role of a catalogue came in here, and holds from then on
    /// what its permissions imply too: whoever reads its list reads the same one.
    pub fn with(self, roles: impl IntoIterator<Item = Role>) -> Result<Self, CatalogueError> {
        self.with_implied(roles, IMPLIES)
    }

    pub(crate) fn with_implied(
        mut self,
        roles: impl IntoIterator<Item = Role>,
        implies: Implies,
    ) -> Result<Self, CatalogueError> {
        for mut role in roles {
            if self.find(&role.name, role.owner()).is_some() {
                return Err(CatalogueError::Twice(role.name));
            }
            imply(&mut role.permissions, implies);
            role.check()?;
            match role.custom {
                None => Arc::make_mut(&mut self.roles).push(role),
                Some(_) => self.custom.push(role),
            }
        }
        Ok(self)
    }

    /// This catalogue and the custom roles that are stored for one owner.
    pub fn with_stored(mut self, stored: StoredRoles) -> Result<Self, CatalogueError> {
        self.damaged.extend(stored.damaged);
        self.with(stored.roles)
    }

    /// The roles with no owner.
    pub fn roles(&self) -> &[Role] {
        &self.roles
    }

    /// The role of this name that has no owner. Never a custom one.
    pub fn role(&self, name: &RoleName) -> Option<&Role> {
        self.roles.iter().find(|r| r.name == *name)
    }

    /// The role of this name and owner; with no owner, a predefined one.
    pub fn find(&self, name: &RoleName, owner: Option<RoleOwner>) -> Option<&Role> {
        if owner.is_none() {
            return self.role(name);
        }
        let mut custom = self.custom.iter();
        custom.find(|r| r.name == *name && r.owner() == owner)
    }

    /// Whether the owner that `scope` is, or is in, has a role of this name that cannot be read.
    pub(crate) fn is_damaged(&self, name: &RoleName, scope: Scope<'_>) -> bool {
        let is_it = |d: &DamagedRole| d.name == name.as_str() && d.owner.has(scope);
        self.damaged.iter().any(is_it)
    }

    /// The roles with no owner that hold `permission` and can be granted on a node of this kind, in
    /// the catalogue's order.
    pub fn holding(&self, permission: Permission, kind: NodeKind) -> Vec<RoleName> {
        let holds = |r: &&Role| r.is_for(kind) && r.permissions.contains(&permission);
        let holding = self.roles.iter().filter(holds);
        holding.map(|r| r.name.clone()).collect()
    }

    /// The custom roles that hold `permission` and whose owner `scope` is, or is in. Not for every
    /// caller: [`crate::custom_roles_for`] says for whom.
    pub fn holding_custom(&self, permission: Permission, scope: Scope<'_>) -> Vec<RoleName> {
        let holds = |r: &&Role| r.is_of(scope) && r.permissions.contains(&permission);
        let holding = self.custom.iter().filter(holds);
        holding.map(|r| r.name.clone()).collect()
    }
}

/// The predefined roles. What each holds is written out, so that a new permission is in no role
/// until someone puts it there (`every_permission_is_in_a_role_or_named_key_only`). A description
/// says what the role holds now: it grows with the permissions.
fn predefined_roles() -> [Role; 7] {
    use Permission as P;
    // What there is, its settings and the tags there are, for each tenant role.
    let structure = [
        P::TenancyOrganizationsGet,
        P::TenancyFoldersList,
        P::TenancyFoldersGet,
        P::TenancyProjectsList,
        P::TenancyProjectsGet,
        // Who can make something reads what it may be, and how much there may be.
        P::TenancyConstraintsGet,
        P::TenancyOrganizationQuotasGet,
        P::TenancyProjectQuotasGet,
        // That it is suspended, and why.
        P::TenancySuspensionsList,
        P::IamTagKeysList,
    ];
    let viewer_adds = [
        P::ComputeInstancesList,
        P::ComputeInstancesGet,
        P::ComputeImagesList,
        P::ComputeImagesGet,
        P::StorageVolumesList,
        P::StorageVolumesGet,
        P::NetworkNetworksList,
        P::NetworkNetworksGet,
        P::OpsOperationsList,
        P::OpsOperationsGet,
    ];
    // The console output is data, not a description: boot logs hold secrets.
    let editor_adds = [
        P::ComputeInstancesCreate,
        P::ComputeInstancesUpdate,
        P::ComputeInstancesDelete,
        P::ComputeInstancesOpenConsole,
        P::ComputeInstancesReadConsoleOutput,
        P::ComputeImagesCreate,
        P::ComputeImagesUpdate,
        P::ComputeImagesDelete,
        P::ComputeImagesUpload,
        P::StorageVolumesCreate,
        P::StorageVolumesUpdate,
        P::StorageVolumesDelete,
        P::NetworkNetworksCreate,
        P::NetworkNetworksUpdate,
        P::NetworkNetworksDelete,
        P::TenancyFoldersCreate,
        P::TenancyFoldersUpdate,
        P::TenancyProjectsCreate,
    ];
    // Who can sign in, and who may do what, for an auditor too.
    let auditor_adds = [
        P::IamIdentityProvidersList,
        P::IamIdentityProvidersGet,
        P::IamRoleBindingsList,
        P::IamRoleBindingsGet,
        P::IamPolicyGet,
        P::IamPolicyTroubleshooterGet,
        P::IamSuperAdminGet,
        P::IamDenyRulesList,
        P::IamDenyRulesGet,
        P::IamUsersList,
        P::IamUsersGet,
        P::IamGroupsList,
        P::IamGroupsGet,
        P::IamServiceAccountsList,
        P::IamServiceAccountsGet,
        P::IamExternalOrganizationsList,
        P::IamExternalOrganizationsGet,
        P::IamEligibilitiesList,
        P::IamEligibilitiesGet,
        P::IamAccessRequestsList,
        P::IamAccessRequestsGet,
    ];
    let admin_adds = [
        P::TenancyOrganizationsUpdate,
        P::TenancyFoldersDelete,
        P::TenancyFoldersMove,
        P::TenancyProjectsUpdate,
        P::TenancyProjectsDelete,
        P::TenancyProjectsMove,
        P::TenancyConstraintsUpdate,
        P::TenancyProjectQuotasUpdate,
        P::IamIdentityProvidersCreate,
        P::IamIdentityProvidersUpdate,
        P::IamIdentityProvidersDelete,
        P::IamRoleBindingsCreate,
        P::IamRoleBindingsDelete,
        P::IamRolesCreate,
        P::IamRolesUpdate,
        P::IamRolesDelete,
        P::IamDenyRulesCreate,
        P::IamDenyRulesDelete,
        P::IamTagKeysCreate,
        P::IamTagKeysDelete,
        P::IamTagBindingsCreate,
        P::IamTagBindingsDelete,
        P::IamUsersCreate,
        P::IamUsersUpdate,
        P::IamUsersDisable,
        P::IamUsersResetPasskeys,
        P::IamUsersRemovePasskey,
        P::IamUsersDelete,
        P::IamGroupsCreate,
        P::IamGroupsUpdate,
        P::IamGroupsDelete,
        P::IamGroupsAddMember,
        P::IamGroupsRemoveMember,
        P::IamServiceAccountsCreate,
        P::IamServiceAccountsUpdate,
        P::IamServiceAccountsDelete,
        P::IamServiceAccountKeysCreate,
        P::IamServiceAccountKeysDelete,
        P::IamSuperAdminRemovePasskey,
        P::IamServiceAccountsAllowExternal,
        P::IamServiceAccountsTrust,
        P::IamServiceAccountsDeleteTrust,
        P::IamExternalOrganizationsSet,
        P::IamExternalOrganizationsDelete,
        P::IamEligibilitiesCreate,
        P::IamEligibilitiesDelete,
        P::IamAccessRequestsCancel,
        P::IamAccessRequestsRevoke,
        P::IamAccessRequestsApproveSupport,
    ];
    // These four and no other (owner's decision Q733 b): an account's keys are read with it. Not to
    // change an account, which says where its keys work.
    let account_keys = [
        P::IamServiceAccountsList,
        P::IamServiceAccountsGet,
        P::IamServiceAccountKeysCreate,
        P::IamServiceAccountKeysDelete,
    ];
    let platform_viewer = [
        P::PlatformOrganizationsList,
        P::PlatformOrganizationsGet,
        P::PlatformAccessRequestsList,
        P::PlatformAccessRequestsGet,
        // Who can sign in as an operator: as an auditor reads an organization's.
        P::PlatformIdentityProvidersList,
        P::PlatformIdentityProvidersGet,
        P::PlatformSuspensionsList,
        P::PlatformSuspensionsGet,
        // Sums, by organization: no project and no object is named.
        P::PlatformQuotasList,
        P::PlatformQuotasGet,
        P::PlatformOperationsGet,
        P::PlatformNodesList,
        P::PlatformNodesGet,
        P::PlatformMembersList,
        P::PlatformRoleRemovalsList,
        P::PlatformStoragePoolsList,
        P::PlatformStoragePoolsGet,
        P::PlatformVolumeTypesList,
        P::PlatformVolumeTypesGet,
        P::PlatformHostNetworksList,
        P::PlatformHostNetworksGet,
        P::PlatformProviderNetworksList,
        P::PlatformProviderNetworksGet,
        P::PlatformImagesList,
        P::PlatformImagesGet,
    ];
    let platform_admin_adds = [
        P::PlatformOrganizationsCreate,
        P::PlatformOrganizationsDelete,
        P::PlatformOrganizationsNewSetupCode,
        // Not the viewer's: it says which organizations have no way in of their own, and when a code
        // waits to be used.
        P::PlatformOrganizationsGetSuperAdmin,
        P::PlatformIdentityProvidersCreate,
        P::PlatformIdentityProvidersUpdate,
        P::PlatformIdentityProvidersDelete,
        P::PlatformSuspensionsCreate,
        P::PlatformSuspensionsUpdate,
        P::PlatformSuspensionsResume,
        P::PlatformQuotasUpdate,
        // Not the viewer's (owner's decision Q652 a): it names every project's objects.
        P::PlatformPlacementList,
        P::PlatformNodesUpdate,
        P::PlatformNodesDelete,
        P::PlatformNodesCreateRenewalToken,
        P::PlatformNodesForceRemoveRole,
        P::PlatformNodesCancelForceRemoveRole,
        P::PlatformMembersRenew,
        P::PlatformJoinTokensList,
        P::PlatformJoinTokensCreate,
        P::PlatformJoinTokensGet,
        P::PlatformJoinTokensDelete,
        P::PlatformNodeRegistrationsList,
        P::PlatformNodeRegistrationsCreate,
        P::PlatformNodeRegistrationsGet,
        P::PlatformNodeRegistrationsDelete,
        P::PlatformTpmSettingsGet,
        P::PlatformTpmSettingsUpdate,
        P::PlatformLevelSettingsGet,
        P::PlatformLevelSettingsUpdate,
        P::PlatformBootSettingsGet,
        P::PlatformBootSettingsUpdate,
        P::PlatformNodeStreamsSettingsGet,
        P::PlatformNodeStreamsSettingsUpdate,
        P::PlatformDefaultNodeRolesSettingsGet,
        P::PlatformDefaultNodeRolesSettingsUpdate,
        P::PlatformNodeWritesSettingsGet,
        P::PlatformNodeWritesSettingsUpdate,
        P::PlatformImageSettingsGet,
        P::PlatformImageSettingsUpdate,
        P::PlatformQuotaSettingsGet,
        P::PlatformQuotaSettingsUpdate,
        P::PlatformStoragePoolsCreate,
        P::PlatformStoragePoolsUpdate,
        P::PlatformStoragePoolsDelete,
        P::PlatformVolumeTypesCreate,
        P::PlatformVolumeTypesUpdate,
        P::PlatformVolumeTypesDelete,
        P::PlatformHostNetworksCreate,
        P::PlatformHostNetworksUpdate,
        P::PlatformHostNetworksDelete,
        P::PlatformProviderNetworksCreate,
        P::PlatformProviderNetworksUpdate,
        P::PlatformProviderNetworksDelete,
        P::PlatformImagesCreate,
        P::PlatformImagesUpdate,
        P::PlatformImagesDelete,
        P::PlatformImagesUpload,
    ];
    let role = |name: &str, title: &str, description: &str, permissions: &[&[Permission]]| Role {
        name: RoleName::new(name).unwrap_or_else(|e| unreachable!("{name}: {e}")),
        title: title.to_owned(),
        description: description.to_owned(),
        permissions: permissions.concat().into_iter().collect(),
        custom: None,
    };
    [
        role(
            "viewer",
            "Viewer",
            "Reads the organization, its projects and the description of their resources. No console, no console output.",
            &[&structure, &viewer_adds],
        ),
        role(
            "editor",
            "Editor",
            "Viewer, and creates projects; creates, changes and deletes their resources; the console and its output; uploads.",
            &[&structure, &viewer_adds, &editor_adds],
        ),
        role(
            "admin",
            "Administrator",
            "Editor, and deletes projects, changes the settings of the organization and its projects, its limits, its identity providers and its tags, gives and takes away roles, and makes and deletes deny rules.",
            &[
                &structure,
                &viewer_adds,
                &editor_adds,
                &auditor_adds,
                &admin_adds,
            ],
        ),
        role(
            "auditor",
            "Auditor",
            "Reads the organization, its projects, their settings, its identity providers, its deny rules and who has which role. No resource, no console.",
            &[&structure, &auditor_adds],
        ),
        role(
            ACCOUNT_KEY_ROLE,
            "Service account key administrator",
            "Reads the service accounts, and makes and deletes their keys. Who makes a key of an account can act as it, whatever it may do.",
            &[&account_keys],
        ),
        role(
            "platform.viewer",
            "Platform viewer",
            "Reads the platform's objects, but not its security settings, tokens and keys.",
            &[&platform_viewer],
        ),
        role(
            "platform.admin",
            "Platform administrator",
            "Everything on the platform but what the administrator's key alone may do.",
            &[&platform_viewer, &platform_admin_adds],
        ),
    ]
}

//! Roles: named lists of permissions, and the catalogue of them a decision is made with.

use std::collections::BTreeSet;

use torngat_api::iam::{NodeKind, RoleName};

use crate::Permission;

/// The permissions the administrator's key alone has: no catalogue takes a role that holds one.
/// Each is worth the whole platform.
pub const KEY_ONLY: [Permission; 6] = [
    Permission::PlatformAdminKeysList,
    Permission::PlatformAdminKeysCreate,
    Permission::PlatformAdminKeysDelete,
    Permission::PlatformBackupDownload,
    Permission::PlatformMembersForget,
    Permission::PlatformNodesMakeController,
];

/// A role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Role {
    pub name: RoleName,
    pub title: String,
    pub description: String,
    pub permissions: BTreeSet<Permission>,
}

impl Role {
    /// Whether it can be granted on a node of this kind.
    pub fn is_for(&self, kind: NodeKind) -> bool {
        self.name.check_on(kind).is_ok()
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
}

/// The roles there are. A value handed to each decision, not a global: a customer's own roles are
/// more entries of it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Catalogue(Vec<Role>);

impl Catalogue {
    /// The roles every platform has.
    pub fn predefined() -> Self {
        Self::default()
            .with(predefined_roles())
            .unwrap_or_else(|e| unreachable!("the predefined roles are a catalogue: {e}"))
    }

    /// This catalogue and `roles`. Every role of a catalogue came in here.
    pub fn with(mut self, roles: impl IntoIterator<Item = Role>) -> Result<Self, CatalogueError> {
        for role in roles {
            if self.role(&role.name).is_some() {
                return Err(CatalogueError::Twice(role.name));
            }
            for p in &role.permissions {
                if KEY_ONLY.contains(p) {
                    return Err(CatalogueError::KeyOnly(role.name, *p));
                }
                if p.is_platform() != role.name.is_platform() {
                    return Err(CatalogueError::Misplaced(role.name, *p));
                }
            }
            self.0.push(role);
        }
        Ok(self)
    }

    pub fn roles(&self) -> &[Role] {
        &self.0
    }

    pub fn role(&self, name: &RoleName) -> Option<&Role> {
        self.0.iter().find(|r| r.name == *name)
    }

    /// The roles that hold `permission` and can be granted on a node of this kind, in the
    /// catalogue's order.
    pub fn holding(&self, permission: Permission, kind: NodeKind) -> Vec<RoleName> {
        let holds = |r: &&Role| r.is_for(kind) && r.permissions.contains(&permission);
        let holding = self.0.iter().filter(holds);
        holding.map(|r| r.name.clone()).collect()
    }
}

/// The predefined roles. What each holds is written out, so that a new permission is in no role
/// until someone puts it there (`every_permission_is_in_a_role_or_named_key_only`). A description
/// says what the role holds now: it grows with the permissions.
fn predefined_roles() -> [Role; 6] {
    use Permission as P;
    // What there is and its settings, for each tenant role.
    let structure = [
        P::TenancyOrganizationsGet,
        P::TenancyProjectsList,
        P::TenancyProjectsGet,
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
        P::TenancyProjectsCreate,
    ];
    // Who can sign in, for an auditor too: all it has beside `structure` until grants have routes.
    let auditor_adds = [P::IamProvidersList, P::IamProvidersGet];
    let admin_adds = [
        P::TenancyOrganizationsUpdate,
        P::TenancyProjectsUpdate,
        P::TenancyProjectsDelete,
        P::IamProvidersCreate,
        P::IamProvidersUpdate,
        P::IamProvidersDelete,
    ];
    let platform_viewer = [
        P::PlatformOrganizationsList,
        P::PlatformOrganizationsGet,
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
        // Not the viewer's (owner's decision Q652 a): it names every project's objects.
        P::PlatformPlacementList,
        P::PlatformNodesUpdate,
        P::PlatformNodesDelete,
        P::PlatformNodesCreateRenewalToken,
        P::PlatformNodesForceRemoveRole,
        P::PlatformNodesWithdrawForce,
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
        P::PlatformNewNodesSettingsGet,
        P::PlatformNewNodesSettingsUpdate,
        P::PlatformNodeWritesSettingsGet,
        P::PlatformNodeWritesSettingsUpdate,
        P::PlatformImageSettingsGet,
        P::PlatformImageSettingsUpdate,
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
            "Editor, and deletes projects, and changes the settings of the organization and its projects, and its identity providers.",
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
            "Reads the organization, its projects, their settings and its identity providers. No resource, no console.",
            &[&structure, &auditor_adds],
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

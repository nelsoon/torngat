//! The catalogue: what each role holds.

use std::collections::BTreeSet;

use torngat_api::iam::{ACCOUNT_KEY_ROLE, NodeKind};
use torngat_iam::{Catalogue, CatalogueError, KEY_ONLY, Permission, Role};

use crate::world::role;

pub const TENANT_ROLES: [&str; 4] = ["viewer", "editor", "admin", "auditor"];
const PLATFORM_ROLES: [&str; 2] = ["platform.viewer", "platform.admin"];

/// A role a customer could make: all of the networks, and nothing else.
pub fn net_ops() -> Role {
    let network = |p: &&Permission| p.name().starts_with("network.");
    Role {
        name: role("net-ops"),
        title: "Network operator".to_owned(),
        description: String::new(),
        permissions: Permission::ALL.iter().filter(network).copied().collect(),
        custom: None,
    }
}

fn holds(r: &str) -> BTreeSet<Permission> {
    let catalogue = Catalogue::predefined();
    catalogue.role(&role(r)).unwrap().permissions.clone()
}

/// I1: every permission, and the roles that hold it. Lines are only ever added: a role a line loses
/// is an access someone loses, and one it gains is an access everyone with that role gains.
///
/// `auditor` reads the structure, the settings, the identity providers and the grants.
#[test]
fn the_role_catalogue_known_answer() {
    const KNOWN: &str = "\
compute.instances.list: viewer, editor, admin
compute.instances.create: editor, admin
compute.instances.get: viewer, editor, admin
compute.instances.update: editor, admin
compute.instances.delete: editor, admin
compute.instances.openConsole: editor, admin
compute.instances.readConsoleOutput: editor, admin
compute.images.list: viewer, editor, admin
compute.images.create: editor, admin
compute.images.get: viewer, editor, admin
compute.images.update: editor, admin
compute.images.delete: editor, admin
compute.images.upload: editor, admin
storage.volumes.list: viewer, editor, admin
storage.volumes.create: editor, admin
storage.volumes.get: viewer, editor, admin
storage.volumes.update: editor, admin
storage.volumes.delete: editor, admin
network.networks.list: viewer, editor, admin
network.networks.create: editor, admin
network.networks.get: viewer, editor, admin
network.networks.update: editor, admin
network.networks.delete: editor, admin
ops.operations.list: viewer, editor, admin
ops.operations.get: viewer, editor, admin
tenancy.organizations.get: viewer, editor, admin, auditor
tenancy.organizations.update: admin
tenancy.folders.list: viewer, editor, admin, auditor
tenancy.folders.create: editor, admin
tenancy.folders.get: viewer, editor, admin, auditor
tenancy.folders.update: editor, admin
tenancy.folders.delete: admin
tenancy.folders.move: admin
tenancy.organizationQuotas.get: viewer, editor, admin, auditor
tenancy.projects.list: viewer, editor, admin, auditor
tenancy.projects.create: editor, admin
tenancy.projects.get: viewer, editor, admin, auditor
tenancy.projects.update: admin
tenancy.projects.delete: admin
tenancy.projects.move: admin
tenancy.projectQuotas.get: viewer, editor, admin, auditor
tenancy.projectQuotas.update: admin
tenancy.constraints.get: viewer, editor, admin, auditor
tenancy.constraints.update: admin
tenancy.suspensions.list: viewer, editor, admin, auditor
iam.identityProviders.list: admin, auditor
iam.identityProviders.create: admin
iam.identityProviders.get: admin, auditor
iam.identityProviders.update: admin
iam.identityProviders.delete: admin
iam.roleBindings.list: admin, auditor
iam.roleBindings.create: admin
iam.roleBindings.get: admin, auditor
iam.roleBindings.delete: admin
iam.policy.get: admin, auditor
iam.policyTroubleshooter.get: admin, auditor
iam.superAdmin.get: admin, auditor
iam.superAdmin.removePasskey: admin
iam.roles.create: admin
iam.roles.update: admin
iam.roles.delete: admin
iam.denyRules.list: admin, auditor
iam.denyRules.create: admin
iam.denyRules.get: admin, auditor
iam.denyRules.delete: admin
iam.tagKeys.list: viewer, editor, admin, auditor
iam.tagKeys.create: admin
iam.tagKeys.delete: admin
iam.tagBindings.create: admin
iam.tagBindings.delete: admin
iam.users.list: admin, auditor
iam.users.create: admin
iam.users.get: admin, auditor
iam.users.update: admin
iam.users.delete: admin
iam.users.disable: admin
iam.users.resetPasskeys: admin
iam.users.removePasskey: admin
iam.groups.list: admin, auditor
iam.groups.create: admin
iam.groups.get: admin, auditor
iam.groups.update: admin
iam.groups.delete: admin
iam.groups.addMember: admin
iam.groups.removeMember: admin
iam.serviceAccounts.list: admin, auditor, service-account-key-admin
iam.serviceAccounts.create: admin
iam.serviceAccounts.get: admin, auditor, service-account-key-admin
iam.serviceAccounts.update: admin
iam.serviceAccounts.delete: admin
iam.serviceAccountKeys.create: admin, service-account-key-admin
iam.serviceAccountKeys.delete: admin, service-account-key-admin
iam.serviceAccounts.allowExternal: admin
iam.serviceAccounts.trust: admin
iam.serviceAccounts.deleteTrust: admin
iam.externalOrganizations.list: admin, auditor
iam.externalOrganizations.get: admin, auditor
iam.externalOrganizations.set: admin
iam.externalOrganizations.delete: admin
iam.eligibilities.list: admin, auditor
iam.eligibilities.get: admin, auditor
iam.eligibilities.create: admin
iam.eligibilities.delete: admin
iam.accessRequests.list: admin, auditor
iam.accessRequests.get: admin, auditor
iam.accessRequests.cancel: admin
iam.accessRequests.revoke: admin
iam.accessRequests.approveSupport: admin
platform.organizations.list: platform.viewer, platform.admin
platform.organizations.create: platform.admin
platform.organizations.get: platform.viewer, platform.admin
platform.organizations.delete: platform.admin
platform.organizations.newSetupCode: platform.admin
platform.organizations.recoverSuperAdmin: the administrator's key only
platform.organizations.getSuperAdmin: platform.admin
platform.accessRequests.list: platform.viewer, platform.admin
platform.accessRequests.get: platform.viewer, platform.admin
platform.accessRequests.create: the administrator's key only
platform.accessRequests.cancel: the administrator's key only
platform.accessRequests.revoke: the administrator's key only
platform.identityProviders.list: platform.viewer, platform.admin
platform.identityProviders.create: platform.admin
platform.identityProviders.get: platform.viewer, platform.admin
platform.identityProviders.update: platform.admin
platform.identityProviders.delete: platform.admin
platform.suspensions.list: platform.viewer, platform.admin
platform.suspensions.create: platform.admin
platform.suspensions.get: platform.viewer, platform.admin
platform.suspensions.update: platform.admin
platform.suspensions.resume: platform.admin
platform.quotas.list: platform.viewer, platform.admin
platform.quotas.get: platform.viewer, platform.admin
platform.quotas.update: platform.admin
platform.operations.get: platform.viewer, platform.admin
platform.nodes.list: platform.viewer, platform.admin
platform.nodes.get: platform.viewer, platform.admin
platform.nodes.update: platform.admin
platform.nodes.delete: platform.admin
platform.nodes.makeController: the administrator's key only
platform.nodes.createRenewalToken: platform.admin
platform.nodes.forceRemoveRole: platform.admin
platform.nodes.cancelForceRemoveRole: platform.admin
platform.members.list: platform.viewer, platform.admin
platform.members.renew: platform.admin
platform.members.remove: the administrator's key only
platform.roleRemovals.list: platform.viewer, platform.admin
platform.joinTokens.list: platform.admin
platform.joinTokens.create: platform.admin
platform.joinTokens.get: platform.admin
platform.joinTokens.delete: platform.admin
platform.nodeRegistrations.list: platform.admin
platform.nodeRegistrations.create: platform.admin
platform.nodeRegistrations.get: platform.admin
platform.nodeRegistrations.delete: platform.admin
platform.adminKeys.list: the administrator's key only
platform.adminKeys.create: the administrator's key only
platform.adminKeys.delete: the administrator's key only
platform.backup.download: the administrator's key only
platform.tpmSettings.get: platform.admin
platform.tpmSettings.update: platform.admin
platform.levelSettings.get: platform.admin
platform.levelSettings.update: platform.admin
platform.bootSettings.get: platform.admin
platform.bootSettings.update: platform.admin
platform.nodeStreamsSettings.get: platform.admin
platform.nodeStreamsSettings.update: platform.admin
platform.defaultNodeRolesSettings.get: platform.admin
platform.defaultNodeRolesSettings.update: platform.admin
platform.nodeWritesSettings.get: platform.admin
platform.nodeWritesSettings.update: platform.admin
platform.imageSettings.get: platform.admin
platform.imageSettings.update: platform.admin
platform.quotaSettings.get: platform.admin
platform.quotaSettings.update: platform.admin
platform.storagePools.list: platform.viewer, platform.admin
platform.storagePools.create: platform.admin
platform.storagePools.get: platform.viewer, platform.admin
platform.storagePools.update: platform.admin
platform.storagePools.delete: platform.admin
platform.volumeTypes.list: platform.viewer, platform.admin
platform.volumeTypes.create: platform.admin
platform.volumeTypes.get: platform.viewer, platform.admin
platform.volumeTypes.update: platform.admin
platform.volumeTypes.delete: platform.admin
platform.hostNetworks.list: platform.viewer, platform.admin
platform.hostNetworks.create: platform.admin
platform.hostNetworks.get: platform.viewer, platform.admin
platform.hostNetworks.update: platform.admin
platform.hostNetworks.delete: platform.admin
platform.providerNetworks.list: platform.viewer, platform.admin
platform.providerNetworks.create: platform.admin
platform.providerNetworks.get: platform.viewer, platform.admin
platform.providerNetworks.update: platform.admin
platform.providerNetworks.delete: platform.admin
platform.images.list: platform.viewer, platform.admin
platform.images.create: platform.admin
platform.images.get: platform.viewer, platform.admin
platform.images.update: platform.admin
platform.images.delete: platform.admin
platform.images.upload: platform.admin
platform.placement.list: platform.admin
";
    let catalogue = Catalogue::predefined();
    let mut found = String::new();
    for p in Permission::ALL {
        let roles = catalogue.roles().iter();
        let holding: Vec<_> = roles
            .filter(|r| r.permissions.contains(p))
            .map(|r| r.name.as_str())
            .collect();
        let who = if holding.is_empty() {
            "the administrator's key only".to_owned()
        } else {
            holding.join(", ")
        };
        found += &format!("{p}: {who}\n");
    }
    assert_eq!(found, KNOWN);
}

/// S-R25 (Q733 b): the role for service accounts' keys holds four permissions and no other, none of
/// which gives a role or changes an account. Whoever is `admin` holds them all, and so gives it.
#[test]
fn the_key_role_is_exactly_four_permissions() {
    let names: Vec<_> = holds(ACCOUNT_KEY_ROLE).iter().map(|p| p.name()).collect();
    let mut known = [
        "iam.serviceAccounts.list",
        "iam.serviceAccounts.get",
        "iam.serviceAccountKeys.create",
        "iam.serviceAccountKeys.delete",
    ];
    known.sort_by_key(|n| names.iter().position(|name| name == n));
    assert_eq!(names, known);
    assert!(holds(ACCOUNT_KEY_ROLE).is_subset(&holds("admin")));
}

/// I1: the seven roles, their titles, and where each is granted.
#[test]
fn the_predefined_roles_known_answer() {
    let known = [
        ("viewer", "Viewer"),
        ("editor", "Editor"),
        ("admin", "Administrator"),
        ("auditor", "Auditor"),
        (ACCOUNT_KEY_ROLE, "Service account key administrator"),
        ("platform.viewer", "Platform viewer"),
        ("platform.admin", "Platform administrator"),
    ];
    let catalogue = Catalogue::predefined();
    let roles = catalogue.roles().iter();
    let found: Vec<_> = roles.map(|r| (r.name.as_str(), r.title.as_str())).collect();
    assert_eq!(found, known);
    for r in catalogue.roles() {
        let on = |kind| r.is_for(kind);
        let platform = PLATFORM_ROLES.contains(&r.name.as_str());
        assert_eq!(on(NodeKind::Platform), platform, "{}", r.name);
        assert_eq!(on(NodeKind::Organization), !platform, "{}", r.name);
        // The accounts there are belong to an organization.
        let below = !platform && r.name.as_str() != ACCOUNT_KEY_ROLE;
        for kind in [NodeKind::Folder, NodeKind::Project] {
            assert_eq!(on(kind), below, "{}", r.name);
        }
        assert!(!r.description.is_empty());
    }
}

/// I1: a permission is in a role, or named as the key's alone, and not both. A new one fails here
/// until someone has decided.
#[test]
fn every_permission_is_in_a_role_or_named_key_only() {
    let catalogue = Catalogue::predefined();
    for p in Permission::ALL {
        let in_a_role = catalogue.roles().iter().any(|r| r.permissions.contains(p));
        assert_ne!(in_a_role, KEY_ONLY.contains(p), "{p}");
    }
}

/// I2.
#[test]
fn viewer_holds_only_get_and_list() {
    for r in ["viewer", "auditor", "platform.viewer"] {
        for p in holds(r) {
            assert!(
                p.name().ends_with(".get") || p.name().ends_with(".list"),
                "{r}: {p}"
            );
        }
    }
}

/// I2: neither the console nor its output, which can hold secrets.
#[test]
fn no_viewer_reads_a_console() {
    let console = [
        Permission::ComputeInstancesOpenConsole,
        Permission::ComputeInstancesReadConsoleOutput,
    ];
    for p in console {
        assert!(holds("editor").contains(&p));
        for r in ["viewer", "auditor"] {
            assert!(!holds(r).contains(&p), "{r}: {p}");
        }
    }
}

/// I2: each role holds what those it is made of hold, so that who has it can give them.
#[test]
fn admin_holds_editor_and_auditor() {
    for (less, more) in [
        ("viewer", "editor"),
        ("editor", "admin"),
        ("auditor", "admin"),
        ("platform.viewer", "platform.admin"),
    ] {
        assert!(holds(less).is_subset(&holds(more)), "{less} in {more}");
    }
}

/// I5: what is the key's alone is in no role, and no catalogue takes a role that holds it, nor one
/// that crosses between the platform and the tenants, nor two of one name.
#[test]
fn no_role_reaches_a_key_only_permission() {
    let catalogue = Catalogue::predefined();
    let with = |name: &str, p: Permission| {
        let mut r = net_ops();
        r.name = role(name);
        r.permissions = [p].into();
        catalogue.clone().with([r]).map(|c| c.roles().len())
    };
    for p in KEY_ONLY {
        assert!(
            catalogue
                .roles()
                .iter()
                .all(|r| !r.permissions.contains(&p))
        );
        for name in ["mine", "platform.mine"] {
            assert_eq!(with(name, p), Err(CatalogueError::KeyOnly(role(name), p)));
        }
    }
    let (tenant, platform) = (
        Permission::ComputeInstancesGet,
        Permission::PlatformNodesGet,
    );
    assert_eq!(with("mine", tenant), Ok(8));
    assert_eq!(with("platform.mine", platform), Ok(8));
    for (name, p) in [("mine", platform), ("platform.mine", tenant)] {
        assert_eq!(with(name, p), Err(CatalogueError::Misplaced(role(name), p)));
    }
    assert_eq!(
        with("admin", tenant),
        Err(CatalogueError::Twice(role("admin")))
    );
}

/// The roles a refusal names: those that hold the permission and can be granted on that kind of
/// node, a customer's own among them.
#[test]
fn the_roles_that_hold_a_permission() {
    let catalogue = Catalogue::predefined().with([net_ops()]).unwrap();
    let names = |p, kind| -> Vec<String> {
        let holding = catalogue.holding(p, kind);
        holding.iter().map(ToString::to_string).collect()
    };
    let create = Permission::NetworkNetworksCreate;
    for kind in [NodeKind::Organization, NodeKind::Folder, NodeKind::Project] {
        assert_eq!(names(create, kind), ["editor", "admin", "net-ops"]);
    }
    assert!(names(create, NodeKind::Platform).is_empty());
    assert!(names(Permission::PlatformNodesGet, NodeKind::Project).is_empty());
}

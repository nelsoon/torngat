//! The names of the operations that no permission names.

/// The ids of the calls that share a permission or need none. Every other call is named after its
/// permission.
pub(super) const SHARED: [(&str, &str); 116] = [
    (
        "PATCH /v1/orgs/{org}/projects/{project}/instances/{instance}",
        "compute.instances.update",
    ),
    (
        "POST /v1/orgs/{org}/projects/{project}/instances/{instance}:start",
        "compute.instances.start",
    ),
    (
        "POST /v1/orgs/{org}/projects/{project}/instances/{instance}:stop",
        "compute.instances.stop",
    ),
    ("GET /v1/version", "version.get"),
    ("GET /v1/roles", "iam.predefinedRoles.list"),
    ("GET /v1/roles/{role}", "iam.predefinedRoles.get"),
    ("GET /v1/orgs/{org}/roles", "iam.roles.list"),
    ("GET /v1/orgs/{org}/roles/{role}", "iam.roles.get"),
    ("GET /v1/orgs/{org}/eligibilities", "iam.eligibilities.list"),
    (
        "GET /v1/orgs/{org}/eligibilities/{eligibility}",
        "iam.eligibilities.get",
    ),
    (
        "GET /v1/orgs/{org}/accessRequests",
        "iam.accessRequests.list",
    ),
    (
        "POST /v1/orgs/{org}/accessRequests",
        "iam.accessRequests.create",
    ),
    (
        "GET /v1/orgs/{org}/accessRequests/{request}",
        "iam.accessRequests.get",
    ),
    (
        "POST /v1/orgs/{org}/accessRequests/{request}:approve",
        "iam.accessRequests.approve",
    ),
    (
        "POST /v1/orgs/{org}/accessRequests/{request}:deny",
        "iam.accessRequests.deny",
    ),
    (
        "POST /v1/orgs/{org}/accessRequests/{request}:cancel",
        "iam.accessRequests.cancel",
    ),
    (
        "POST /v1/orgs/{org}/accessRequests/{request}:revoke",
        "iam.accessRequests.revoke",
    ),
    ("GET /v1/orgs/{org}/policy", "iam.organizationPolicy.get"),
    (
        "GET /v1/orgs/{org}/folders/{folder}/policy",
        "iam.folderPolicy.get",
    ),
    (
        "GET /v1/orgs/{org}/folders/{folder}/roleBindings",
        "iam.folderRoleBindings.list",
    ),
    (
        "POST /v1/orgs/{org}/folders/{folder}/roleBindings",
        "iam.folderRoleBindings.create",
    ),
    (
        "GET /v1/orgs/{org}/folders/{folder}/roleBindings/{binding}",
        "iam.folderRoleBindings.get",
    ),
    (
        "DELETE /v1/orgs/{org}/folders/{folder}/roleBindings/{binding}",
        "iam.folderRoleBindings.delete",
    ),
    (
        "GET /v1/orgs/{org}/projects/{project}/policy",
        "iam.projectPolicy.get",
    ),
    (
        "GET /v1/orgs/{org}/roleBindings",
        "iam.organizationRoleBindings.list",
    ),
    (
        "POST /v1/orgs/{org}/roleBindings",
        "iam.organizationRoleBindings.create",
    ),
    (
        "GET /v1/orgs/{org}/roleBindings/{binding}",
        "iam.organizationRoleBindings.get",
    ),
    (
        "DELETE /v1/orgs/{org}/roleBindings/{binding}",
        "iam.organizationRoleBindings.delete",
    ),
    (
        "GET /v1/orgs/{org}/projects/{project}/roleBindings",
        "iam.projectRoleBindings.list",
    ),
    (
        "POST /v1/orgs/{org}/projects/{project}/roleBindings",
        "iam.projectRoleBindings.create",
    ),
    (
        "GET /v1/orgs/{org}/projects/{project}/roleBindings/{binding}",
        "iam.projectRoleBindings.get",
    ),
    (
        "DELETE /v1/orgs/{org}/projects/{project}/roleBindings/{binding}",
        "iam.projectRoleBindings.delete",
    ),
    (
        "PATCH /v1/orgs/{org}/identityProviders/{provider}",
        "iam.identityProviders.update",
    ),
    (
        "POST /v1/orgs/{org}/identityProviders/{provider}:disable",
        "iam.identityProviders.disable",
    ),
    (
        "POST /v1/orgs/{org}/identityProviders/{provider}:enable",
        "iam.identityProviders.enable",
    ),
    (
        "POST /v1/orgs/{org}/identityProviders/{provider}:setWebClientSecret",
        "iam.identityProviders.setWebClientSecret",
    ),
    (
        "POST /v1/orgs/{org}/identityProviders/{provider}:removeWebClientSecret",
        "iam.identityProviders.removeWebClientSecret",
    ),
    (
        "POST /v1/orgs/{org}/users/{user}:disable",
        "iam.users.disable",
    ),
    (
        "POST /v1/orgs/{org}/users/{user}:revokeSessions",
        "iam.users.revokeSessions",
    ),
    ("PATCH /v1/orgs/{org}/users/{user}", "iam.users.update"),
    (
        "POST /v1/orgs/{org}/users/{user}:enable",
        "iam.users.enable",
    ),
    (
        "POST /v1/orgs/{org}/users/{user}:rename",
        "iam.users.rename",
    ),
    ("GET /v1/orgs/{org}/groups/{group}", "iam.groups.get"),
    ("PATCH /v1/orgs/{org}/groups/{group}", "iam.groups.update"),
    (
        "POST /v1/orgs/{org}/groups/{group}:rename",
        "iam.groups.rename",
    ),
    (
        "GET /v1/orgs/{org}/groups/{group}/members",
        "iam.groups.listMembers",
    ),
    ("GET /v1/orgs/{org}", "tenancy.organizations.get"),
    ("GET /v1/orgs/{org}/constraints", "tenancy.constraints.get"),
    (
        "PUT /v1/orgs/{org}/constraints",
        "tenancy.constraints.update",
    ),
    (
        "GET /v1/orgs/{org}/constraints/custom",
        "tenancy.customConstraints.list",
    ),
    (
        "POST /v1/orgs/{org}/constraints/custom",
        "tenancy.customConstraints.create",
    ),
    (
        "DELETE /v1/orgs/{org}/constraints/custom",
        "tenancy.customConstraints.deleteUnreadable",
    ),
    (
        "POST /v1/orgs/{org}/constraints/custom:test",
        "tenancy.customConstraints.test",
    ),
    (
        "GET /v1/orgs/{org}/constraints/custom/{constraint}",
        "tenancy.customConstraints.get",
    ),
    (
        "PATCH /v1/orgs/{org}/constraints/custom/{constraint}",
        "tenancy.customConstraints.update",
    ),
    (
        "DELETE /v1/orgs/{org}/constraints/custom/{constraint}",
        "tenancy.customConstraints.delete",
    ),
    ("GET /v1/orgs/{org}/catalog/images", "catalog.images.list"),
    (
        "GET /v1/orgs/{org}/catalog/images/{image}",
        "catalog.images.get",
    ),
    (
        "GET /v1/orgs/{org}/catalog/networks",
        "catalog.networks.list",
    ),
    (
        "GET /v1/orgs/{org}/catalog/networks/{network}",
        "catalog.networks.get",
    ),
    (
        "GET /v1/orgs/{org}/catalog/volumeTypes",
        "catalog.volumeTypes.list",
    ),
    (
        "GET /v1/orgs/{org}/catalog/volumeTypes/{type}",
        "catalog.volumeTypes.get",
    ),
    (
        "GET /v1/orgs/{org}/projects/{project}/images/{image}/upload",
        "compute.images.getUpload",
    ),
    (
        "PUT /v1/orgs/{org}/projects/{project}/images/{image}/upload/parts/{part}",
        "compute.images.uploadPart",
    ),
    (
        "POST /v1/orgs/{org}/projects/{project}/images/{image}/upload:finish",
        "compute.images.finishUpload",
    ),
    (
        "GET /v1/platform/images/{image}/upload",
        "platform.images.getUpload",
    ),
    (
        "PUT /v1/platform/images/{image}/upload/parts/{part}",
        "platform.images.uploadPart",
    ),
    (
        "POST /v1/platform/images/{image}/upload:finish",
        "platform.images.finishUpload",
    ),
    (
        "GET /v1/platform/placement/images",
        "platform.placement.listImages",
    ),
    (
        "GET /v1/platform/placement/instances",
        "platform.placement.listInstances",
    ),
    (
        "GET /v1/platform/placement/volumes",
        "platform.placement.listVolumes",
    ),
    (
        "PATCH /v1/platform/identityProviders/{provider}",
        "platform.identityProviders.update",
    ),
    (
        "POST /v1/platform/identityProviders/{provider}:disable",
        "platform.identityProviders.disable",
    ),
    (
        "POST /v1/platform/identityProviders/{provider}:enable",
        "platform.identityProviders.enable",
    ),
    (
        "PUT /v1/orgs/{org}/projects/{project}/quota",
        "tenancy.projectQuotas.update",
    ),
    (
        "DELETE /v1/orgs/{org}/projects/{project}/quota",
        "tenancy.projectQuotas.delete",
    ),
    ("PUT /v1/platform/quotas/{org}", "platform.quotas.update"),
    ("DELETE /v1/platform/quotas/{org}", "platform.quotas.delete"),
    (
        "POST /v1/platform/suspensions:resume",
        "platform.suspensions.resumeUnreadable",
    ),
    (
        "POST /v1/platform/suspensions/{id}:resume",
        "platform.suspensions.resume",
    ),
    ("GET /v1/orgs/{org}/whoami", "iam.whoami.get"),
    ("GET /v1/orgs/{org}/tagKeys", "iam.tagKeys.list"),
    ("POST /v1/orgs/{org}/tagKeys", "iam.tagKeys.create"),
    ("GET /v1/orgs/{org}/tagKeys/{key}", "iam.tagKeys.get"),
    ("DELETE /v1/orgs/{org}/tagKeys/{key}", "iam.tagKeys.delete"),
    (
        "POST /v1/orgs/{org}/tagKeys/{key}/values",
        "iam.tagValues.create",
    ),
    (
        "DELETE /v1/orgs/{org}/tagKeys/{key}/values/{value}",
        "iam.tagValues.delete",
    ),
    (
        "GET /v1/orgs/{org}/tagBindings",
        "iam.organizationTagBindings.list",
    ),
    (
        "POST /v1/orgs/{org}/tagBindings",
        "iam.organizationTagBindings.create",
    ),
    (
        "DELETE /v1/orgs/{org}/tagBindings",
        "iam.organizationTagBindings.deleteMany",
    ),
    (
        "DELETE /v1/orgs/{org}/tagBindings/{key}",
        "iam.organizationTagBindings.delete",
    ),
    (
        "GET /v1/orgs/{org}/projects/{project}/tagBindings",
        "iam.projectTagBindings.list",
    ),
    (
        "POST /v1/orgs/{org}/projects/{project}/tagBindings",
        "iam.projectTagBindings.create",
    ),
    (
        "DELETE /v1/orgs/{org}/projects/{project}/tagBindings",
        "iam.projectTagBindings.deleteMany",
    ),
    (
        "DELETE /v1/orgs/{org}/projects/{project}/tagBindings/{key}",
        "iam.projectTagBindings.delete",
    ),
    ("POST /v1/orgs/{org}/sessions", "iam.sessions.create"),
    (
        "GET /v1/orgs/{org}/sessions/current",
        "iam.sessions.getCurrent",
    ),
    (
        "DELETE /v1/orgs/{org}/sessions/current",
        "iam.sessions.deleteCurrent",
    ),
    (
        "POST /v1/orgs/{org}/sessions/current:register",
        "iam.sessions.registerCurrent",
    ),
    (
        "POST /v1/orgs/{org}/sessions/current:refresh",
        "iam.sessions.refreshCurrent",
    ),
    ("GET /v1/orgs/{org}/signIn", "iam.signIn.listProviders"),
    ("POST /v1/orgs/{org}/sessions:switch", "iam.sessions.switch"),
    (
        "POST /v1/orgs/{org}/sessions:impersonate",
        "iam.sessions.impersonate",
    ),
    (
        "POST /v1/orgs/{org}/passkeys:challenge",
        "iam.passkeys.challenge",
    ),
    (
        "POST /v1/orgs/{org}/passkeys:signIn",
        "iam.passkeys.signIn",
    ),
    (
        "POST /v1/orgs/{org}/passkeys:signInProgram",
        "iam.passkeys.signInProgram",
    ),
    (
        "POST /v1/orgs/{org}/passkeys:redeem",
        "iam.passkeys.redeem",
    ),
    (
        "POST /v1/orgs/{org}/passkeys:beginEnrolment",
        "iam.passkeys.beginEnrolment",
    ),
    ("POST /v1/orgs/{org}/passkeys:enrol", "iam.passkeys.enrol"),
    (
        "POST /v1/orgs/{org}/passkeys:confirmEnrolment",
        "iam.passkeys.confirmEnrolment",
    ),
    (
        "GET /v1/orgs/{org}/serviceAccounts/{account}",
        "iam.serviceAccounts.get",
    ),
    (
        "GET /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations",
        "iam.serviceAccounts.listExternal",
    ),
    (
        "GET /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}",
        "iam.serviceAccounts.getExternal",
    ),
    (
        "PUT /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}",
        "iam.serviceAccounts.allowExternal",
    ),
    (
        "POST /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}:newExternalId",
        "iam.serviceAccounts.newExternalId",
    ),
    (
        "DELETE /v1/orgs/{org}/serviceAccounts/{account}/externalOrganizations/{other}",
        "iam.serviceAccounts.deleteExternal",
    ),
];

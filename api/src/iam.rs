//! Roles and role bindings: who may do what, and where.
//!
//! A role is a named list of permissions. A role binding (people say *grant*) gives one role to
//! one user or one group on one [`Node`]: the platform, an organization, a folder or a project.
//! It reaches that node and everything below it. A binding is never changed: it is deleted, and
//! another is made.
//!
//! What a role holds, and who is allowed what, is the server's to say; this module has the types
//! of the requests and answers.

use std::fmt;

use serde::{Deserialize, Deserializer, Serialize};
use time::OffsetDateTime;
use uuid::Uuid;

use crate::{Etag, Name};

/// Longest identifier of a user or a group, in bytes.
pub const MAX_PRINCIPAL_ID_LEN: usize = 255;
/// Most role bindings on one node (those it inherits are not counted).
pub const MAX_ROLE_BINDINGS_PER_NODE: usize = 256;
/// What the name of a role of the platform starts with, and of no other role.
pub const PLATFORM_ROLE_PREFIX: &str = "platform.";

/// What is wrong with a role's name or a role binding. No message repeats a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RoleBindingError {
    #[error(
        "a role is named as other objects are, a role of the platform with \"platform.\" first"
    )]
    RoleName,
    #[error("a role of the platform is granted on the platform only")]
    PlatformRole,
    #[error("on the platform only a role of the platform is granted")]
    TenantRole,
    #[error(
        "principal.id must be 1 to {MAX_PRINCIPAL_ID_LEN} bytes without control or hidden characters"
    )]
    PrincipalId,
    #[error("principal.provider_uid is set by the server")]
    ServerSet,
}

/// A role's name: a [`Name`], or `platform.` and a [`Name`] for a role of the platform.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct RoleName(String);

impl RoleName {
    pub fn new(s: impl Into<String>) -> Result<Self, RoleBindingError> {
        let s = s.into();
        let last = s.strip_prefix(PLATFORM_ROLE_PREFIX).unwrap_or(&s);
        Name::new(last).map_err(|_| RoleBindingError::RoleName)?;
        Ok(Self(s))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Whether it is a role of the platform, granted there and nowhere else.
    pub fn is_platform(&self) -> bool {
        self.0.starts_with(PLATFORM_ROLE_PREFIX)
    }

    /// Whether a role of this name can be granted on a node of this kind, if there is one.
    pub fn check_on(&self, kind: NodeKind) -> Result<(), RoleBindingError> {
        match (self.is_platform(), kind == NodeKind::Platform) {
            (true, false) => Err(RoleBindingError::PlatformRole),
            (false, true) => Err(RoleBindingError::TenantRole),
            (true, true) | (false, false) => Ok(()),
        }
    }
}

impl<'de> Deserialize<'de> for RoleName {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(d)?).map_err(serde::de::Error::custom)
    }
}

impl fmt::Display for RoleName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

/// Where a role is granted. Not a [`crate::Scope`], which says where a resource lives: nothing
/// lives in a folder, but a role can be granted on one.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum Node {
    /// Braces, as serde lets a variant without them take any field.
    Platform {},
    Organization {
        org: Name,
    },
    Folder {
        org: Name,
        folder: Name,
    },
    Project {
        org: Name,
        project: Name,
    },
}

/// The kind of a [`Node`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeKind {
    Platform,
    Organization,
    Folder,
    Project,
}

impl Node {
    pub fn kind(&self) -> NodeKind {
        match self {
            Self::Platform {} => NodeKind::Platform,
            Self::Organization { .. } => NodeKind::Organization,
            Self::Folder { .. } => NodeKind::Folder,
            Self::Project { .. } => NodeKind::Project,
        }
    }
}

/// Its path: `platform`, `orgs/acme`, `orgs/acme/folders/eng`, `orgs/acme/projects/web`.
impl fmt::Display for Node {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Platform {} => f.write_str("platform"),
            Self::Organization { org } => write!(f, "orgs/{org}"),
            Self::Folder { org, folder } => write!(f, "orgs/{org}/folders/{folder}"),
            Self::Project { org, project } => write!(f, "orgs/{org}/projects/{project}"),
        }
    }
}

/// Whether a role is granted to one user or to a group of them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalKind {
    User,
    Group,
}

/// Who a role is granted to: a user or a group of an identity provider.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Principal {
    pub kind: PrincipalKind,
    /// The provider's name when the role was granted. Shown, and never used to decide.
    pub provider: Name,
    /// Server-set, and refused in a request: the uid of the provider's record. A provider deleted
    /// and made again under its name is another one, and gets none of the first one's roles.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provider_uid: Option<Uuid>,
    /// The user's or the group's identifier, exactly as the provider gives it: compared byte for
    /// byte. Never an e-mail address or a display name for a user.
    pub id: String,
}

/// What a role binding says. A field that is not known is refused, not left out: one of a later
/// release could narrow what the binding gives.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBindingSpec {
    pub role: RoleName,
    pub principal: Principal,
}

/// Body of a `POST` on a node's `roleBindings`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CreateRoleBindingRequest {
    pub spec: RoleBindingSpec,
}

impl CreateRoleBindingRequest {
    /// Checks a request for a binding on a node of this kind. Whether there is such a role, and
    /// such a provider, only the server knows.
    pub fn validate(&self, on: NodeKind) -> Result<(), RoleBindingError> {
        let RoleBindingSpec { role, principal } = &self.spec;
        role.check_on(on)?;
        if principal.provider_uid.is_some() {
            return Err(RoleBindingError::ServerSet);
        }
        let id = &principal.id;
        if id.is_empty() || id.len() > MAX_PRINCIPAL_ID_LEN || id.chars().any(crate::is_hidden) {
            return Err(RoleBindingError::PrincipalId);
        }
        Ok(())
    }
}

/// How a role binding was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    /// By someone who holds the role there.
    Direct,
    /// With the organization's first provider, by the platform's operator.
    Setup,
    /// To who set the organization up with the one-time code its operator gave them.
    SetupCode,
    /// By the platform's operator, for an organization that had lost its administrators.
    Recovery,
}

/// What the server says of a role binding. All of it is server-set.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBindingMeta {
    /// The binding's id, in paths too. Never used again.
    pub uid: Uuid,
    pub node: Node,
    /// The uid the node had when the role was granted: a node deleted and made again under its
    /// name is another one, where the binding gives nothing. Absent on the platform alone.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_uid: Option<Uuid>,
    #[serde(with = "time::serde::rfc3339")]
    pub create_time: OffsetDateTime,
    /// Who granted the role, as the server's log names them.
    pub created_by: String,
    pub origin: Origin,
}

/// Why a role binding gives nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NotApplied {
    /// What is stored is not a role binding that this server writes.
    Unreadable,
    /// It was made on an earlier object of the node's name.
    AnotherIncarnation,
    /// The server knows no role of this name.
    UnknownRole,
    /// The role is not one that is granted on this kind of node.
    MisplacedRole,
    /// The identity provider was deleted.
    ProviderGone,
    ProviderDisabled,
}

/// Computed when a role binding is read, never stored.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RoleBindingStatus {
    /// Whether the binding gives its role now; absent where it was not computed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub applies: Option<bool>,
    /// Why not, when it does not.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<NotApplied>,
}

/// One role, given to one user or group on one node. Not an [`crate::Object`]: it has no name, no
/// labels, and can sit on a folder.
///
/// A role binding only ever gives: none denies anything or narrows another. So one that cannot be
/// read gives nothing and is passed over. What denies is never a field of this type.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RoleBinding {
    pub metadata: RoleBindingMeta,
    pub spec: RoleBindingSpec,
    #[serde(default)]
    pub status: RoleBindingStatus,
}

/// Answer to `GET .../policy`: the role bindings that count on a node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub node: Node,
    /// Changes with every change of the node's own bindings.
    pub etag: Etag,
    /// The node's own and those of the nodes above it, each with the node it is on.
    pub bindings: Vec<RoleBinding>,
    /// There is a node above whose bindings the caller may not list, whether it has any or not.
    pub inherited_hidden: bool,
}

/// Answer to `GET /v1/roles/{role}`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Role {
    pub name: RoleName,
    pub title: String,
    pub description: String,
    /// The kinds of node it can be granted on.
    pub granted_on: Vec<NodeKind>,
    /// The names of the permissions it holds (`compute.instances.get`), sorted.
    pub permissions: Vec<String>,
}

/// The `details` of a `403 PERMISSION_DENIED`: what was refused, and which roles would do. It says
/// nothing of whether the resource exists, and names no binding and no other principal.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PermissionDenied {
    pub permission: String,
    /// The node the permission was asked on, as the request named it.
    pub resource: String,
    /// The roles that hold the permission on that kind of node.
    pub roles: Vec<RoleName>,
    /// The rules that refused it. Always empty in this version.
    #[serde(default)]
    pub decided_by: Vec<String>,
}

#[cfg(test)]
#[allow(clippy::unwrap_used)]
mod tests {
    use serde_json::json;

    use super::*;

    const KINDS: [NodeKind; 4] = [
        NodeKind::Platform,
        NodeKind::Organization,
        NodeKind::Folder,
        NodeKind::Project,
    ];

    fn request(role: &str, id: &str) -> CreateRoleBindingRequest {
        serde_json::from_value(json!({"spec": {
            "role": role,
            "principal": {"kind": "user", "provider": "corp", "id": id},
        }}))
        .unwrap()
    }

    #[test]
    fn a_role_is_named_as_an_object_is() {
        for ok in ["viewer", "net-ops", "platform.viewer", "platform"] {
            assert_eq!(RoleName::new(ok).unwrap().as_str(), ok);
        }
        for bad in [
            "",
            "Viewer",
            "acme.viewer",
            "platform.",
            "platform.a.b",
            "platform.platform.a",
            ".viewer",
            "a/b",
        ] {
            assert_eq!(
                RoleName::new(bad),
                Err(RoleBindingError::RoleName),
                "{bad:?}"
            );
            assert!(
                serde_json::from_value::<RoleName>(json!(bad)).is_err(),
                "{bad:?}"
            );
        }
    }

    /// I4: the platform takes its own roles only, and they are granted nowhere else.
    #[test]
    fn a_platform_binding_refuses_a_tenant_role() {
        for kind in KINDS {
            let tenant_role = request("admin", "u").validate(kind);
            let platform_role = request("platform.admin", "u").validate(kind);
            if kind == NodeKind::Platform {
                assert_eq!(tenant_role, Err(RoleBindingError::TenantRole));
                assert_eq!(platform_role, Ok(()));
            } else {
                assert_eq!(tenant_role, Ok(()), "{kind:?}");
                assert_eq!(
                    platform_role,
                    Err(RoleBindingError::PlatformRole),
                    "{kind:?}"
                );
            }
        }
    }

    /// An identifier is taken at its bound, in bytes, and refused over it, empty, or with a
    /// character that does not show.
    #[test]
    fn a_principal_s_identifier_is_bounded() {
        let check = |id: &str| request("viewer", id).validate(NodeKind::Project);
        for ok in ["u", "a b/c:d", &"a".repeat(255), &"é".repeat(127)] {
            assert_eq!(check(ok), Ok(()), "{ok:?}");
        }
        for bad in ["", &"a".repeat(256), &"é".repeat(128), "a\nb", "a\u{202E}b"] {
            assert_eq!(check(bad), Err(RoleBindingError::PrincipalId), "{bad:?}");
        }
    }

    /// The provider's uid decides who gets the role, so a client never gives it.
    #[test]
    fn a_request_that_sets_the_provider_s_uid_is_refused() {
        let mut r = request("viewer", "u");
        r.spec.principal.provider_uid = Some(Uuid::nil());
        assert_eq!(
            r.validate(NodeKind::Project),
            Err(RoleBindingError::ServerSet)
        );
    }

    /// The binding as JSON. A field that what is stored of it does not know is refused: left out, a
    /// later release's condition would read as a binding without one.
    #[test]
    fn a_role_binding_refuses_what_it_does_not_know() {
        let known = json!({
            "metadata": {
                "uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6b",
                "node": {"kind": "folder", "org": "acme", "folder": "eng"},
                "node_uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6c",
                "create_time": "2026-12-14T10:00:00Z",
                "created_by": "laptop",
                "origin": "setup_code",
            },
            "spec": {
                "role": "viewer",
                "principal": {
                    "kind": "group",
                    "provider": "corp",
                    "provider_uid": "0193b2a4-5c6d-7e8f-9a0b-1c2d3e4f5a6d",
                    "id": "ops",
                },
            },
            "status": {},
        });
        let read: RoleBinding = serde_json::from_value(known.clone()).unwrap();
        assert_eq!(serde_json::to_value(&read).unwrap(), known);
        let mut on_platform = known.clone();
        on_platform["metadata"]["node"] = json!({"kind": "platform"});
        for known in [&known, &on_platform] {
            assert!(serde_json::from_value::<RoleBinding>(known.clone()).is_ok());
            for at in [
                "",
                "/metadata",
                "/metadata/node",
                "/spec",
                "/spec/principal",
            ] {
                let mut more = known.clone();
                more.pointer_mut(at).unwrap()["until"] = json!("2027-01-01T00:00:00Z");
                let read = serde_json::from_value::<RoleBinding>(more);
                assert!(read.is_err(), "{at:?} of {known}");
            }
        }
        for (at, unknown) in [
            ("/spec/principal/kind", "robot"),
            ("/spec/role", "a.b"),
            ("/metadata/origin", "elsewhere"),
            ("/metadata/node/kind", "region"),
        ] {
            let mut other = known.clone();
            *other.pointer_mut(at).unwrap() = json!(unknown);
            assert!(
                serde_json::from_value::<RoleBinding>(other).is_err(),
                "{at}"
            );
        }
    }

    #[test]
    fn a_node_reads_as_its_path_and_knows_its_kind() {
        for ((node, path), kind) in [
            (json!({"kind": "platform"}), "platform"),
            (json!({"kind": "organization", "org": "acme"}), "orgs/acme"),
            (
                json!({"kind": "folder", "org": "acme", "folder": "eng"}),
                "orgs/acme/folders/eng",
            ),
            (
                json!({"kind": "project", "org": "acme", "project": "web"}),
                "orgs/acme/projects/web",
            ),
        ]
        .into_iter()
        .zip(KINDS)
        {
            let node: Node = serde_json::from_value(node).unwrap();
            assert_eq!((node.to_string().as_str(), node.kind()), (path, kind));
        }
    }

    /// The details of a refusal, as clients parse them.
    #[test]
    fn a_refusal_s_details_known_answer() {
        let details = PermissionDenied {
            permission: "compute.instances.create".into(),
            resource: "orgs/acme/projects/web".into(),
            roles: ["editor", "admin"]
                .map(|r| RoleName::new(r).unwrap())
                .into(),
            decided_by: Vec::new(),
        };
        assert_eq!(
            serde_json::to_value(details).unwrap(),
            json!({
                "permission": "compute.instances.create",
                "resource": "orgs/acme/projects/web",
                "roles": ["editor", "admin"],
                "decided_by": [],
            })
        );
    }
}

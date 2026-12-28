//! A role as a caller reads it, one that every platform has or one of an organization's own.

use torngat_api::iam::{NodeKind, Role};

/// Whichever it is. When a custom one was made and what it is now the caller adds, from its record.
pub(crate) fn shown(role: &torngat_iam::Role) -> Role {
    let kinds = [
        NodeKind::Platform,
        NodeKind::Organization,
        NodeKind::Folder,
        NodeKind::Project,
    ];
    let mut permissions: Vec<String> = role.permissions.iter().map(|p| p.name().into()).collect();
    permissions.sort_unstable();
    Role {
        name: role.name.clone(),
        owner: role.owner(),
        uid: role.custom.as_ref().map(|c| c.uid),
        etag: None,
        title: role.title.clone(),
        description: role.description.clone(),
        granted_on: kinds.into_iter().filter(|k| role.is_for(*k)).collect(),
        permissions,
        inactive_permissions: (role.custom.iter())
            .flat_map(|c| c.inactive.iter().cloned())
            .collect(),
        create_time: None,
        created_by: None,
        update_time: None,
        updated_by: None,
        unreadable: false,
        same_name_as_predefined: false,
    }
}

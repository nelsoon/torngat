//! The roles that every platform has (`GET /v1/roles`): what each holds and where it is given. The
//! same for every caller, from the catalogue alone; nothing is read. The roles that an organization
//! makes for itself are not among them.

use axum::extract::Path;
use torngat_api::iam::{NodeKind, Role, RoleName};
use torngat_iam::Catalogue;

use crate::ApiError;
use crate::answer::Show;
use crate::crud::{Params, invalid};
use crate::handlers::{DEFAULT_PAGE, ListQuery, ListResponse, MAX_PAGE, query};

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

pub async fn list_roles(q: Params<ListQuery>) -> Result<Show<ListResponse<Role>>, ApiError> {
    let q = query(q)?;
    let catalogue = Catalogue::predefined();
    let mut left = catalogue.roles();
    if let Some(last) = &q.page_token {
        let at = left.iter().position(|r| r.name.as_str() == last);
        let at = at.ok_or_else(|| invalid("page_token is no role"))?;
        left = &left[at + 1..];
    }
    let size = q.page_size.unwrap_or(DEFAULT_PAGE).clamp(1, MAX_PAGE);
    let items: Vec<_> = left.iter().take(size).map(shown).collect();
    let last = items.last().filter(|_| left.len() > size);
    let next_page_token = last.map(|r| r.name.to_string());
    Ok(Show(ListResponse {
        items,
        next_page_token,
    }))
}

pub async fn get_role(Path(role): Path<String>) -> Result<Show<Role>, ApiError> {
    let name = RoleName::new(role).map_err(invalid)?;
    let catalogue = Catalogue::predefined();
    let role = catalogue.role(&name);
    let role = role.ok_or_else(|| ApiError::NotFound(format!("roles/{name}")))?;
    Ok(Show(shown(role)))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::panic)]
mod tests {
    use axum::extract::Query;

    use super::*;

    async fn page(
        size: usize,
        token: Option<&str>,
    ) -> Result<(Vec<Role>, Option<String>), ApiError> {
        let q = ListQuery {
            page_size: Some(size),
            page_token: token.map(Into::into),
        };
        let Show(page) = list_roles(Ok(Query(q))).await?;
        Ok((page.items, page.next_page_token))
    }

    /// Every role of the catalogue once, whatever the page, with what the evaluator gives by it.
    #[tokio::test]
    async fn every_predefined_role_is_listed() {
        let catalogue = Catalogue::predefined();
        let (all, next) = page(1000, None).await.unwrap();
        assert_eq!(next, None);
        assert_eq!(all.len(), catalogue.roles().len());
        for (role, of) in all.iter().zip(catalogue.roles()) {
            assert_eq!(role.name, of.name);
            let held = role.permissions.iter();
            let held: Vec<_> = held
                .map(|p| torngat_iam::Permission::ALL.iter().find(|q| q.name() == p))
                .collect();
            assert_eq!(held.len(), of.permissions.len());
            assert!(
                held.iter().all(|p| of.permissions.contains(p.unwrap())),
                "{role:?}"
            );
            let on_platform = role.granted_on == [NodeKind::Platform];
            assert_eq!(
                on_platform,
                role.name.as_str().starts_with("platform."),
                "{role:?}"
            );
            assert!(
                on_platform || !role.granted_on.contains(&NodeKind::Platform),
                "{role:?}"
            );
        }
        let (mut paged, mut next) = page(2, None).await.unwrap();
        while let Some(token) = next {
            let (more, then) = page(2, Some(&token)).await.unwrap();
            assert!(!more.is_empty());
            paged.extend(more);
            next = then;
        }
        assert_eq!(paged, all);
        let told = page(2, Some("none")).await;
        assert!(
            matches!(told, Err(ApiError::InvalidArgument(_))),
            "{told:?}"
        );
    }
}

//! The roles that every platform has (`GET /v1/roles`): what each holds and where it is given. The
//! same for every caller, from the catalogue alone; nothing is read. The roles that an organization
//! makes for itself are not among them.

use axum::extract::Path;
use torngat_api::iam::{Role, RoleName};
use torngat_iam::Catalogue;

use crate::ApiError;
use crate::answer::Show;
use crate::crud::{Params, invalid};
use crate::handlers::{ListQuery, ListResponse, query};
use crate::pages;
use crate::roles::shown;

pub async fn list_roles(q: Params<ListQuery>) -> Result<Show<ListResponse<Role>>, ApiError> {
    let q = query(q)?;
    let catalogue = Catalogue::predefined();
    let mut left = catalogue.roles();
    if let Some(last) = &q.page_token {
        let at = left.iter().position(|r| r.name.as_str() == last);
        let at = at.ok_or_else(|| invalid("page_token is no role"))?;
        left = &left[at + 1..];
    }
    let items = left.iter().map(|r| (r.name.to_string(), shown(r)));
    Ok(Show(pages::of(q.page_size, items, None)))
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
    use torngat_api::iam::NodeKind;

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

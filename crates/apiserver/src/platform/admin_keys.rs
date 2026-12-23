//! The administrator keys' routes (`/v1/platform/adminKeys`). The keys themselves, and the gate's
//! reading of them: [`crate::admin_keys`].

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use torngat_api::Name;
use torngat_api::admin::{AdminKeyEntry, AdminKeyList, RemoveAdminKey};
use torngat_iam::Principal;
use torngat_pki::admin::AdminFingerprint;

use crate::admin_keys::{AdminKey, AdminKeys, read};
use crate::handlers::{body, query};
use crate::merge::Only;
use crate::{ApiError, AppState};

/// Refuses a change of the keys unless `keys` (the list read for its compare-and-swap) still holds
/// the key the request was made with: one removed after the request was let in changes nothing.
/// The key itself, never its name: another key may have taken that since. The answer is that key.
fn still_held(keys: &AdminKeys, by: &Principal) -> Result<AdminFingerprint, ApiError> {
    let (_, key) = author(by)?;
    if keys.holds(&key) {
        Ok(key)
    } else {
        Err(ApiError::Unauthenticated)
    }
}

/// The administrator key `by` proved, its name and itself, for a change that is a key's alone or
/// whose record keeps the key as its author. Anyone else is refused, and no key is made up.
pub(crate) fn author(by: &Principal) -> Result<(&Name, AdminFingerprint), ApiError> {
    by.admin_key().ok_or(ApiError::AdminKeyOnly)
}

fn list(keys: &AdminKeys) -> Json<AdminKeyList> {
    Json(AdminKeyList {
        keys: keys
            .keys()
            .iter()
            .map(|k| AdminKeyEntry {
                name: k.name.clone(),
                fingerprint: k.fingerprint.to_string(),
            })
            .collect(),
    })
}

/// Writes `keys` over the value of `revision`, through the controller program's operation
/// `AdminKeys.Replace` (#144 S2-3c): `409` if it changed since.
async fn replace(st: &AppState, keys: &AdminKeys, revision: u64) -> Result<(), ApiError> {
    let written = st.seam.replace_admin_keys(keys, revision).await;
    // Whatever the outcome: a write whose outcome is unknown may have been made.
    st.admin_keys.forget().await;
    Ok(written?)
}

pub async fn get_keys(State(st): State<AppState>) -> Result<Json<AdminKeyList>, ApiError> {
    Ok(list(&read(&st.seam).await?.0))
}

/// Adds a key: refused for a name or a key already kept, and past
/// [`crate::admin_keys::MAX_ADMIN_KEYS`].
pub async fn add_key(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    b: Result<Json<Only<AdminKeyEntry>>, JsonRejection>,
) -> Result<Json<AdminKeyList>, ApiError> {
    let Only(req) = body(b)?;
    let fingerprint =
        AdminFingerprint::parse(&req.fingerprint).map_err(ApiError::InvalidArgument)?;
    let (keys, revision) = read(&st.seam).await?;
    let by = still_held(&keys, &by)?;
    if keys.keys().iter().any(|k| k.name == req.name) {
        return Err(ApiError::AlreadyExists(format!(
            "platform/adminKeys/{}",
            req.name
        )));
    }
    if keys.holds(&fingerprint) {
        return Err(ApiError::AlreadyExists(format!("the key {fingerprint}")));
    }
    let keys = keys
        .with(AdminKey {
            name: req.name.clone(),
            fingerprint,
        })
        .map_err(ApiError::FailedPrecondition)?;
    replace(&st, &keys, revision).await?;
    tracing::info!(
        name = %req.name,
        %fingerprint,
        %by,
        "administrator key added"
    );
    Ok(list(&keys))
}

/// Removes a key: refused for the last one and for the key the request was made with (so that the
/// caller's key remains after any removal), and, with `?fingerprint=`, unless the key under that
/// name has that fingerprint (`409`).
pub async fn remove_key(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    Path(name): Path<String>,
    q: Result<Query<RemoveAdminKey>, QueryRejection>,
) -> Result<Json<AdminKeyList>, ApiError> {
    let not_found = || ApiError::NotFound(format!("platform/adminKeys/{name}"));
    let n = Name::new(name.as_str()).map_err(|_| not_found())?;
    let expected = query(q)?
        .fingerprint
        .map(|f| AdminFingerprint::parse(&f).map_err(ApiError::InvalidArgument))
        .transpose()?;
    let (keys, revision) = read(&st.seam).await?;
    let by = still_held(&keys, &by)?;
    let removed = keys
        .keys()
        .iter()
        .find(|k| k.name == n)
        .ok_or_else(not_found)?
        .fingerprint;
    if let Some(e) = expected
        && e != removed
    {
        return Err(ApiError::Aborted(format!(
            "the key named {n} is not {e}: it changed since it was read"
        )));
    }
    if by == removed {
        return Err(ApiError::FailedPrecondition(format!(
            "{n} is the key this request was made with: remove it with another key"
        )));
    }
    let keys = keys
        .without(&n)
        .ok_or_else(not_found)?
        .map_err(ApiError::FailedPrecondition)?;
    replace(&st, &keys, revision).await?;
    tracing::info!(
        name = %n,
        fingerprint = %removed,
        %by,
        "administrator key removed"
    );
    Ok(list(&keys))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> Name {
        Name::new(s).unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn key(n: &str, b: u8) -> AdminKey {
        AdminKey {
            name: name(n),
            fingerprint: AdminFingerprint([b; 32]),
        }
    }

    /// A change by a key that the list read for its compare-and-swap no longer holds (removed after
    /// its request was let in, so the handler is called straight here) is refused `401` and
    /// changes nothing: neither an add nor a removal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_removed_in_flight_changes_nothing() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let (keys, _) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        let gone = Principal::AdminKey {
            name: name("test"),
            fingerprint: AdminFingerprint([9; 32]),
        };
        let entry = AdminKeyEntry {
            name: name("k2"),
            fingerprint: AdminFingerprint([2; 32]).to_string(),
        };
        let r = add_key(
            State(st.clone()),
            Extension(gone.clone()),
            Ok(Json(Only(entry))),
        )
        .await;
        assert!(matches!(r, Err(ApiError::Unauthenticated)), "{r:?}");
        let r = remove_key(
            State(st.clone()),
            Extension(gone),
            Path("test".into()),
            Ok(Query(RemoveAdminKey::default())),
        )
        .await;
        assert!(matches!(r, Err(ApiError::Unauthenticated)), "{r:?}");
        let (now, _) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        assert_eq!(now, keys, "nothing changed");
        // The administrator's own key, held: let through.
        let entry = AdminKeyEntry {
            name: name("k2"),
            fingerprint: AdminFingerprint([2; 32]).to_string(),
        };
        let r = add_key(
            State(st),
            Extension(crate::testing::principal()),
            Ok(Json(Only(entry))),
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
        store
            .shutdown()
            .await
            .unwrap_or_else(|e| unreachable!("{e}"));
    }

    /// S-R23: a service account, one named as an administrator key is and with a key of that name
    /// too, is refused `403` and changes no administrator key.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_service_account_is_no_administrator_key() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let (keys, _) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        let app = crate::testing::service_account(1);
        let entry = AdminKeyEntry {
            name: name("k2"),
            fingerprint: AdminFingerprint([2; 32]).to_string(),
        };
        let r = add_key(
            State(st.clone()),
            Extension(app.clone()),
            Ok(Json(Only(entry))),
        )
        .await;
        assert!(matches!(r, Err(ApiError::AdminKeyOnly)), "{r:?}");
        let r = remove_key(
            State(st.clone()),
            Extension(app),
            Path("test".into()),
            Ok(Query(RemoveAdminKey::default())),
        )
        .await;
        assert!(matches!(r, Err(ApiError::AdminKeyOnly)), "{r:?}");
        let (now, _) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        assert_eq!(now, keys, "nothing changed");
        store
            .shutdown()
            .await
            .unwrap_or_else(|e| unreachable!("{e}"));
    }

    /// A key is its fingerprint, never its name: when the caller's key was removed after its request
    /// was let in, and another added under the same name, the caller's change is refused `401` and
    /// changes nothing, an add and a removal alike.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_replaced_under_its_name_in_flight_changes_nothing() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let by = crate::testing::principal();
        let replaced = AdminKeys::new(vec![key("test", 9), key("spare", 3)])
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(by.name(), &replaced.keys()[0].name);
        crate::testing::write_keys(&store, &replaced).await;
        let entry = AdminKeyEntry {
            name: name("k2"),
            fingerprint: AdminFingerprint([2; 32]).to_string(),
        };
        let r = add_key(
            State(st.clone()),
            Extension(by.clone()),
            Ok(Json(Only(entry))),
        )
        .await;
        assert!(matches!(r, Err(ApiError::Unauthenticated)), "{r:?}");
        let r = remove_key(
            State(st),
            Extension(by),
            Path("spare".into()),
            Ok(Query(RemoveAdminKey::default())),
        )
        .await;
        assert!(matches!(r, Err(ApiError::Unauthenticated)), "{r:?}");
        let (now, _) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        assert_eq!(now, replaced, "nothing changed");
        store
            .shutdown()
            .await
            .unwrap_or_else(|e| unreachable!("{e}"));
    }

    /// A change made on a list read before another change committed is refused (`409`), and the
    /// other change stays: the compare-and-swap on the revision read, without a race to win.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_change_of_a_stale_list_is_aborted() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state_of(crate::routes::Side::Platform, &store, dir.path());
        let (keys, stale) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        let other = keys
            .with(key("other", 2))
            .unwrap_or_else(|e| unreachable!("{e}"));
        replace(&st, &other, stale)
            .await
            .unwrap_or_else(|e| unreachable!("{e:?}"));
        let mine = keys
            .with(key("mine", 3))
            .unwrap_or_else(|e| unreachable!("{e}"));
        let r = replace(&st, &mine, stale).await;
        assert!(matches!(r, Err(ApiError::Aborted(_))), "{r:?}");
        let (now, _) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        assert_eq!(now, other, "the first change stays");
        store
            .shutdown()
            .await
            .unwrap_or_else(|e| unreachable!("{e}"));
    }
}

//! The administrator keys: the fingerprints of the public keys the cluster takes as the
//! administrator's ([`torngat_pki::admin`]), kept at `platform/settings/adminkeys`, and their
//! routes (`/v1/platform/adminKeys`).
//!
//! The stored value is small JSON with a format version,
//! `{"version":1,"keys":[{"name":"<label>","sha256":"<64 lowercase hex>"}]}`, one to
//! [`MAX_ADMIN_KEYS`] keys, names and fingerprints each unique; any other version or shape is
//! refused (the format is `torngat_seam`'s, re-exported here). `torngatd init`, `restore` and
//! `set-admin-key` write it; each change through the API is the controller program's operation
//! `AdminKeys.Replace`, a compare-and-swap on the value read, so of two changes at once one wins
//! and the other is answered `409`. The list never goes below one key, and a request never
//! removes the key it was made with.
//!
//! Each request checks its caller's key ([`crate::auth::gate`]) against [`KeyCache`]: a
//! key not in a list read at most [`CACHE_MAX_AGE`] ago is refused from it (an unknown key, however
//! many requests carry it, costs the store at most one read per [`CACHE_MAX_AGE`]); a key in it is
//! confirmed by a linearizable read, so a key removed is refused from the commit of its removal.
//! A key added is taken at once on the controller that wrote it ([`KeyCache::forget`]), within
//! [`CACHE_MAX_AGE`] on the others. A controller that does not lead checks a key against its own
//! copy ([`held_here`]), only to send the administrator to the leader or answer its version.

use std::sync::Arc;
use std::time::Duration;

use axum::extract::rejection::{JsonRejection, QueryRejection};
use axum::extract::{Path, Query, State};
use axum::{Extension, Json};
use tokio::time::Instant;
use torngat_api::Name;
use torngat_api::admin::{AdminKeyEntry, AdminKeyList, RemoveAdminKey};
use torngat_iam::Principal;
use torngat_pki::admin::AdminFingerprint;
use torngat_seam::Seam;
use torngat_store::{Cached, KeyError, Kv, Versioned};

use crate::handlers::{body, query};
use crate::{ApiError, AppState};

// The format is the controller program's operation's (#144 S2-3c), named here as before.
pub use torngat_seam::operations::admin_keys::{
    AdminKey, AdminKeys, MAX_ADMIN_KEYS, admin_keys_key, former_token_key,
};

/// The keys as the store holds them now (a linearizable read) and their revision: `500` when they
/// are missing or unreadable, `503` when the store cannot answer.
pub(crate) async fn read(kv: &impl Kv) -> Result<(AdminKeys, u64), ApiError> {
    let key = admin_keys_key().map_err(|e| ApiError::Internal(e.to_string()))?;
    let found: Option<Versioned> = kv.get(&key).await?;
    found
        .and_then(|v| Some((AdminKeys::decode(&v.value)?, v.revision)))
        .ok_or_else(missing)
}

/// The answer when the store holds no administrator keys this version reads: `500`, for every
/// caller (never a refusal of the caller's key, which cannot be checked).
fn missing() -> ApiError {
    ApiError::Internal("the administrator keys are missing from the store, or unreadable".into())
}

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

/// The name `keys` hold `fingerprint` under.
fn name_in(keys: &AdminKeys, fingerprint: &AdminFingerprint) -> Option<Name> {
    let key = keys.keys().iter().find(|k| k.fingerprint == *fingerprint);
    key.map(|k| k.name.clone())
}

/// How old, at most, the list is that a key is refused from without a read of its own. The CLI's
/// `admin-key replace` waits longer than this before it tries a refused new key again
/// (`NEW_KEY_WAIT` in `crates/cli/src/admin.rs`): change both together.
pub const CACHE_MAX_AGE: Duration = Duration::from_secs(1);

/// The administrator keys as last read, kept for at most [`CACHE_MAX_AGE`] and read again by one
/// caller at a time ([`torngat_store::Cached`]: while the store does not answer, callers share
/// the failing read). Only a refusal is answered from it. Beside it, this replica's own copy as
/// last read ([`KeyCache::held_here`]), with the same rule.
#[derive(Debug, Clone)]
pub struct KeyCache {
    current: Arc<Cached<Option<AdminKeys>>>,
    /// This replica's copy as last read, and when that read began; one read at a time.
    local: Arc<tokio::sync::Mutex<Option<LocalCopy>>>,
    /// [`CACHE_MAX_AGE`], but in tests.
    max_age: Duration,
}

/// When a read of this replica's copy began, and the keys it held (`None`: none yet).
type LocalCopy = (Instant, Option<AdminKeys>);

impl KeyCache {
    pub fn new() -> Result<Self, KeyError> {
        Self::with_max_age(CACHE_MAX_AGE)
    }

    /// A cache whose lists are kept for `max_age` (production: [`CACHE_MAX_AGE`], [`KeyCache::new`]).
    fn with_max_age(max_age: Duration) -> Result<Self, KeyError> {
        Ok(Self {
            current: Arc::new(Cached::with_max_age(admin_keys_key()?, max_age)),
            local: Arc::default(),
            max_age,
        })
    }

    /// The name `fingerprint` is kept under and the revision of the list that says so: `None`, no
    /// key of the list, from the list read at most [`CACHE_MAX_AGE`] ago if it is not there, else
    /// from a linearizable read. `503` when the store cannot answer, `500` when the keys are
    /// missing or unreadable.
    pub(crate) async fn name_of(
        &self,
        kv: &impl Kv,
        fingerprint: &AdminFingerprint,
    ) -> Result<Option<(Name, u64)>, ApiError> {
        let cached = self
            .current
            .get(kv, |v| v.and_then(AdminKeys::decode))
            .await?;
        let Some(keys) = cached.as_ref() else {
            return Err(missing());
        };
        if !keys.holds(fingerprint) {
            return Ok(None);
        }
        let (keys, revision) = read(kv).await?;
        Ok(name_in(&keys, fingerprint).map(|name| (name, revision)))
    }

    /// The name `fingerprint` is kept under in the keys as this replica has applied them (the name
    /// in the very list that shows it there; `None`: no key of it), without asking the leader
    /// (`Store::local_get`): for a controller that does not lead, and only to send the
    /// administrator to the leader, answer that no leader is known, or answer its own version
    /// ([`crate::auth::gate`]), never anything the keys guard. As [`KeyCache::name_of`] but from
    /// this copy: `None` from the copy read at most [`CACHE_MAX_AGE`] ago if the key is not there
    /// (an unknown key, however many requests carry it, costs at most one blocking read per
    /// [`CACHE_MAX_AGE`]), else from a read of the copy now. The copy may be behind: a key removed
    /// may still pass here, and the leader then refuses it, but only while the copy follows the
    /// leader closely (the caller has checked it: at most 3 s after the removal's commit; a copy
    /// that cannot catch up checks no key); a key added lately may be refused here, `401`, until it
    /// is applied (and up to [`CACHE_MAX_AGE`] after). `503` with `Retry-After`
    /// ([`ApiError::NotCaughtUp`]) when this replica holds no keys yet (it has not applied them:
    /// nothing was done), `503` when it cannot read its copy, `500` when they cannot be read as
    /// keys.
    pub(crate) async fn held_here(
        &self,
        seam: &Seam,
        fingerprint: &AdminFingerprint,
    ) -> Result<Option<Name>, ApiError> {
        let (keys, fresh) = {
            let mut slot = self.local.lock().await;
            match slot.as_ref() {
                Some((at, keys)) if at.elapsed() < self.max_age => (keys.clone(), false),
                _ => {
                    let at = Instant::now();
                    let keys = local_keys(seam).await?;
                    *slot = Some((at, keys.clone()));
                    (keys, true)
                }
            }
        };
        // A key in a copy read before this call is confirmed by a read now.
        let keys = match keys {
            Some(k) if k.holds(fingerprint) && !fresh => local_keys(seam).await?,
            k => k,
        };
        keys.map(|k| name_in(&k, fingerprint))
            .ok_or(ApiError::NotCaughtUp)
    }

    /// Drops the list kept, after a change of the keys committed here: a key added is taken by
    /// the next request.
    pub(crate) async fn forget(&self) {
        self.current.forget().await;
    }
}

/// The keys as this replica has applied them (`Store::local_get`, a blocking point read of its
/// database, which the handle makes off the async threads): `None` when it holds none yet, `500`
/// when they cannot be read as keys.
async fn local_keys(seam: &Seam) -> Result<Option<AdminKeys>, ApiError> {
    let key = admin_keys_key().map_err(|e| ApiError::Internal(e.to_string()))?;
    seam.local_get(&key)
        .await?
        .into_stale_value()
        .map(|v| AdminKeys::decode(&v.value).ok_or_else(missing))
        .transpose()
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

/// Adds a key: refused for a name or a key already kept, and past [`MAX_ADMIN_KEYS`].
pub async fn add_key(
    State(st): State<AppState>,
    Extension(by): Extension<Principal>,
    b: Result<Json<AdminKeyEntry>, JsonRejection>,
) -> Result<Json<AdminKeyList>, ApiError> {
    let req = body(b)?;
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
    // The format moved to `torngat_seam` (#144 S2-3c): the code above no longer names it.
    use torngat_store::Precondition;

    fn name(s: &str) -> Name {
        Name::new(s).unwrap_or_else(|e| unreachable!("{e}"))
    }

    fn key(n: &str, b: u8) -> AdminKey {
        AdminKey {
            name: name(n),
            fingerprint: AdminFingerprint([b; 32]),
        }
    }

    /// Known answers: only ever added to. A change here is a change of an at-rest format.
    #[test]
    fn the_stored_admin_keys_known_answer() {
        let text = format!(
            r#"{{"version":1,"keys":[{{"name":"admin","sha256":"{}"}},{{"name":"spare","sha256":"{}"}}]}}"#,
            "ab".repeat(32),
            "01".repeat(32)
        );
        let keys = AdminKeys::new(vec![key("admin", 0xab), key("spare", 0x01)])
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(
            String::from_utf8(keys.encode().unwrap_or_default()).unwrap_or_default(),
            text
        );
        assert_eq!(AdminKeys::decode(text.as_bytes()), Some(keys));
        assert_eq!(
            admin_keys_key()
                .unwrap_or_else(|e| unreachable!("{e}"))
                .as_str(),
            "platform/settings/adminkeys"
        );
    }

    #[test]
    fn other_versions_and_shapes_of_the_admin_keys_are_refused() {
        let hex = "ab".repeat(32);
        let other = "cd".repeat(32);
        let k = |n: &str, h: &str| format!(r#"{{"name":"{n}","sha256":"{h}"}}"#);
        let five = (0..5)
            .map(|i| k(&format!("k{i}"), &format!("{i:02x}").repeat(32)))
            .collect::<Vec<_>>()
            .join(",");
        for bad in [
            format!(r#"{{"version":2,"keys":[{}]}}"#, k("a", &hex)),
            format!(r#"{{"keys":[{}]}}"#, k("a", &hex)),
            format!(r#"{{"version":1,"keys":[{}],"more":1}}"#, k("a", &hex)),
            format!(r#"{{"version":1,"keys":[{{"name":"a","sha256":"{hex}","x":1}}]}}"#),
            r#"{"version":1,"keys":[]}"#.to_owned(),
            format!(r#"{{"version":1,"keys":[{five}]}}"#),
            format!(
                r#"{{"version":1,"keys":[{}]}}"#,
                k("a", &hex.to_uppercase())
            ),
            format!(r#"{{"version":1,"keys":[{}]}}"#, k("a", &hex[..62])),
            format!(
                r#"{{"version":1,"keys":[{}]}}"#,
                k("a", &format!("{hex}ab"))
            ),
            format!(r#"{{"version":1,"keys":[{}]}}"#, k("Admin", &hex)),
            format!(r#"{{"version":1,"keys":[{}]}}"#, k("", &hex)),
            format!(
                r#"{{"version":1,"keys":[{},{}]}}"#,
                k("a", &hex),
                k("a", &other)
            ),
            format!(
                r#"{{"version":1,"keys":[{},{}]}}"#,
                k("a", &hex),
                k("b", &hex)
            ),
            format!(r#"{{"version":1,"sha256":"{hex}"}}"#),
            "{}".into(),
            hex.clone(),
        ] {
            assert!(AdminKeys::decode(bad.as_bytes()).is_none(), "{bad}");
        }
        let four = (0..4)
            .map(|i| k(&format!("k{i}"), &format!("{i:02x}").repeat(32)))
            .collect::<Vec<_>>()
            .join(",");
        assert!(
            AdminKeys::decode(format!(r#"{{"version":1,"keys":[{four}]}}"#).as_bytes()).is_some()
        );
    }

    /// Case 7 of the spec, on the list itself: never below one key nor above four, never a name or
    /// a key twice.
    #[test]
    fn the_key_list_keeps_one_to_four_keys() {
        let one = AdminKeys::one(name("a"), AdminFingerprint([1; 32]));
        assert!(one.without(&name("a")).is_some_and(|r| r.is_err()));
        assert!(one.without(&name("b")).is_none());
        assert!(one.with(key("a", 2)).is_err(), "a name twice");
        assert!(one.with(key("b", 1)).is_err(), "a key twice");
        let mut keys = one;
        for (i, n) in ["b", "c", "d"].into_iter().enumerate() {
            keys = keys
                .with(key(n, u8::try_from(i + 2).unwrap_or(0)))
                .unwrap_or_else(|e| unreachable!("{e}"));
        }
        assert_eq!(keys.keys().len(), MAX_ADMIN_KEYS);
        assert!(keys.with(key("e", 9)).is_err(), "a fifth");
        let fewer = keys
            .without(&name("a"))
            .and_then(Result::ok)
            .unwrap_or_else(|| unreachable!());
        assert!(!fewer.holds(&AdminFingerprint([1; 32])));
        assert!(fewer.holds(&AdminFingerprint([2; 32])));
    }

    /// A change by a key that the list read for its compare-and-swap no longer holds (removed after
    /// its request was let in, so the handler is called straight here) is refused `401` and
    /// changes nothing: neither an add nor a removal.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_key_removed_in_flight_changes_nothing() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let store = crate::testing::open_store(dir.path()).await;
        let st = crate::testing::state(&store, dir.path());
        let (keys, _) = read(&store).await.unwrap_or_else(|e| unreachable!("{e:?}"));
        let gone = Principal::AdminKey {
            name: name("test"),
            fingerprint: AdminFingerprint([9; 32]),
        };
        let entry = AdminKeyEntry {
            name: name("k2"),
            fingerprint: AdminFingerprint([2; 32]).to_string(),
        };
        let r = add_key(State(st.clone()), Extension(gone.clone()), Ok(Json(entry))).await;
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
            Ok(Json(entry)),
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
        let r = add_key(State(st.clone()), Extension(app.clone()), Ok(Json(entry))).await;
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
        let st = crate::testing::state(&store, dir.path());
        let by = crate::testing::principal();
        let replaced = AdminKeys::new(vec![key("test", 9), key("spare", 3)])
            .unwrap_or_else(|e| unreachable!("{e}"));
        assert_eq!(by.name(), &replaced.keys()[0].name);
        crate::testing::write_keys(&store, &replaced).await;
        let entry = AdminKeyEntry {
            name: name("k2"),
            fingerprint: AdminFingerprint([2; 32]).to_string(),
        };
        let r = add_key(State(st.clone()), Extension(by.clone()), Ok(Json(entry))).await;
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
        let st = crate::testing::state(&store, dir.path());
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

    /// This replica's copy, as the leader's cache: a key not in a copy read less than its age ago
    /// is refused from it (no read), a key in it is confirmed by a read now (a removal applied
    /// here is refused at once), a copy [`CACHE_MAX_AGE`] old is read again, and a copy that holds
    /// no keys yet is "not caught up" (`503` with `Retry-After`, nothing done).
    ///
    /// The copy's age is the test's own for what happens inside it: the writes between the reads
    /// take more than a second on a loaded machine (#139).
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn this_copy_refuses_from_a_second_old_read_and_confirms_now() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let store = crate::testing::open_store(dir.path()).await;
        let kept = KeyCache::with_max_age(Duration::from_secs(3600))
            .unwrap_or_else(|e| unreachable!("{e}"));
        let cache = KeyCache::new().unwrap_or_else(|e| unreachable!("{e}"));
        let (a, b) = (key("a", 1), key("b", 2));
        let write = |keys: Vec<AdminKey>| {
            let store = store.clone();
            async move {
                let keys = AdminKeys::new(keys).unwrap_or_else(|e| unreachable!("{e}"));
                crate::testing::write_keys(&store, &keys).await;
            }
        };
        let held = |cache: &KeyCache, k: &AdminKey| {
            let (cache, store, fp) = (cache.clone(), store.clone(), k.fingerprint);
            async move {
                cache
                    .held_here(&Seam::serving(store, None), &fp)
                    .await
                    .unwrap_or_else(|e| unreachable!("{e:?}"))
                    .is_some()
            }
        };
        write(vec![a.clone()]).await;
        assert!(!held(&kept, &b).await);
        assert!(!held(&cache, &b).await);
        // Added since: still refused from the copy read before.
        write(vec![a.clone(), b.clone()]).await;
        assert!(!held(&kept, &b).await);
        // Removed since: the copy kept holds it, the read now does not.
        write(vec![b.clone()]).await;
        assert!(!held(&kept, &a).await);
        // A copy `CACHE_MAX_AGE` old is read again.
        tokio::time::sleep(CACHE_MAX_AGE).await;
        assert!(held(&cache, &b).await);
        // A replica that holds no keys yet.
        let empty = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let bare = crate::testing::open_store(empty.path()).await;
        bare.delete(
            admin_keys_key().unwrap_or_else(|e| unreachable!("{e}")),
            Precondition::None,
        )
        .await
        .unwrap_or_else(|e| unreachable!("{e}"));
        let r = KeyCache::new()
            .unwrap_or_else(|e| unreachable!("{e}"))
            .held_here(&Seam::serving(bare.clone(), None), &a.fingerprint)
            .await;
        assert!(matches!(r, Err(ApiError::NotCaughtUp)), "{r:?}");
        for s in [store, bare] {
            s.shutdown().await.unwrap_or_else(|e| unreachable!("{e}"));
        }
    }

    /// Off the leader, a caller's name is the one in the list that confirmed its key: not the one
    /// it had in the copy kept from before.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn this_copy_names_a_key_from_the_list_that_confirmed_it() {
        let dir = tempfile::tempdir().unwrap_or_else(|e| unreachable!("{e}"));
        let store = crate::testing::open_store(dir.path()).await;
        let cache = KeyCache::with_max_age(Duration::from_secs(3600))
            .unwrap_or_else(|e| unreachable!("{e}"));
        let seam = Seam::serving(store.clone(), None);
        for (n, what) in [("old", "read now"), ("new", "kept, then confirmed")] {
            let k = key(n, 1);
            let keys = AdminKeys::one(k.name.clone(), k.fingerprint);
            crate::testing::write_keys(&store, &keys).await;
            let held = cache.held_here(&seam, &k.fingerprint).await;
            let held = held.unwrap_or_else(|e| unreachable!("{e:?}"));
            assert_eq!(held, Some(k.name), "{what}");
        }
        store
            .shutdown()
            .await
            .unwrap_or_else(|e| unreachable!("{e}"));
    }
}

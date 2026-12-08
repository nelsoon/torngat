//! The administrator keys: the fingerprints of the public keys the cluster takes as the
//! administrator's ([`torngat_pki::admin`]), kept at `platform/settings/adminkeys`, and their
//! routes (`/v1/platform/adminKeys`).
//!
//! The stored value is small JSON with a format version,
//! `{"version":1,"keys":[{"name":"<label>","sha256":"<64 lowercase hex>"}]}`, one to
//! [`MAX_ADMIN_KEYS`] keys, names and fingerprints each unique; any other version or shape is
//! refused. `torngatd init`, `restore` and `set-admin-key` write it; each change through the API is
//! a compare-and-swap on the value read, so of two changes at once one wins and the other is
//! answered `409`. The list never goes below one key, and a request never removes the key it was
//! made with.
//!
//! Each request checks its caller's key ([`crate::auth::require_admin`]) against [`KeyCache`]: a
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
use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_api::admin::{AdminKeyEntry, AdminKeyList, RemoveAdminKey};
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Cached, Key, KeyError, Precondition, Store, StoreError, Versioned};

use crate::auth::ClientKey;
use crate::handlers::{body, query};
use crate::{ApiError, AppState};

/// Most keys the cluster keeps: enough for a replacement (add, try, remove) and a spare kept
/// offline, few enough to read on each request.
pub const MAX_ADMIN_KEYS: usize = 4;

/// The format version of the stored value.
const VERSION: u32 = 1;

/// Where the cluster keeps them: `platform/settings/adminkeys`.
pub fn admin_keys_key() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "adminkeys"])
}

/// Where a version before administrator keys kept the admin token's digest
/// (`platform/settings/admintoken`), which it requires to start. Read by nothing now:
/// `torngatd set-admin-key` deletes it and `restore` leaves it out, so that a binary of that
/// version refuses the store instead of taking a token again.
pub fn former_token_key() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "admintoken"])
}

/// One key: its label and its fingerprint.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminKey {
    pub name: Name,
    pub fingerprint: AdminFingerprint,
}

/// The keys the cluster takes as the administrator's: one to [`MAX_ADMIN_KEYS`], names and
/// fingerprints each unique.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AdminKeys(Vec<AdminKey>);

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    keys: Vec<StoredKey>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StoredKey {
    name: String,
    sha256: String,
}

impl AdminKeys {
    /// The list `keys`, if it keeps the rules.
    pub fn new(keys: Vec<AdminKey>) -> Result<Self, String> {
        if keys.is_empty() {
            return Err("at least one administrator key is kept".into());
        }
        if keys.len() > MAX_ADMIN_KEYS {
            return Err(format!(
                "at most {MAX_ADMIN_KEYS} administrator keys are kept: remove one first"
            ));
        }
        for (i, k) in keys.iter().enumerate() {
            if let Some(o) = keys[..i].iter().find(|o| o.name == k.name) {
                return Err(format!("two administrator keys are named {}", o.name));
            }
            if let Some(o) = keys[..i].iter().find(|o| o.fingerprint == k.fingerprint) {
                return Err(format!(
                    "the key {} is already kept, as {}",
                    k.fingerprint, o.name
                ));
            }
        }
        Ok(Self(keys))
    }

    /// One key alone, as `init`, `restore` and `set-admin-key` keep it.
    pub fn one(name: Name, fingerprint: AdminFingerprint) -> Self {
        Self(vec![AdminKey { name, fingerprint }])
    }

    pub fn keys(&self) -> &[AdminKey] {
        &self.0
    }

    /// Whether `fingerprint` is one of them.
    pub fn holds(&self, fingerprint: &AdminFingerprint) -> bool {
        self.0.iter().any(|k| k.fingerprint == *fingerprint)
    }

    /// The list with `key` added.
    pub fn with(&self, key: AdminKey) -> Result<Self, String> {
        let mut keys = self.0.clone();
        keys.push(key);
        Self::new(keys)
    }

    /// The list without the key named `name`; `None` if there is none of that name.
    pub fn without(&self, name: &Name) -> Option<Result<Self, String>> {
        let at = self.0.iter().position(|k| k.name == *name)?;
        let mut keys = self.0.clone();
        keys.remove(at);
        Some(Self::new(keys).map_err(|_| {
            format!("{name} is the last administrator key: add another before removing it")
        }))
    }

    /// Its stored form.
    pub fn encode(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(&Stored {
            version: VERSION,
            keys: self
                .0
                .iter()
                .map(|k| StoredKey {
                    name: k.name.as_str().to_owned(),
                    sha256: k.fingerprint.hex(),
                })
                .collect(),
        })
    }

    /// A stored value of format 1 that keeps the rules; `None` for anything else.
    pub fn decode(value: &[u8]) -> Option<Self> {
        let v: Stored = serde_json::from_slice(value).ok()?;
        if v.version != VERSION {
            return None;
        }
        let keys = v
            .keys
            .into_iter()
            .map(|k| {
                Some(AdminKey {
                    name: Name::new(k.name).ok()?,
                    fingerprint: AdminFingerprint(torngat_pki::unhex(&k.sha256)?),
                })
            })
            .collect::<Option<Vec<_>>>()?;
        Self::new(keys).ok()
    }
}

/// The keys as the store holds them now (a linearizable read) and their revision: `500` when they
/// are missing or unreadable, `503` when the store cannot answer.
pub(crate) async fn read(store: &Store) -> Result<(AdminKeys, u64), ApiError> {
    let key = admin_keys_key().map_err(|e| ApiError::Internal(e.to_string()))?;
    let found: Option<Versioned> = store.get(&key).await?;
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
fn still_held(keys: &AdminKeys, by: &ClientKey) -> Result<(), ApiError> {
    match by.0 {
        Some(fp) if keys.holds(&fp) => Ok(()),
        _ => Err(ApiError::Unauthenticated),
    }
}

/// How old, at most, the list is that a key is refused from without a read of its own. The CLI's
/// `admin-key replace` waits longer than this before it tries a refused new key again
/// (`NEW_KEY_WAIT` in `crates/cli/src/main.rs`): change both together.
pub const CACHE_MAX_AGE: Duration = Duration::from_secs(1);

/// The administrator keys as last read, kept for at most [`CACHE_MAX_AGE`] and read again by one
/// caller at a time ([`torngat_store::Cached`]: while the store does not answer, callers share
/// the failing read). Only a refusal is answered from it.
#[derive(Debug, Clone)]
pub struct KeyCache(Arc<Cached<Option<AdminKeys>>>);

impl KeyCache {
    pub fn new() -> Result<Self, KeyError> {
        Ok(Self(Arc::new(Cached::with_max_age(
            admin_keys_key()?,
            CACHE_MAX_AGE,
        ))))
    }

    /// Whether `fingerprint` is one of the keys: `false` from the list read at most
    /// [`CACHE_MAX_AGE`] ago if it is not there, else from a linearizable read. `503` when the
    /// store cannot answer, `500` when the keys are missing or unreadable.
    pub(crate) async fn holds(
        &self,
        store: &Store,
        fingerprint: &AdminFingerprint,
    ) -> Result<bool, ApiError> {
        let cached = self.0.get(store, |v| v.and_then(AdminKeys::decode)).await?;
        let Some(keys) = cached.as_ref() else {
            return Err(missing());
        };
        if !keys.holds(fingerprint) {
            return Ok(false);
        }
        Ok(read(store).await?.0.holds(fingerprint))
    }

    /// Drops the list kept, after a change of the keys committed here: a key added is taken by
    /// the next request.
    pub(crate) async fn forget(&self) {
        self.0.forget().await;
    }
}

/// Whether `fingerprint` is one of the keys as this replica has applied them, without asking the
/// leader (`Store::local_get`): for a controller that does not lead, which serves an
/// administrator only its own version or the leader's address ([`crate::routes`]), never anything
/// the keys guard. Its copy may be behind: a key removed lately may still pass here, and the
/// leader then refuses it; a key added lately may be refused here, `401`, until it is applied.
/// `503` when this replica holds no keys yet (it has not applied them) or cannot read its copy,
/// `500` when they cannot be read as keys.
pub(crate) async fn held_here(
    store: &Store,
    fingerprint: &AdminFingerprint,
) -> Result<bool, ApiError> {
    let key = admin_keys_key().map_err(|e| ApiError::Internal(e.to_string()))?;
    let store = store.clone();
    // A blocking point read of the local database.
    let read = tokio::task::spawn_blocking(move || store.local_get(&key))
        .await
        .map_err(|e| ApiError::Internal(format!("reading the administrator keys: {e}")))??;
    match read.into_stale_value() {
        None => Err(ApiError::Unavailable),
        Some(v) => AdminKeys::decode(&v.value)
            .map(|keys| keys.holds(fingerprint))
            .ok_or_else(missing),
    }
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

/// Writes `keys` over the value of `revision`: `409` if it changed since.
async fn replace(st: &AppState, keys: &AdminKeys, revision: u64) -> Result<(), ApiError> {
    let key = admin_keys_key().map_err(|e| ApiError::Internal(e.to_string()))?;
    let written = st
        .store
        .put(key, keys.encode()?, Precondition::Revision(revision))
        .await;
    // Whatever the outcome: a write whose outcome is unknown may have been made.
    st.admin_keys.forget().await;
    written.map_err(|e| match e {
        StoreError::PreconditionFailed { .. } => ApiError::Aborted(
            "the administrator keys changed meanwhile: read them again and retry".into(),
        ),
        e => e.into(),
    })?;
    Ok(())
}

/// The fingerprint of the key the request was made with, for the log ([`crate::auth`] let it in:
/// it has one).
fn caller(k: &ClientKey) -> String {
    k.0.map_or_else(|| "none".to_owned(), |fp| fp.to_string())
}

pub async fn get_keys(State(st): State<AppState>) -> Result<Json<AdminKeyList>, ApiError> {
    Ok(list(&read(&st.store).await?.0))
}

/// Adds a key: refused for a name or a key already kept, and past [`MAX_ADMIN_KEYS`].
pub async fn add_key(
    State(st): State<AppState>,
    Extension(by): Extension<ClientKey>,
    b: Result<Json<AdminKeyEntry>, JsonRejection>,
) -> Result<Json<AdminKeyList>, ApiError> {
    let req = body(b)?;
    let fingerprint =
        AdminFingerprint::parse(&req.fingerprint).map_err(ApiError::InvalidArgument)?;
    let (keys, revision) = read(&st.store).await?;
    still_held(&keys, &by)?;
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
        by = %caller(&by),
        "administrator key added"
    );
    Ok(list(&keys))
}

/// Removes a key: refused for the last one and for the key the request was made with (so that the
/// caller's key remains after any removal), and, with `?fingerprint=`, unless the key under that
/// name has that fingerprint (`409`).
pub async fn remove_key(
    State(st): State<AppState>,
    Extension(by): Extension<ClientKey>,
    Path(name): Path<String>,
    q: Result<Query<RemoveAdminKey>, QueryRejection>,
) -> Result<Json<AdminKeyList>, ApiError> {
    let not_found = || ApiError::NotFound(format!("platform/adminKeys/{name}"));
    let n = Name::new(name.as_str()).map_err(|_| not_found())?;
    let expected = query(q)?
        .fingerprint
        .map(|f| AdminFingerprint::parse(&f).map_err(ApiError::InvalidArgument))
        .transpose()?;
    let (keys, revision) = read(&st.store).await?;
    still_held(&keys, &by)?;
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
    if by.0 == Some(removed) {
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
        by = %caller(&by),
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
        let gone = ClientKey(Some(AdminFingerprint([9; 32])));
        let entry = AdminKeyEntry {
            name: name("k2"),
            fingerprint: AdminFingerprint([2; 32]).to_string(),
        };
        let r = add_key(State(st.clone()), Extension(gone), Ok(Json(entry))).await;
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
            Extension(crate::testing::admin()),
            Ok(Json(entry)),
        )
        .await;
        assert!(r.is_ok(), "{r:?}");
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
}

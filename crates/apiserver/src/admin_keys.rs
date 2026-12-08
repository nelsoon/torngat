//! The administrator keys: the fingerprints of the public keys the cluster takes as the
//! administrator's ([`torngat_pki::admin`]), kept at `platform/settings/adminkeys`, and their
//! routes (`/v1/platform/adminKeys`).
//!
//! The stored value is small JSON with a format version,
//! `{"version":1,"keys":[{"name":"<label>","sha256":"<64 lowercase hex>"}]}`, one to
//! [`MAX_ADMIN_KEYS`] keys, names and fingerprints each unique; any other version or shape is
//! refused. `torngatd init`, `restore` and `set-admin-key` write it; each change through the API is
//! a compare-and-swap on the value read, so of two changes at once one wins and the other is
//! answered `409`. The list never goes below one key.

use axum::Json;
use axum::extract::rejection::JsonRejection;
use axum::extract::{Path, State};
use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Key, KeyError, Precondition, Store, StoreError, Versioned};

use crate::handlers::body;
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
        .ok_or_else(|| {
            ApiError::Internal(
                "the administrator keys are missing from the store, or unreadable".into(),
            )
        })
}

/// A key as the API shows and takes it.
#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyInfo {
    pub name: Name,
    /// `torngatk1-sha256:<64 lowercase hex>`.
    pub fingerprint: String,
}

#[derive(Debug, Serialize)]
pub struct KeyList {
    pub keys: Vec<KeyInfo>,
}

fn list(keys: &AdminKeys) -> Json<KeyList> {
    Json(KeyList {
        keys: keys
            .keys()
            .iter()
            .map(|k| KeyInfo {
                name: k.name.clone(),
                fingerprint: k.fingerprint.to_string(),
            })
            .collect(),
    })
}

/// Writes `keys` over the value of `revision`: `409` if it changed since.
async fn replace(st: &AppState, keys: &AdminKeys, revision: u64) -> Result<(), ApiError> {
    let key = admin_keys_key().map_err(|e| ApiError::Internal(e.to_string()))?;
    st.store
        .put(key, keys.encode()?, Precondition::Revision(revision))
        .await
        .map_err(|e| match e {
            StoreError::PreconditionFailed { .. } => ApiError::Aborted(
                "the administrator keys changed meanwhile: read them again and retry".into(),
            ),
            e => e.into(),
        })?;
    Ok(())
}

pub async fn get_keys(State(st): State<AppState>) -> Result<Json<KeyList>, ApiError> {
    Ok(list(&read(&st.store).await?.0))
}

/// Adds a key: refused for a name or a key already kept, and past [`MAX_ADMIN_KEYS`].
pub async fn add_key(
    State(st): State<AppState>,
    b: Result<Json<KeyInfo>, JsonRejection>,
) -> Result<Json<KeyList>, ApiError> {
    let req = body(b)?;
    let fingerprint =
        AdminFingerprint::parse(&req.fingerprint).map_err(ApiError::InvalidArgument)?;
    let (keys, revision) = read(&st.store).await?;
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
    tracing::info!(name = %req.name, %fingerprint, "administrator key added");
    Ok(list(&keys))
}

/// Removes a key: refused for the last one.
pub async fn remove_key(
    State(st): State<AppState>,
    Path(name): Path<String>,
) -> Result<Json<KeyList>, ApiError> {
    let not_found = || ApiError::NotFound(format!("platform/adminKeys/{name}"));
    let n = Name::new(name.as_str()).map_err(|_| not_found())?;
    let (keys, revision) = read(&st.store).await?;
    let keys = keys
        .without(&n)
        .ok_or_else(not_found)?
        .map_err(ApiError::FailedPrecondition)?;
    replace(&st, &keys, revision).await?;
    tracing::info!(name = %n, "administrator key removed");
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
}

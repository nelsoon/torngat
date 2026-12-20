//! `AdminKeys.Replace` (#144 S2-3c) and the administrator keys' stored format, which the operation
//! checks and `torngat_apiserver::admin_keys` re-exports under the same names.
//!
//! The stored value is small JSON with a format version,
//! `{"version":1,"keys":[{"name":"<label>","sha256":"<64 lowercase hex>"}]}`, one to
//! [`MAX_ADMIN_KEYS`] keys, names and fingerprints each unique; any other version or shape is
//! refused. `torngatd init`, `restore` and `set-admin-key` make it; the operation changes it.

use serde::{Deserialize, Serialize};
use torngat_api::Name;
use torngat_pki::admin::AdminFingerprint;
use torngat_store::{Key, KeyError, Precondition, Store, StoreError};

use super::OpError;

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

/// `AdminKeys.Replace`: writes `keys` over the stored value of `revision`, never over another and
/// never where there is none: the operation changes keys that exist, it makes no first ones
/// (`init`, `restore` and `set-admin-key` do). The value's rules are the type's
/// ([`AdminKeys::new`]: one to [`MAX_ADMIN_KEYS`] keys, names and fingerprints each unique), and it
/// is written in format 1, as `set-admin-key` writes it. It neither reads nor deletes a former
/// version's admin token (`platform/settings/admintoken`). The rules about the caller's own key
/// (that it is still held, never the one removed) are the API's, which has the connection.
///
/// Not covered (S2-N7): the serving program's word is taken for the list, so a taken-over serving
/// program can replace the keys with any list that keeps the rules, its own key included. Each
/// replacement is logged here, in the controller program's journal, with the number of keys and
/// their fingerprints (each the SHA-256 of a public key: no secret), so that one asked over the
/// seam's socket leaves a trace on this side too.
pub async fn replace_admin_keys(
    store: &Store,
    keys: &AdminKeys,
    revision: u64,
) -> Result<(), OpError> {
    match store
        .put(
            admin_keys_key()?,
            keys.encode()?,
            Precondition::Revision(revision),
        )
        .await
    {
        Ok(_) => {
            let fingerprints: Vec<String> = keys
                .keys()
                .iter()
                .map(|k| k.fingerprint.to_string())
                .collect();
            tracing::info!(
                keys = fingerprints.len(),
                ?fingerprints,
                "administrator keys replaced"
            );
            Ok(())
        }
        Err(StoreError::PreconditionFailed { .. }) => Err(OpError::Conflict(
            "the administrator keys changed meanwhile: read them again and retry".into(),
        )),
        Err(e) => Err(e.into()),
    }
}

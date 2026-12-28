//! A service account's key as the credential of a request (#558): the one that the connection proved
//! in its handshake, where it is no administrator's.
//!
//! It is looked up under the organization in the path, by one read of its record and of that
//! organization's state ([`session::read`]), before anything is read for a decision. At most
//! [`READS`] are made at once, apart from those of sessions, a share of them for one address
//! ([`super::bounds`]).
//!
//! Its record says whose key it is, and everything that ends the key changes that record: the key's
//! removal, the account's delete and its stop, and a change of the addresses that it works from. The
//! caller's check rests on it, so whatever was let in with the key before writes nothing after
//! ([`super::proof`]).

use torngat_api::Name;
use torngat_api::iam::UsableFrom;
use torngat_iam::{Account, AccountKeyRecord};

use super::*;
use crate::handlers::now;
use crate::service_accounts::fingerprint_key;
use crate::tokens::SignIn;

/// Reads of the records of keys at once in one program: past them, `503` to come again. Chosen, not
/// measured.
pub const READS: usize = 64;

/// Whether the caller's `address` is in all of `ranges`, each those of one account; an account without
/// any lets every address use it. One that is not known is in no range.
pub(crate) fn is_from<'a>(
    address: Option<IpAddr>,
    ranges: impl IntoIterator<Item = Option<&'a UsableFrom>>,
) -> bool {
    let is_in = |from: &UsableFrom| address.is_some_and(|a| from.has(a));
    ranges.into_iter().flatten().all(is_in)
}

/// The key that a request's connection proved, and the organization in its path.
#[derive(Debug, Clone)]
pub(super) struct Sent {
    pub(super) key: AdminFingerprint,
    pub(super) org: Name,
    pub(super) by: SignIn,
    /// The caller's address, as the connection has it: nothing in the request is asked. `None` where
    /// it is not known, which is in no range.
    pub(super) address: Option<IpAddr>,
}

impl Sent {
    /// It, as it is remembered when it turns out to be nobody's.
    pub(super) fn unknown(&self) -> UnknownKey {
        UnknownKey {
            key: self.key.into(),
            org: self.org.clone(),
        }
    }

    /// Whose key it is, as the store has it now: `401` without a reason when it is nobody's there;
    /// `503` while that cannot be told.
    pub(super) async fn check(&self, state: &AppState) -> Result<Caller, ApiError> {
        let key = fingerprint_key(&self.org, &self.key)?;
        let read = session::read(state, &self.org, key.clone(), self.by.account_key_read()).await;
        let (owner, found) = read.map_err(|e| match e {
            session::Unread::Busy => ApiError::KeyUnchecked,
            session::Unread::NotNow(why) => {
                self.unread(&why);
                ApiError::KeyUnchecked
            }
            session::Unread::State => {
                self.unread("its state cannot be read");
                ApiError::PermissionUnchecked
            }
        })?;
        let (Some(owner), Some(found)) = (owner, found) else {
            return Err(ApiError::Unauthenticated);
        };
        let record = AccountKeyRecord::decode(&found.value);
        if record.is_none() {
            self.damaged();
        }
        // One of an earlier organization of the name is nobody's.
        let record = record.filter(|r| r.organization_uid == owner);
        let record = record.ok_or(ApiError::Unauthenticated)?;
        // Before anything else is told of the key: elsewhere it is nobody's.
        if !is_from(self.address, [record.usable_from.as_ref()]) {
            self.elsewhere(&record);
            return Err(ApiError::Unauthenticated);
        }
        if record.disabled {
            return Err(ApiError::AccountDisabled);
        }
        if record.expire_time <= now() {
            return Err(ApiError::KeyExpired);
        }
        let org = self.org.clone();
        let account = Account {
            owner: AccountOwner::Organization { org },
            owner_uid: Some(record.organization_uid),
            name: record.account,
            uid: record.account_uid,
            acting_for: None,
        };
        let revision = Some(found.revision);
        Ok(Caller {
            principal: Principal::ServiceAccount {
                account,
                key: record.key,
            },
            checked: Some(Stamp { key, revision }),
            vouched: None,
            session: None,
            key_ends: Some(record.expire_time),
        })
    }

    /// Logged at most once every few seconds: every request finds it so while it lasts.
    fn unread(&self, why: &str) {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        if due(&LAST) {
            tracing::error!(org = %self.org, error = why,
                "a service account's key was not read: refused for now");
        }
    }

    /// A good key sent from an address that it does not work from: a wrong range, or a key that was
    /// taken. Its holder is told nothing.
    fn elsewhere(&self, record: &AccountKeyRecord) {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        if due(&LAST) {
            tracing::warn!(org = %self.org, account = %record.account_uid, key = %record.key,
                address = ?self.address,
                "a service account's key was sent from an address that it does not work from");
        }
    }

    /// A stored key that lets nobody in.
    fn damaged(&self) {
        static LAST: Mutex<Option<Instant>> = Mutex::new(None);
        if due(&LAST) {
            tracing::warn!(org = %self.org, key = %self.key,
                "the stored record of a service account's key lets nobody in");
        }
    }
}

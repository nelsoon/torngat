//! What the credentials of an organization that come from one address can make the API read (#558).
//! Two rules, each with its figures here, chosen and not measured:
//!
//! 1. A share: one address holds at most [`READS_EACH`] of the places of the reads of sessions, as
//!    many of those of account keys, and [`PROVIDER_READS_EACH`] of those of provider lists
//!    ([`ReadPlaces`]). Past it the answer is `503` to come again, which counts nothing.
//! 2. A key that nobody recorded counts against its address once in [`REFUSAL_WINDOW`], and after
//!    [`MAX_ASKS`] refusals in it is answered `429`, it alone, before anything is read for it
//!    ([`UnknownKeys`]). So does the session in a browser's cookie: a page goes on sending it when it was
//!    ended elsewhere. And so does the session of a service account at another organization
//!    ([`super::switch`]), once it is no longer stored; a stored one with a wrong secret, or another key,
//!    is a guess each time.
//!
//! A credential that ended, or is of a disabled account, was somebody's: it never counts, and has the
//! share as its bound, as a good one does. An address is what refusals are counted by ([`Source`]).

use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use torngat_api::Name;

use super::*;

/// Of the places for the reads of sessions, and of those for account keys, what one address holds at
/// once.
pub const READS_EACH: usize = 8;
/// The same of the places for the reads of provider lists.
pub const PROVIDER_READS_EACH: usize = 4;
/// How often an unknown key is refused for one address in [`REFUSAL_WINDOW`] before it is not looked
/// at.
pub const MAX_ASKS: u32 = 120;
/// Unknown keys remembered for one address at once. One more counts at each refusal; only keys whose
/// checks ran at once can be so many, as [`MAX_REFUSALS`] hold their address back.
pub const MAX_REMEMBERED: usize = 16;

/// Places for one kind of read, in all and for each address; shared by its clones.
#[derive(Debug, Clone)]
pub(crate) struct ReadPlaces {
    all: Arc<Semaphore>,
    each: usize,
    /// Only the addresses that hold one, so never more than there are places.
    held: Arc<Mutex<HashMap<Source, usize>>>,
}

/// One of [`ReadPlaces`], held until it is dropped.
#[derive(Debug)]
pub(crate) struct ReadPlace {
    of: ReadPlaces,
    from: Option<Source>,
    _one: OwnedSemaphorePermit,
}

impl ReadPlaces {
    pub(crate) fn new(all: usize, each: usize) -> Self {
        Self {
            all: Arc::new(Semaphore::new(all)),
            each,
            held: Arc::default(),
        }
    }

    /// `None`: the address `from` has its share, or all are taken. The share is looked at first, so what
    /// comes past it takes no place from others, not for a moment. Without an address, as where no
    /// refusal is counted, there is no share.
    pub(crate) fn take(&self, from: Option<Source>) -> Option<ReadPlace> {
        let mut held = self.lock();
        let its = from.and_then(|source| held.get(&source).copied());
        if its.is_some_and(|its| its >= self.each) {
            return None;
        }
        let one = self.all.clone().try_acquire_owned().ok()?;
        if let Some(source) = from {
            *held.entry(source).or_default() += 1;
        }
        Some(ReadPlace {
            of: self.clone(),
            from,
            _one: one,
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<Source, usize>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }

    #[cfg(all(test, feature = "test-util"))]
    pub(crate) fn all(&self) -> &Semaphore {
        &self.all
    }
}

impl Drop for ReadPlace {
    fn drop(&mut self) {
        let Some(source) = self.from else { return };
        let mut held = self.of.lock();
        if let Some(its) = held.get_mut(&source) {
            *its -= 1;
            if *its == 0 {
                held.remove(&source);
            }
        }
    }
}

/// What a program or a page goes on sending when it is nobody's any more.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum Kept {
    /// A service account's key.
    Key(AdminFingerprint),
    /// The session of a browser's cookie, or of a service account at another organization: the SHA-256 of
    /// its text.
    Session([u8; 32]),
}

impl From<AdminFingerprint> for Kept {
    fn from(key: AdminFingerprint) -> Self {
        Self::Key(key)
    }
}

/// A key, or a session, that is not there in the organization it was sent to: in another it is another
/// guess.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct UnknownKey {
    pub(super) key: Kept,
    pub(super) org: Name,
}

/// The unknown keys that one address sent in its window, each with how often it was refused.
#[derive(Debug, Default)]
pub(super) struct UnknownKeys(Vec<(UnknownKey, u32)>);

impl UnknownKeys {
    /// Whether `key` had its [`MAX_ASKS`].
    pub(super) fn spent(&self, key: &UnknownKey) -> bool {
        let mut all = self.0.iter();
        all.any(|(k, times)| k == key && *times >= MAX_ASKS)
    }

    /// `key` is refused. Whether that counts against its address: not when it is remembered.
    pub(super) fn refused(&mut self, key: UnknownKey) -> bool {
        if let Some((_, times)) = self.0.iter_mut().find(|(k, _)| *k == key) {
            *times = times.saturating_add(1);
            return false;
        }
        if self.0.len() < MAX_REMEMBERED {
            self.0.push((key, 1));
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Of one address 16 keys are remembered: the 17th counts each time.
    #[test]
    fn the_unknown_keys_remembered_are_bounded() {
        let mut keys = UnknownKeys::default();
        let mut refused = |n: u8| {
            let org = Name::new("acme").unwrap_or_else(|_| unreachable!());
            let key = AdminFingerprint([n; 32]).into();
            keys.refused(UnknownKey { key, org })
        };
        assert!((0..=16).all(&mut refused));
        assert!(!(0..16).any(&mut refused));
        assert!(refused(16));
    }
}

//! The cluster level: the release that every member of the store's Raft group runs, kept in the
//! store (`platform/settings/level`) so that every member and every backup has it.
//!
//! A small JSON value that carries a format version,
//! `{"version":1,"year":2026,"release":1,"hold":false}`; a value of another version or shape is
//! refused, never read as something else. A level is a year and a release of the year, as in a
//! version `year.release.revision` without its revision (`2026.1`), ordered by year, then release.
//!
//! The rules (the writer that raises it is `torngat_controller::level`):
//!
//! 1. **It is never lowered**: [`raise`] writes a level only if it is higher than the stored one.
//! 2. **Every write is a compare-and-swap** on the revision read, so two writers (two leaders, a
//!    leader and an administrator) cannot move it apart: the one that read an older value is
//!    refused and reads again.
//! 3. **Only `init` makes it** ([`write_first`], absent as the precondition); nothing here deletes
//!    it. An absent level is never made by a raise or a hold.
//! 4. `hold` keeps the level from rising: it is in the same value, so a rise decided before the
//!    hold was set cannot be written after it.

use serde::{Deserialize, Serialize};
use torngat_store::{Condition, Key, KeyError, Kv, Precondition, Store, StoreError};

use crate::ATTEMPTS;
use crate::proved::{self, PutError};

/// The format version of the value.
const VERSION: u32 = 1;

/// The largest year of a level (a version's year has four digits).
pub const MAX_YEAR: u16 = 9999;
/// The largest release of a year (a version's release has at most three digits).
pub const MAX_RELEASE: u16 = 999;

/// Where the store keeps it.
pub fn key() -> Result<Key, KeyError> {
    Key::new("platform", ["settings", "level"])
}

/// A release: a year and the release of that year (at least 1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Level {
    year: u16,
    release: u16,
}

impl Level {
    /// `None` for a year past [`MAX_YEAR`], or a release that is 0 or past [`MAX_RELEASE`].
    pub fn new(year: u16, release: u16) -> Option<Self> {
        ((1..=MAX_RELEASE).contains(&release) && year <= MAX_YEAR).then_some(Self { year, release })
    }

    pub fn year(self) -> u16 {
        self.year
    }

    pub fn release(self) -> u16 {
        self.release
    }
}

impl std::fmt::Display for Level {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{:04}.{}", self.year, self.release)
    }
}

/// The peer protocol number a level asks members to send in (a member accepts its own number and
/// the one before). Every level so far maps to number 1: the first release that changes the wire
/// form maps its level to the next.
///
/// The mapping must never give a lower number for a higher level: a stale read of the level
/// (`torngat_peer::stored_level`) relies on it.
///
/// Literals, not the peer crate's constant: when a later release raises that constant, a level
/// that has not been raised must still map to 1.
pub fn peer_protocol(_level: Level) -> u32 {
    1
}

/// What the store holds: the level, and whether an administrator keeps it from rising.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Stored {
    pub level: Level,
    pub hold: bool,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Value {
    version: u32,
    year: u16,
    release: u16,
    hold: bool,
}

/// A value that is not one this version reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("the cluster level is not in a form this version reads")]
pub struct FormatError;

#[derive(Debug, thiserror::Error)]
pub enum LevelError {
    #[error(transparent)]
    Format(#[from] FormatError),
    /// A store without a level: it was set up by an earlier version.
    #[error("the store holds no cluster level")]
    Missing,
    /// Other writers kept changing it.
    #[error("the cluster level kept changing: try again")]
    Contended,
    /// What the request for the hold was decided from changed: nothing was written.
    #[error("what the request was decided from changed")]
    ProofMoved,
    #[error(transparent)]
    Key(#[from] KeyError),
    #[error(transparent)]
    Store(#[from] StoreError),
}

pub fn encode(s: &Stored) -> Result<Vec<u8>, FormatError> {
    serde_json::to_vec(&Value {
        version: VERSION,
        year: s.level.year,
        release: s.level.release,
        hold: s.hold,
    })
    .map_err(|_| FormatError)
}

pub fn decode(value: &[u8]) -> Result<Stored, FormatError> {
    let v: Value = serde_json::from_slice(value).map_err(|_| FormatError)?;
    if v.version != VERSION {
        return Err(FormatError);
    }
    Ok(Stored {
        level: Level::new(v.year, v.release).ok_or(FormatError)?,
        hold: v.hold,
    })
}

/// The level and its revision, by a linearizable read; `None` if the store has none.
pub async fn read(kv: &impl Kv) -> Result<Option<(Stored, u64)>, LevelError> {
    match kv.get(&key()?).await? {
        Some(v) => Ok(Some((decode(&v.value)?, v.revision))),
        None => Ok(None),
    }
}

/// Makes the level of a store that has none, not held (`torngatd init`).
pub async fn write_first(store: &Store, level: Level) -> Result<(), LevelError> {
    let value = encode(&Stored { level, hold: false })?;
    store.put(key()?, value, Precondition::Absent).await?;
    Ok(())
}

/// Raises the stored level `read`, which was read at `revision`, to `to`, by compare-and-swap:
/// `Ok(false)` and nothing written when `to` is not above it, when it is held, or when it changed
/// since it was read.
pub async fn raise(
    store: &Store,
    read: Stored,
    revision: u64,
    to: Level,
) -> Result<bool, LevelError> {
    if read.hold || to <= read.level {
        return Ok(false);
    }
    let value = encode(&Stored {
        level: to,
        hold: false,
    })?;
    match store
        .put(key()?, value, Precondition::Revision(revision))
        .await
    {
        Ok(_) => Ok(true),
        Err(StoreError::PreconditionFailed { .. }) => Ok(false),
        Err(e) => Err(e.into()),
    }
}

/// Sets or clears the hold, keeping the level, by compare-and-swap on what was read and while
/// `proof`, what the request was decided from, holds. Returns what is stored after. A hold that is
/// already as asked is answered without a write, and without a look at `proof`.
pub async fn set_hold(
    store: &Store,
    hold: bool,
    proof: &[Condition],
) -> Result<Stored, LevelError> {
    for _ in 0..ATTEMPTS {
        let (stored, revision) = read(store).await?.ok_or(LevelError::Missing)?;
        if stored.hold == hold {
            return Ok(stored);
        }
        let now = Stored { hold, ..stored };
        match proved::put(store, key()?, encode(&now)?, Some(revision), proof).await {
            Ok(()) => {
                tracing::info!(level = %now.level, hold, "cluster level hold changed");
                return Ok(now);
            }
            Err(PutError::Changed) => {}
            Err(PutError::ProofMoved) => return Err(LevelError::ProofMoved),
            Err(PutError::Store(e)) => return Err(e.into()),
        }
    }
    Err(LevelError::Contended)
}

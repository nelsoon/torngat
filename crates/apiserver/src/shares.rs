//! What one organization's requests may hold at once of what all customers share, beside the places of
//! [`crate::places`]: of the consoles on the local channel, here; of the uploads, in the program's
//! [`torngat_uploads`], which keeps them.
//!
//! Counted in memory, where the consoles are asked for: a program that starts again has no console
//! open, and none is counted.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use torngat_api::Name;

use crate::ApiError;
use crate::auth::due;

/// Console sessions of one organization at once, of the
/// [`MAX_SESSIONS`](torngat_seam::channel::consoles::MAX_SESSIONS) of all. This figure and the one
/// below are a starting judgement, to be set by a load run.
pub const CONSOLES_OF_ONE: u32 = 16;
/// Console outputs of one organization read at once, of the
/// [`MAX_OUTPUTS`](torngat_seam::channel::consoles::MAX_OUTPUTS) of all.
pub const OUTPUTS_OF_ONE: u32 = 4;

/// What is shared, as an answer names it (`place`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Place {
    /// A part of an image's upload, while it comes.
    Upload,
    /// An upload that is being finished: all of it is read.
    UploadFinish,
    /// A console session, while it is open.
    Console,
    /// A read of a console's output.
    ConsoleOutput,
}

impl Place {
    pub(crate) fn name(self) -> &'static str {
        match self {
            Self::Upload => "upload",
            Self::UploadFinish => "upload_finish",
            Self::Console => "console",
            Self::ConsoleOutput => "console_output",
        }
    }

    /// Of several, for a person.
    pub(crate) fn plural(self) -> &'static str {
        match self {
            Self::Upload => "parts of uploads",
            Self::UploadFinish => "uploads being finished",
            Self::Console => "consoles",
            Self::ConsoleOutput => "console outputs",
        }
    }
}

/// How much of one thing each organization has now.
#[derive(Debug, Clone)]
pub(crate) struct Shares(Arc<Inner>);

#[derive(Debug)]
struct Inner {
    of: Place,
    most: u32,
    /// None at zero.
    held: Mutex<HashMap<Name, u32>>,
    /// When a refusal was last logged.
    logged: Mutex<Option<Instant>>,
}

impl Inner {
    fn lock(&self) -> MutexGuard<'_, HashMap<Name, u32>> {
        self.held.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Shares {
    pub fn new(of: Place, most: u32) -> Self {
        Self(Arc::new(Inner {
            of,
            most,
            held: Mutex::default(),
            logged: Mutex::default(),
        }))
    }

    /// One more for `org`, until it is dropped; or `429`, and nothing taken.
    pub fn take(&self, org: &Name) -> Result<Share, ApiError> {
        let mut held = self.0.lock();
        let own = held.get(org).copied().unwrap_or(0);
        if own >= self.0.most {
            drop(held);
            if due(&self.0.logged) {
                tracing::warn!(%org, most = self.0.most,
                    "an organization has as many {} at once as it may (said at most every 10 s)",
                    self.0.of.plural());
            }
            return Err(ApiError::OrganizationInFlight(self.0.of));
        }
        held.insert(org.clone(), own + 1);
        drop(held);
        Ok(Share {
            shares: self.clone(),
            org: org.clone(),
        })
    }
}

/// One of an organization's share, held until it is dropped.
#[derive(Debug)]
pub(crate) struct Share {
    shares: Shares,
    org: Name,
}

impl Drop for Share {
    fn drop(&mut self) {
        let mut held = self.shares.0.lock();
        match held.get_mut(&self.org) {
            Some(n) if *n > 1 => *n -= 1,
            _ => drop(held.remove(&self.org)),
        }
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]
    use super::*;

    /// The figures that `docs/SECURITY-NOTES.md` and the guides state, and that no organization has all
    /// of what the local channel gives.
    #[test]
    fn the_shares_of_an_organization_are_pinned() {
        use torngat_seam::channel::consoles::{MAX_OUTPUTS, MAX_SESSIONS};
        use torngat_uploads::{FINISHES_AT_ONCE, PARTS_AT_ONCE, PARTS_AT_ONCE_OF_ONE};
        assert_eq!((CONSOLES_OF_ONE, MAX_SESSIONS), (16, 64));
        assert_eq!((OUTPUTS_OF_ONE, MAX_OUTPUTS), (4, 16));
        assert_eq!((PARTS_AT_ONCE_OF_ONE, PARTS_AT_ONCE), (4, 32));
        assert_eq!(FINISHES_AT_ONCE, 4);
    }

    /// An organization at its share is refused, another is not, and what is given back can be taken.
    #[test]
    fn one_organization_at_its_share_leaves_the_others_theirs() {
        let shares = Shares::new(Place::Console, 2);
        let [acme, beta] = ["acme", "beta"].map(|n| Name::new(n).unwrap());
        let (one, two) = (shares.take(&acme).unwrap(), shares.clone().take(&acme));
        let two = two.unwrap();
        assert!(matches!(
            shares.take(&acme),
            Err(ApiError::OrganizationInFlight(Place::Console))
        ));
        let other = shares.take(&beta).unwrap();
        drop(one);
        let again = shares.take(&acme).unwrap();
        assert!(shares.take(&acme).is_err());
        drop((two, other, again));
        assert!(shares.0.lock().is_empty());
    }
}

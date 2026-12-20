//! A watch of the store's changes through the handle, in either of its forms (#144 S2-5d): the
//! store's own watch in the controller program's process, or the seam client's
//! ([`crate::client::ClientWatch`]). Both give the same groups in the same order, and both end
//! with [`torngat_store::StoreError::WatchLagged`] where their reader must list again.

use torngat_store::{Event, StoreError};

use crate::client::ClientWatch;

/// A watch of the store's changes under some prefixes ([`crate::Seam::watch_any`]): the methods
/// of `torngat_store::Watch`.
pub struct Watch(Form);

enum Form {
    Here(torngat_store::Watch),
    There(ClientWatch),
}

/// The form and how many changes are held back (each form's own `Debug`), never a change: a value
/// may be secret.
impl std::fmt::Debug for Watch {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.0 {
            Form::Here(w) => f.debug_tuple("Watch").field(w).finish(),
            Form::There(w) => f.debug_tuple("Watch").field(w).finish(),
        }
    }
}

impl From<torngat_store::Watch> for Watch {
    fn from(w: torngat_store::Watch) -> Self {
        Self(Form::Here(w))
    }
}

impl From<ClientWatch> for Watch {
    fn from(w: ClientWatch) -> Self {
        Self(Form::There(w))
    }
}

impl Watch {
    /// As `torngat_store::Watch::next`.
    pub async fn next(&mut self) -> Result<Event, StoreError> {
        match &mut self.0 {
            Form::Here(w) => w.next().await,
            Form::There(w) => w.next().await,
        }
    }

    /// As `torngat_store::Watch::next_group`.
    pub async fn next_group(&mut self) -> Result<Vec<Event>, StoreError> {
        match &mut self.0 {
            Form::Here(w) => w.next_group().await,
            Form::There(w) => w.next_group().await,
        }
    }

    /// As `torngat_store::Watch::try_next`: `None` once nothing is queued.
    pub fn try_next(&mut self) -> Option<Result<Event, StoreError>> {
        match &mut self.0 {
            Form::Here(w) => w.try_next(),
            Form::There(w) => w.try_next(),
        }
    }

    /// As `torngat_store::Watch::try_next_group`: `None` once nothing is queued.
    pub fn try_next_group(&mut self) -> Option<Result<Vec<Event>, StoreError>> {
        match &mut self.0 {
            Form::Here(w) => w.try_next_group(),
            Form::There(w) => w.try_next_group(),
        }
    }
}

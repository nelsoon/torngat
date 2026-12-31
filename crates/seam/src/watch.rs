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

/// What came first on a watch that is to hold every change up to an index ([`Watch::toward`]).
#[derive(Debug)]
pub enum Toward {
    /// The next change, as [`Watch::next`] gives it, or the watch's end.
    Change(Result<Event, StoreError>),
    /// The watch holds every change up to the index, as [`Watch::reached`] says.
    Reached,
    /// Neither came in time: what the watch holds may lack a change.
    Late,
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

    /// Returns once this watch holds every change since it was subscribed, up to `index` (a read
    /// index the caller's replica answered, `Seam::confirm_leader_index`), so that a drain with
    /// [`Watch::try_next_group`] gives them all; at most until `by` (owner's decision Q403 a).
    ///
    /// In the first form at once: the store queues a change for its watches before Raft records
    /// it applied, and a read index is answered once applied. In the second form once the
    /// server's progress mark of at least `index` came on the watch's own stream, behind every
    /// change up to it ([`ClientWatch::reached`], S2-5d-3): `Unavailable` at `by`, `WatchLagged`
    /// once the watch ended. It never answers as if the watch held what it may not.
    pub async fn reached(
        &mut self,
        index: u64,
        by: tokio::time::Instant,
    ) -> Result<(), StoreError> {
        match &mut self.0 {
            Form::Here(_) => Ok(()),
            Form::There(w) => w.reached(index, by).await,
        }
    }

    /// [`Watch::reached`] for a reader that takes the changes that come meanwhile, one at each call, so
    /// that a long wait does not make the watch lag: called again after each [`Toward::Change`]. A
    /// cancelled call loses no change.
    pub async fn toward(&mut self, index: u64, by: tokio::time::Instant) -> Toward {
        match &mut self.0 {
            Form::Here(_) => Toward::Reached,
            Form::There(w) => w.toward(index, by).await,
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

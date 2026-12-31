//! The node-facing program's side of the local channel (#571 AS-4; `torngat_seam::channel`): the
//! consoles it serves to the program of each side of the API, on a socket of that side's own
//! ([`Consoles`]), and which program it reads a finished upload from
//! ([`crate::Serving::with_project_uploads`]). Until the operators' side is a program, its consoles
//! and uploads stay in this process (`service.rs`, `torngatd`'s `serve.rs`).

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::sync::Semaphore;
use tokio::task::AbortHandle;
use torngat_api::compute::Instance;
use torngat_api::image::Image;
use torngat_api::node::Node;
use torngat_api::{Name, Scope};
use torngat_seam::Seam;
use torngat_seam::channel::consoles::{Answer, InstancePath, Refused, Session};
use torngat_seam::channel::uploads::{ReadError, Reader, Reading, Recorded};
use uuid::Uuid;

use crate::links::{LinkError, Links};
use crate::node_refs::why_on_no_node;
use crate::service::Faults;
use crate::write_budget::LOG_EVERY;
use crate::{keys, storage};

/// The side of the API that has a scope, and the program of that side.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Side {
    /// Every project but those of the platform's own organization.
    Customers,
    /// The platform's own organization (#553), and what is in no project.
    Operators,
}

impl Side {
    fn of(scope: &Scope) -> Self {
        match scope {
            Scope::Project { org, .. }
                if !torngat_api::tenancy::is_on_operators_side(org.as_str()) =>
            {
                Self::Customers
            }
            Scope::Project { .. } | Scope::Platform | Scope::Organization { .. } => Self::Operators,
        }
    }

    /// Its program, as the log names it.
    fn program(self) -> &'static str {
        match self {
            Self::Customers => "customers",
            Self::Operators => "operators",
        }
    }
}

/// The consoles of the instances of this controller's nodes, for the program of one side: the node is
/// found in the records here, never taken from who asks, and an instance of the other side is not
/// found, whatever that program authorized.
#[derive(Debug, Clone)]
pub struct Consoles {
    side: Side,
    seam: Seam,
    links: Links,
    /// When each node last could not answer, to name it in the log at most once a [`LOG_EVERY`].
    failed: Arc<Faults<Instant>>,
}

/// The node of an instance and the instance's id.
struct Placed {
    name: Name,
    node: Uuid,
    instance: Uuid,
}

impl Consoles {
    pub fn new(side: Side, seam: Seam, links: Links) -> Arc<Self> {
        let failed = Arc::new(Faults::default().spaced(LOG_EVERY));
        Arc::new(Self {
            side,
            seam,
            links,
            failed,
        })
    }

    /// The node `of` is on: only while the node record of the name in its status holds its
    /// `node_uid` (#181), so that a console is never asked of another node of the name.
    async fn placed(&self, of: InstancePath) -> Result<Placed, Refused> {
        let unread = |e: &dyn std::fmt::Display| {
            tracing::warn!(error = %e, "the records a console is asked by cannot be read");
            Refused::Failed
        };
        let scope = Scope::Project {
            org: of.org,
            project: of.project,
        };
        // Not this program's side: as one that is not there.
        if Side::of(&scope) != self.side {
            return Err(Refused::NotFound);
        }
        let key = keys::instance(&scope, &of.instance).map_err(|e| unread(&e))?;
        let found = storage::get::<Instance>(&self.seam, &key).await;
        let (instance, _) = found.map_err(|e| unread(&e))?.ok_or(Refused::NotFound)?;
        // Made again under its names since the caller authorized it.
        if of.uid.is_some_and(|u| u != instance.metadata.uid) {
            return Err(Refused::NotFound);
        }
        let name = instance.status.node.ok_or(Refused::NotPlaced)?;
        let key = keys::node(&name).map_err(|e| unread(&e))?;
        let found = storage::get::<Node>(&self.seam, &key).await;
        let current = found.map_err(|e| unread(&e))?.map(|(n, _)| n.metadata.uid);
        match (instance.status.node_uid, current) {
            (uid, Some(node)) if why_on_no_node(uid, current).is_none() => Ok(Placed {
                name,
                node,
                instance: instance.metadata.uid,
            }),
            _ => Err(Refused::NoNode),
        }
    }

    /// The failure of the link of the node `on` is on, as the program that asked is told it: not
    /// which node, so that a node that could not answer is named here.
    fn refused(&self, on: &Placed, e: LinkError) -> Refused {
        match e {
            LinkError::NotConnected | LinkError::Busy | LinkError::NoAnswer => Refused::Unreachable,
            LinkError::Taken => Refused::Taken,
            LinkError::Full => Refused::Full,
            LinkError::NoConsole => Refused::NoConsole,
            LinkError::Failed => {
                if self.failed.note(on.node, Some(Instant::now())) {
                    tracing::warn!(node = %on.name, instance = %on.instance,
                        side = self.side.program(),
                        "a console asked for by a program of the API failed: {e} (said at most \
                         once a minute for a node)");
                }
                Refused::Failed
            }
        }
    }
}

impl torngat_seam::channel::consoles::Consoles for Consoles {
    fn output(&self, of: InstancePath, max_bytes: u32) -> Answer<'_, Vec<u8>> {
        Box::pin(async move {
            let on = self.placed(of).await?;
            let asked = self.links.console_output(on.node, on.instance, max_bytes);
            asked.await.map_err(|e| self.refused(&on, e))
        })
    }

    fn open(&self, of: InstancePath, may_type: bool) -> Answer<'_, Session> {
        Box::pin(async move {
            let on = self.placed(of).await?;
            let asked = self.links.open_console(on.node, on.instance, may_type);
            let session = asked.await.map_err(|e| self.refused(&on, e))?;
            tracing::info!(node = %on.name, instance = %on.instance, may_type,
                side = self.side.program(), "a console session is opened for a program of the API");
            Ok(session)
        })
    }
}

/// Finished uploads read at once for one node from one program; one more waits for its turn. Of
/// the 8 places of each program that keeps them, so that one slow node leaves the others most. An
/// agent reads one upload of each program at once; the second place is for a node that connected
/// again while the read of its dead session is still held.
pub const NODE_READS: usize = 2;

/// The programs that keep finished uploads, by whose images they are, and what nodes read of
/// them ([`FinishedUploads::keeps`]). Cheap to clone: clones share the reads under way.
#[derive(Debug, Clone)]
pub struct FinishedUploads {
    customers: Keeper,
    operators: Option<Keeper>,
}

/// One program that keeps uploads. Its reads are apart from the other program's: one that stalls
/// takes no turn of the other's images.
#[derive(Debug, Clone)]
struct Keeper {
    reader: Reader,
    reads: Arc<Mutex<Reads>>,
}

/// The reads under way.
#[derive(Debug, Default)]
struct Reads {
    /// The last read of each image, by its id.
    images: HashMap<Uuid, AbortHandle>,
    /// The turns of each node, by its id.
    nodes: HashMap<Uuid, Arc<Semaphore>>,
}

impl FinishedUploads {
    /// `customers`: the customers' program's, the images of customers' projects. `operators`: the
    /// operators' program's, the platform's images and those of the platform's own organization
    /// (#553); `None` while no such program keeps them.
    pub fn new(customers: Reader, operators: Option<Reader>) -> Self {
        let keeper = |reader| Keeper {
            reader,
            reads: Arc::default(),
        };
        Self {
            customers: keeper(customers),
            operators: operators.map(keeper),
        }
    }

    /// The program that keeps the uploads of the images in `scope`: only a customer's project's are
    /// the customers' program's.
    fn keeper(&self, scope: &Scope) -> Option<&Keeper> {
        match Side::of(scope) {
            Side::Customers => Some(&self.customers),
            Side::Operators => self.operators.as_ref(),
        }
    }

    /// Whether one of these programs keeps the uploads of the images in `scope`. If none does, they
    /// are in the directory of the program that asks.
    pub fn keeps(&self, scope: &Scope) -> bool {
        self.keeper(scope).is_some()
    }

    /// Reads for the node `node` (its id) the finished upload of `image`, whose record is in
    /// `scope`, from `offset`; nothing over `most` bytes (the operator's bound). An image that is
    /// not a customer's project's is never asked of the customers' program. Whether the node may
    /// read it is checked before, once (`images::may_read_upload`: only the node that imports it),
    /// so a newer read of an image ends the older. At most [`NODE_READS`] of a node are served at
    /// once by each program; one more waits, as a node imports all its images at once.
    pub fn read(
        &self,
        node: Uuid,
        scope: &Scope,
        image: &Image,
        offset: u64,
        most: u64,
    ) -> Result<Reading, ReadError> {
        let keeper = self.keeper(scope).ok_or(ReadError::NotThere)?;
        let finished = image.status.uploaded.then_some(image.status.download_bytes);
        let uid = image.metadata.uid;
        let upload = Recorded {
            image: uid,
            size: finished.flatten().ok_or(ReadError::NotThere)?,
            checksum: image.spec.source.checksum.clone(),
        };
        let mut reads = keeper.reads.lock().unwrap_or_else(PoisonError::into_inner);
        reads.images.retain(|_, read| !read.is_finished());
        // A turn nobody holds or waits for is this map's alone.
        reads.nodes.retain(|_, turn| Arc::strong_count(turn) > 1);
        let turn = reads.nodes.entry(node);
        let turn = turn.or_insert_with(|| Arc::new(Semaphore::new(NODE_READS)));
        let reading = keeper
            .reader
            .read_in_turn(upload, offset, most, turn.clone())?;
        if let Some(older) = reads.images.insert(uid, reading.ender()) {
            older.abort();
        }
        Ok(reading)
    }
}

#[cfg(test)]
mod tests;

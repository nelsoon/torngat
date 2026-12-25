//! The node-facing program's side of the local channel (#571 AS-4; `torngat_seam::channel`): the
//! consoles it serves to the customers' program. Only tests use it: the customers' program is
//! not built yet, and until then the API's consoles stay in this process (`service.rs`,
//! `torngatd`'s `serve.rs`).

use std::sync::Arc;

use torngat_api::compute::Instance;
use torngat_api::node::Node;
use torngat_api::{Name, Scope};
use torngat_seam::Seam;
use torngat_seam::channel::consoles::{Answer, InstancePath, Refused, Session};
use uuid::Uuid;

use crate::links::{LinkError, Links};
use crate::node_refs::why_on_no_node;
use crate::{keys, storage};

/// The consoles of the instances of this controller's nodes: the node is found in the records
/// here, never taken from who asks.
#[derive(Debug, Clone)]
pub struct Consoles {
    seam: Seam,
    links: Links,
}

/// The node of an instance and the instance's id.
struct Placed {
    name: Name,
    node: Uuid,
    instance: Uuid,
}

impl Consoles {
    pub fn new(seam: Seam, links: Links) -> Arc<Self> {
        Arc::new(Self { seam, links })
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
}

/// A link's failure, as the customers' program is told it.
fn refused(e: LinkError) -> Refused {
    match e {
        LinkError::NotConnected | LinkError::Busy | LinkError::NoAnswer => Refused::Unreachable,
        LinkError::Taken => Refused::Taken,
        LinkError::Full => Refused::Full,
        LinkError::NoConsole => Refused::NoConsole,
        LinkError::Failed => Refused::Failed,
    }
}

impl torngat_seam::channel::consoles::Consoles for Consoles {
    fn output(&self, of: InstancePath, max_bytes: u32) -> Answer<'_, Vec<u8>> {
        Box::pin(async move {
            let on = self.placed(of).await?;
            let asked = self.links.console_output(on.node, on.instance, max_bytes);
            asked.await.map_err(refused)
        })
    }

    fn open(&self, of: InstancePath, may_type: bool) -> Answer<'_, Session> {
        Box::pin(async move {
            let on = self.placed(of).await?;
            let asked = self.links.open_console(on.node, on.instance, may_type);
            let session = asked.await.map_err(refused)?;
            tracing::info!(node = %on.name, instance = %on.instance, may_type,
                "a console session is opened for the customers' program");
            Ok(Session {
                input: session.input,
                output: session.output,
            })
        })
    }
}

#[cfg(test)]
mod tests;

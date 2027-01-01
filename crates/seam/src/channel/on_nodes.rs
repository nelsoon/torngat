//! The instances on a node across the channel (#571 AS-5b): the node-facing program's node index
//! ([`InstancesByNode`]), served beside the consoles on the operators' program's socket, and that
//! program's client ([`Client`]). An answer is whole or none: who asks then reads the store.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Semaphore, mpsc};
use tokio_stream::wrappers::ReceiverStream;
use tonic::service::interceptor::InterceptedService;
use tonic::{Request, Response, Status};
use torngat_api::Name;
use torngat_api::compute::Instance;
use torngat_proto::console::{MAX_NODES, PLACED, v1};
use torngat_store::Key;
use v1::instances_on_part::Part;
use v1::nodes_client::NodesClient;
use v1::nodes_server::NodesServer;

use super::{Connection, consoles, taken};
use crate::local::{Gate, warns};
use crate::{InstancesByNode, Placed, Told, record};

/// Answers at once on the socket; one more waits for its place.
const MAX_ANSWERS: usize = 4;

/// An answer, its wait for a place with it, is there within this: more than the node index may take to
/// catch up with the store.
const WITHIN: Duration = Duration::from_secs(10);

/// The service, telling what `on_nodes` does, behind the gate of its socket's server.
pub(super) fn service(
    on_nodes: InstancesByNode,
    gate: Gate,
) -> InterceptedService<NodesServer<Serves>, Gate> {
    let serves = Serves {
        on_nodes,
        places: Arc::new(Semaphore::new(MAX_ANSWERS)),
    };
    NodesServer::with_interceptor(serves, gate)
}

pub(super) struct Serves {
    on_nodes: InstancesByNode,
    places: Arc<Semaphore>,
}

type Parts = mpsc::Sender<Result<v1::InstancesOnPart, Status>>;

/// Sends `told`, piece by piece, until `tx` takes one no more.
async fn tell(told: Told, tx: &Parts) {
    let say = async |part| {
        let part = v1::InstancesOnPart { part: Some(part) };
        taken(tx, Ok(part), WITHIN).await
    };
    let total = (told.as_ref())
        .and_then(|t| u32::try_from(t.values().map(Vec::len).sum::<usize>()).ok())
        .map_or(Part::Unknown(v1::Unit {}), Part::Total);
    if !say(total).await {
        return;
    }
    for (node, placed) in told.iter().flatten() {
        for some in placed.chunks(PLACED) {
            let one = |p: &Placed| v1::PlacedInstance {
                key: p.key.as_str().to_owned(),
                has_disks: p.has_disks,
            };
            let placed = v1::Placed {
                node: node.to_string(),
                instances: some.iter().map(one).collect(),
            };
            if !say(Part::Placed(placed)).await {
                return;
            }
        }
    }
}

#[tonic::async_trait]
impl v1::nodes_server::Nodes for Serves {
    type InstancesOnStream = ReceiverStream<Result<v1::InstancesOnPart, Status>>;

    async fn instances_on(
        &self,
        r: Request<v1::InstancesOnRequest>,
    ) -> Result<Response<Self::InstancesOnStream>, Status> {
        let nodes = r.into_inner().nodes;
        if !(1..=MAX_NODES).contains(&nodes.len()) {
            return Err(Status::invalid_argument("not a number of nodes to tell of"));
        }
        let nodes = nodes.into_iter().map(Name::new).collect::<Result<_, _>>();
        let nodes = nodes.map_err(|_| Status::invalid_argument("not a name"))?;
        let (on_nodes, places) = (self.on_nodes.clone(), self.places.clone());
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            let answer = async {
                // Never closed.
                let _place = places.acquire().await;
                tell(on_nodes.on(nodes).await, &tx).await;
            };
            tokio::select! {
                () = answer => {}
                () = tx.closed() => {}
            }
        });
        Ok(Response::new(ReceiverStream::new(rx)))
    }
}

/// The operators' program's side.
#[derive(Debug, Clone)]
pub struct Client {
    client: NodesClient<Connection>,
    /// When it was last warned that the index did not answer.
    warned: Arc<Mutex<Option<Instant>>>,
}

impl Client {
    /// A client of the server that `consoles` asks, on its connection: the socket takes few.
    pub fn beside(consoles: &consoles::Client) -> Self {
        Self {
            client: NodesClient::new(consoles.connection()),
            warned: Arc::default(),
        }
    }

    /// What this client is told, as the API asks for it.
    pub fn tells(self) -> InstancesByNode {
        let told = InstancesByNode::default();
        told.told_by(move |nodes| {
            let client = self.clone();
            async move { client.on(nodes).await }
        });
        told
    }

    /// The instances on each of `nodes` ([`InstancesByNode::on`]); `None` too if they are not told
    /// whole, or in time.
    async fn on(&self, nodes: Vec<Name>) -> Told {
        // More than one call may ask: the store says it.
        if nodes.len() > MAX_NODES {
            return None;
        }
        let asked = tokio::time::timeout(WITHIN, self.asked(nodes)).await;
        let said = asked.unwrap_or_else(|_| Err(Status::deadline_exceeded("not told in time")));
        said.unwrap_or_else(|s| {
            if warns(&self.warned) {
                tracing::warn!(code = ?s.code(), error = s.message(),
                    "the node index could not be asked: every instance is read in its place");
            }
            None
        })
    }

    async fn asked(&self, nodes: Vec<Name>) -> Result<Told, Status> {
        let wrong = || Status::data_loss("not an answer of the node index");
        let request = v1::InstancesOnRequest {
            nodes: nodes.iter().map(Name::to_string).collect(),
        };
        let nodes: BTreeSet<Name> = nodes.into_iter().collect();
        let mut client = self.client.clone();
        let mut parts = client.instances_on(request).await?.into_inner();
        let total = match parts.message().await?.and_then(|p| p.part) {
            Some(Part::Total(n)) => usize::try_from(n).map_err(|_| wrong())?,
            Some(Part::Unknown(_)) => return Ok(None),
            _ => return Err(wrong()),
        };
        let (mut told, mut n) = (BTreeMap::<Name, Vec<Placed>>::new(), 0);
        while let Some(part) = parts.message().await? {
            let Some(Part::Placed(placed)) = part.part else {
                return Err(wrong());
            };
            n += placed.instances.len();
            let node = Name::new(placed.node).map_err(|_| wrong())?;
            if n > total || !nodes.contains(&node) {
                return Err(wrong());
            }
            let on = told.entry(node).or_default();
            for i in placed.instances {
                let key = Key::try_from(i.key).map_err(|_| wrong())?;
                record::place::<Instance>(&key).ok_or_else(wrong)?;
                on.push(Placed {
                    key,
                    has_disks: i.has_disks,
                });
            }
        }
        if n == total {
            Ok(Some(told))
        } else {
            Err(wrong())
        }
    }
}
